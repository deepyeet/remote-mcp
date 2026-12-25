package lsp

// Document synchronization: before every request the instance takes a
// repofiles snapshot and diffs it against the previous one. Disk is
// always the truth: files are verified by identity (size, mtime,
// ctime, inode) around reads, and any file that changed mid-sync is
// reported as drifted rather than claimed checked at the snapshot
// version.

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"

	"github.com/deepyeet/remote-mcp/internal/repofiles"
)

const (
	// maxOpenDocs caps open documents per instance; older ones are
	// closed LRU.
	maxOpenDocs = 64
	// maxSyncReadBytes caps one document read into the server.
	maxSyncReadBytes = 32 << 20
)

// LSP FileChangeType values for workspace/didChangeWatchedFiles.
const (
	fileChangeCreated = 1
	fileChangeChanged = 2
	fileChangeDeleted = 3
)

var errSnapshotDrift = errors.New("file changed since snapshot")

type openDoc struct {
	rel     string
	uri     string
	version int
	file    repofiles.File
	content []byte
	lastSeq uint64
}

func matchesSnapshotFile(info os.FileInfo, f repofiles.File) bool {
	ctime, ino := repofiles.Identity(info)
	return info.Size() == f.Size &&
		info.ModTime().UnixNano() == f.MTime &&
		ctime == f.CTime &&
		ino == f.Ino
}

// readSnapshotFile reads a regular file recorded in a snapshot,
// checking that no intermediate directory is a symlink and that its
// on-disk identity matches f before open, on the opened descriptor,
// and after reading. If the file vanished or changed it returns
// errSnapshotDrift.
func readSnapshotFile(root, rel string, f repofiles.File, maxBytes int64) ([]byte, error) {
	if !repofiles.ComponentsOK(root, rel) {
		return nil, errSnapshotDrift
	}
	abs := filepath.Join(root, filepath.FromSlash(rel))
	linfo, err := os.Lstat(abs)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, errSnapshotDrift
		}
		return nil, err
	}
	if !linfo.Mode().IsRegular() || !matchesSnapshotFile(linfo, f) {
		return nil, errSnapshotDrift
	}
	if f.Size > maxBytes {
		return nil, errTooLarge
	}
	data, finfo, err := readRegularWithStat(abs, maxBytes)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errNotRegular) {
			return nil, errSnapshotDrift
		}
		return nil, err
	}
	if !matchesSnapshotFile(finfo, f) || int64(len(data)) != f.Size {
		return nil, errSnapshotDrift
	}
	linfo2, err := os.Lstat(abs)
	if err != nil || !linfo2.Mode().IsRegular() || !matchesSnapshotFile(linfo2, f) {
		return nil, errSnapshotDrift
	}
	return data, nil
}

func snapshotMap(snap *repofiles.Snapshot) map[string]repofiles.File {
	out := make(map[string]repofiles.File, len(snap.Files))
	for _, f := range snap.Files {
		out[f.Rel] = f
	}
	return out
}

// syncSnapshot refreshes inst.snap from disk and brings the server up
// to date (didChangeWatchedFiles, didChange for open modified files,
// didClose for deleted open files). If an open file changed mid-read,
// it re-snapshots once; if it still drifts, that doc is closed and
// drifted=true is returned so Diagnostics reports complete=false.
// Caller holds inst.opSem.
func (inst *instance) syncSnapshot(ctx context.Context) (*repofiles.Snapshot, bool, error) {
	for attempt := 0; attempt < 2; attempt++ {
		snap, err := repofiles.Take(ctx, inst.root)
		if err != nil {
			return nil, false, err
		}
		if inst.snap == nil {
			inst.snap = snap
			return snap, false, nil
		}
		added, changed, removed := repofiles.Diff(inst.snap, snap)
		byRel := snapshotMap(snap)

		// Collect any open docs whose version still lags snap (for
		// instance after an earlier drift retry).
		changedSet := make(map[string]bool, len(changed))
		for _, rel := range changed {
			changedSet[rel] = true
		}
		removedSet := make(map[string]bool, len(removed))
		for _, rel := range removed {
			removedSet[rel] = true
		}
		for rel, doc := range inst.openDocs {
			f, ok := byRel[rel]
			if !ok {
				if !removedSet[rel] {
					removed = append(removed, rel)
					removedSet[rel] = true
				}
			} else if doc.file != f && !changedSet[rel] {
				changed = append(changed, rel)
				changedSet[rel] = true
			}
		}

		if len(added) == 0 && len(changed) == 0 && len(removed) == 0 {
			inst.snap = snap
			return snap, false, nil
		}

		events := make([]map[string]any, 0, len(added)+len(changed)+len(removed))
		for _, rel := range added {
			events = append(events, map[string]any{
				"uri":  pathToURI(filepath.Join(inst.root, filepath.FromSlash(rel))),
				"type": fileChangeCreated,
			})
		}
		for _, rel := range changed {
			events = append(events, map[string]any{
				"uri":  pathToURI(filepath.Join(inst.root, filepath.FromSlash(rel))),
				"type": fileChangeChanged,
			})
		}
		for _, rel := range removed {
			events = append(events, map[string]any{
				"uri":  pathToURI(filepath.Join(inst.root, filepath.FromSlash(rel))),
				"type": fileChangeDeleted,
			})
		}
		if err := inst.notify(ctx, "workspace/didChangeWatchedFiles", map[string]any{"changes": events}); err != nil {
			return nil, false, err
		}

		for _, rel := range removed {
			if doc, ok := inst.openDocs[rel]; ok {
				if err := inst.closeDoc(ctx, doc); err != nil {
					return nil, false, err
				}
			}
		}

		drifted := false
		for _, rel := range changed {
			doc, ok := inst.openDocs[rel]
			if !ok {
				continue
			}
			f, inSnap := byRel[rel]
			if !inSnap {
				if err := inst.closeDoc(ctx, doc); err != nil {
					return nil, false, err
				}
				continue
			}
			data, err := readSnapshotFile(inst.root, rel, f, maxSyncReadBytes)
			if errors.Is(err, errSnapshotDrift) {
				drifted = true
				if attempt == 0 {
					break
				}
				// Still changing on the retry: close it so the server
				// does not keep stale content.
				if cerr := inst.closeDoc(ctx, doc); cerr != nil {
					return nil, false, cerr
				}
				continue
			}
			if err != nil {
				drifted = true
				if cerr := inst.closeDoc(ctx, doc); cerr != nil {
					return nil, false, cerr
				}
				continue
			}
			if err := inst.updateDoc(ctx, doc, f, data); err != nil {
				return nil, false, err
			}
		}
		inst.snap = snap
		if drifted && attempt == 0 {
			continue
		}
		return snap, drifted, nil
	}
	return inst.snap, true, nil
}

// ensureOpen makes sure rel is open in the language server at f's
// exact snapshot content, evicting the least recently used open
// document if already at maxOpenDocs. Returns drifted=true if the file
// changed on disk since the snapshot. Caller holds inst.opSem.
func (inst *instance) ensureOpen(ctx context.Context, rel string, f repofiles.File) (*openDoc, bool, error) {
	if doc, ok := inst.openDocs[rel]; ok {
		if doc.file == f {
			inst.openSeq++
			doc.lastSeq = inst.openSeq
			return doc, false, nil
		}
		data, err := readSnapshotFile(inst.root, rel, f, maxSyncReadBytes)
		if errors.Is(err, errSnapshotDrift) {
			return nil, true, nil
		}
		if err != nil {
			return nil, false, err
		}
		if err := inst.updateDoc(ctx, doc, f, data); err != nil {
			return nil, false, err
		}
		return doc, false, nil
	}

	data, err := readSnapshotFile(inst.root, rel, f, maxSyncReadBytes)
	if errors.Is(err, errSnapshotDrift) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}

	if len(inst.openDocs) >= maxOpenDocs {
		if err := inst.evictLRUOpenDoc(ctx); err != nil {
			return nil, false, err
		}
	}

	abs := filepath.Join(inst.root, filepath.FromSlash(rel))
	uri := pathToURI(abs)
	langID := inst.lang.ids[path.Ext(rel)]
	if langID == "" {
		langID = inst.lang.name
	}
	inst.openSeq++
	doc := &openDoc{
		rel:     rel,
		uri:     uri,
		version: 1,
		file:    f,
		content: data,
		lastSeq: inst.openSeq,
	}
	err = inst.notify(ctx, "textDocument/didOpen", map[string]any{
		"textDocument": map[string]any{
			"uri":        uri,
			"languageId": langID,
			"version":    doc.version,
			"text":       string(data),
		},
	})
	if err != nil {
		return nil, false, err
	}
	inst.openDocs[rel] = doc
	return doc, false, nil
}

func (inst *instance) updateDoc(ctx context.Context, doc *openDoc, f repofiles.File, data []byte) error {
	doc.version++
	doc.file = f
	doc.content = data
	inst.openSeq++
	doc.lastSeq = inst.openSeq
	return inst.notify(ctx, "textDocument/didChange", map[string]any{
		"textDocument": map[string]any{
			"uri":     doc.uri,
			"version": doc.version,
		},
		"contentChanges": []map[string]any{
			{"text": string(data)},
		},
	})
}

func (inst *instance) closeDoc(ctx context.Context, doc *openDoc) error {
	delete(inst.openDocs, doc.rel)
	return inst.notify(ctx, "textDocument/didClose", map[string]any{
		"textDocument": map[string]any{
			"uri": doc.uri,
		},
	})
}

func (inst *instance) evictLRUOpenDoc(ctx context.Context) error {
	var oldest *openDoc
	for _, d := range inst.openDocs {
		if oldest == nil || d.lastSeq < oldest.lastSeq {
			oldest = d
		}
	}
	if oldest == nil {
		return nil
	}
	return inst.closeDoc(ctx, oldest)
}
