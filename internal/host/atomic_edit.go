package host

// atomic_edit: hash-guarded multi-file find/replace over existing
// regular text files only (no create/delete/rename in v1).
//
// Honest semantics: this is validated-then-committed with best-effort
// rollback, NOT a filesystem transaction. Every file is validated
// (expected_sha256, hunk counts, symlink/hardlink/binary rejection)
// before anything is staged; new content and original bytes are staged
// as same-directory temps and fsynced; hash and identity are
// re-verified immediately before each rename; directories are fsynced
// after the renames. A crash or power loss between renames can still
// leave a partial set, and a writer racing the instant between
// re-verification and rename can still interleave — so results always
// report atomic_across_files: false plus a per-path status
// (committed|rolled_back|rollback_failed|not_attempted). Rename
// install changes the inode (unlike apply_patch's in-place update);
// permission bits are preserved, ownership is preserved best-effort,
// and xattrs/ACLs are not carried over.
//
// On Windows there is no portable dev/inode or link count, so
// identity and hard-link checks degrade to the hash re-verification
// (same precedent as apply_patch); symlink and content checks hold.
//
// Error strings never interpolate old_string/new_string or file
// content: audit records carry the full error text, so content in an
// error would be an audit leak.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/deepyeet/remote-mcp/internal/protocol"
)

type AtomicEditHunk struct {
	OldString            string `json:"old_string"`
	NewString            string `json:"new_string"`
	ExpectedReplacements int    `json:"expected_replacements,omitempty"`
}

type AtomicEditFile struct {
	Path           string           `json:"path"`
	ExpectedSHA256 string           `json:"expected_sha256"`
	Edits          []AtomicEditHunk `json:"edits"`
}

type AtomicEditInput struct {
	Cwd    string           `json:"cwd,omitempty"`
	DryRun bool             `json:"dry_run,omitempty"`
	Files  []AtomicEditFile `json:"files"`
}

const (
	maxAtomicFiles     = 32
	maxAtomicEdits     = 64
	maxAtomicFileBytes = 4 << 20
	// Total diff bytes across all files in one result; each file's
	// diff is additionally bounded by boundedDiff.
	maxAtomicDiffBytes = 64 << 10
)

// atomicRename is a fault-injection seam for tests; production code
// always uses os.Rename.
var atomicRename = os.Rename

type atomicPlan struct {
	path         string // resolved absolute path
	before       []byte
	after        []byte
	beforeSHA    string
	afterSHA     string
	mode         os.FileMode // permission bits (+sticky) to preserve
	info         os.FileInfo // validated identity/owner snapshot
	dev, ino     uint64
	identityOK   bool
	replacements int
	diff         string
	diffTrunc    bool

	newTmp  string // staged new content, "" once consumed/removed
	origTmp string // staged original bytes, "" once consumed/removed
	status  string
	errText string
}

func contentSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// validateAtomicFile checks one file end to end and computes its
// post-edit content. It writes nothing.
func (r *Runtime) validateAtomicFile(in AtomicEditFile, cwd string) (*atomicPlan, error) {
	want := strings.ToLower(in.ExpectedSHA256)
	if len(want) != 64 || strings.Trim(want, "0123456789abcdef") != "" {
		return nil, fmt.Errorf("%s: expected_sha256 is required and must be 64 hexadecimal characters; read the file to get its current sha256", in.Path)
	}
	if len(in.Edits) == 0 {
		return nil, fmt.Errorf("%s: edits must contain at least one edit", in.Path)
	}
	path, err := r.path(in.Path, cwd)
	if err != nil {
		return nil, err
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%s does not exist; atomic_edit only edits existing files (no create in v1)", path)
		}
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s is a symlink; atomic_edit refuses final-component symlinks because rename would replace the link instead of its target — pass the target path", path)
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file; atomic_edit edits existing regular text files only", path)
	}
	if linfo.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return nil, fmt.Errorf("%s has setuid/setgid bits; atomic_edit refuses it because rename install cannot preserve them safely", path)
	}
	if _, _, _, links, ok := statFields(linfo); ok && links > 1 {
		return nil, fmt.Errorf("%s has %d hard links; atomic_edit refuses it because rename install would break the link relationship — use apply_patch to edit in place", path, links)
	}
	if linfo.Size() > maxAtomicFileBytes {
		return nil, fmt.Errorf("%s exceeds the 4 MiB atomic_edit per-file limit", path)
	}
	f, err := openRegular(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	dev, ino, identityOK := fileIdentityOf(info)
	if ldev, lino, lok := fileIdentityOf(linfo); lok && identityOK && (ldev != dev || lino != ino) {
		f.Close()
		return nil, fmt.Errorf("%s was replaced while opening; nothing was written, retry", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxAtomicFileBytes+1))
	f.Close()
	if err != nil {
		return nil, err
	}
	if len(data) > maxAtomicFileBytes {
		return nil, fmt.Errorf("%s exceeds the 4 MiB atomic_edit per-file limit", path)
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return nil, fmt.Errorf("%s is binary or not valid UTF-8; atomic_edit is text only", path)
	}
	beforeSHA := contentSHA256(data)
	if beforeSHA != want {
		return nil, fmt.Errorf("%s has changed: its sha256 is %s, not the expected %s. Nothing was written; read the file again and retry with the current sha256", path, beforeSHA, want)
	}
	// Edits apply sequentially, each against the result of the last.
	after := string(data)
	replacements := 0
	for i, e := range in.Edits {
		if e.OldString == "" {
			return nil, fmt.Errorf("%s edit %d: old_string must not be empty", path, i)
		}
		if strings.IndexByte(e.OldString, 0) >= 0 || strings.IndexByte(e.NewString, 0) >= 0 {
			return nil, fmt.Errorf("%s edit %d: old_string/new_string must not contain NUL; atomic_edit is text only", path, i)
		}
		expected := e.ExpectedReplacements
		if expected == 0 {
			expected = 1
		}
		if expected < 1 || expected > 10000 {
			return nil, fmt.Errorf("%s edit %d: expected_replacements must be between 1 and 10000", path, i)
		}
		count := strings.Count(after, e.OldString)
		if count != expected {
			return nil, fmt.Errorf("%s edit %d: old_string occurs %d time(s), expected %d; nothing written. Add context to make it unique or set expected_replacements", path, i, count, expected)
		}
		after = strings.Replace(after, e.OldString, e.NewString, expected)
		replacements += count
		if len(after) > maxAtomicFileBytes {
			return nil, fmt.Errorf("%s: edited content exceeds the 4 MiB atomic_edit per-file limit; nothing written", path)
		}
	}
	diff, trunc := boundedDiff(in.Path, string(data), after)
	return &atomicPlan{
		path: path, before: data, after: []byte(after),
		beforeSHA: beforeSHA, afterSHA: contentSHA256([]byte(after)),
		mode: info.Mode() & (os.ModePerm | os.ModeSticky), info: info,
		dev: dev, ino: ino, identityOK: identityOK,
		replacements: replacements, diff: diff, diffTrunc: trunc,
		status: "not_attempted",
	}, nil
}

// stageAtomicTemp writes content to a same-directory temp file: created
// 0600, owner preserved best-effort, chmod to the original mode, fsync
// before close. The caller owns removal until a rename consumes it.
func stageAtomicTemp(dir, kind string, content []byte, p *atomicPlan) (string, error) {
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".atomic-edit-%s-%x.tmp", kind, nonce))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	fail := func(err error) (string, error) {
		f.Close()
		os.Remove(tmp)
		return "", err
	}
	if _, err := f.Write(content); err != nil {
		return fail(err)
	}
	preserveOwner(f, p.info)
	if err := f.Chmod(p.mode); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

func fsyncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil // no portable directory fsync; rename is the commit
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// reverifyAtomic re-checks identity and content immediately before a
// rename, so a file changed since validation is never clobbered. The
// residual race is the instant between this check and the rename.
func reverifyAtomic(p *atomicPlan) error {
	linfo, err := os.Lstat(p.path)
	if err != nil {
		return fmt.Errorf("%s: %v; not renamed", p.path, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return fmt.Errorf("%s was replaced by a non-regular file or symlink since validation; not renamed", p.path)
	}
	if p.identityOK {
		dev, ino, ok := fileIdentityOf(linfo)
		if !ok || dev != p.dev || ino != p.ino {
			return fmt.Errorf("%s was replaced since validation; not renamed. Read it again and retry", p.path)
		}
	}
	if _, _, _, links, ok := statFields(linfo); ok && links > 1 {
		return fmt.Errorf("%s gained hard links since validation; not renamed", p.path)
	}
	f, err := openRegular(p.path, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxAtomicFileBytes+1))
	f.Close()
	if err != nil {
		return err
	}
	if current := contentSHA256(data); current != p.beforeSHA {
		return fmt.Errorf("%s has changed since validation: its sha256 is now %s, not %s; not renamed. Read it again and retry", p.path, current, p.beforeSHA)
	}
	return nil
}

func (p *atomicPlan) cleanupTemps() {
	if p.newTmp != "" {
		os.Remove(p.newTmp)
		p.newTmp = ""
	}
	if p.origTmp != "" {
		os.Remove(p.origTmp)
		p.origTmp = ""
	}
}

// rollbackAtomic restores already-committed plans from their staged
// originals, newest first. A plan whose restore rename or directory
// fsync fails keeps its new content and is marked rollback_failed.
func rollbackAtomic(plans []*atomicPlan, committed []int) {
	dirs := map[string]bool{}
	for i := len(committed) - 1; i >= 0; i-- {
		p := plans[committed[i]]
		if err := atomicRename(p.origTmp, p.path); err != nil {
			p.status = "rollback_failed"
			p.errText = fmt.Sprintf("rollback rename failed: %v; the edited content remains in place, staged original kept at %s", err, p.origTmp)
			continue
		}
		p.origTmp = ""
		p.status = "rolled_back"
		dirs[nativeDir(p.path)] = true
	}
	for dir := range dirs {
		if err := fsyncDir(dir); err != nil {
			for _, i := range committed {
				p := plans[i]
				if p.status == "rolled_back" && nativeDir(p.path) == dir {
					p.status = "rollback_failed"
					p.errText = fmt.Sprintf("rollback restored the original content but directory fsync failed: %v", err)
				}
			}
		}
	}
}

func atomicResult(in AtomicEditInput, plans []*atomicPlan) map[string]any {
	files := make([]map[string]any, 0, len(plans))
	diffBudget := maxAtomicDiffBytes
	for _, p := range plans {
		// sha256 reports the content now in place (or, for dry_run,
		// the would-be content): new for committed/would_commit and
		// for rollback_failed (edit still in place), original else.
		sha := p.beforeSHA
		if p.status == "committed" || p.status == "would_commit" || p.status == "rollback_failed" {
			sha = p.afterSHA
		}
		entry := map[string]any{
			"path": p.path, "status": p.status,
			"previous_sha256": p.beforeSHA, "sha256": sha,
			"replacements": p.replacements,
			"bytes_before": len(p.before), "bytes_after": len(p.after),
		}
		if p.errText != "" {
			entry["error"] = p.errText
		}
		if len(p.diff) <= diffBudget {
			entry["diff"] = p.diff
			entry["diff_truncated"] = p.diffTrunc
			diffBudget -= len(p.diff)
		} else {
			entry["diff_truncated"] = true
		}
		files = append(files, entry)
	}
	return map[string]any{
		"dry_run": in.DryRun, "atomic_across_files": false, "files": files,
	}
}

func (r *Runtime) atomicEdit(in AtomicEditInput) (protocol.Result, error) {
	if len(in.Files) == 0 || len(in.Files) > maxAtomicFiles {
		return protocol.Result{}, fmt.Errorf("files must contain between 1 and %d entries", maxAtomicFiles)
	}
	totalEdits, payload := 0, 0
	for _, f := range in.Files {
		totalEdits += len(f.Edits)
		for _, e := range f.Edits {
			payload += len(e.OldString) + len(e.NewString)
		}
	}
	if totalEdits > maxAtomicEdits {
		return protocol.Result{}, fmt.Errorf("at most %d edits total across all files, got %d", maxAtomicEdits, totalEdits)
	}
	if payload > protocol.MaxMessageBytes {
		return protocol.Result{}, fmt.Errorf("total old_string/new_string payload exceeds %d bytes", protocol.MaxMessageBytes)
	}

	// Validate everything before staging anything: a validation
	// failure writes nothing and leaves no temps behind.
	plans := make([]*atomicPlan, 0, len(in.Files))
	seenPaths := map[string]bool{}
	type identity struct{ dev, ino uint64 }
	seenIdentities := map[identity]string{}
	for _, f := range in.Files {
		p, err := r.validateAtomicFile(f, in.Cwd)
		if err != nil {
			return protocol.Result{}, err
		}
		if seenPaths[p.path] {
			return protocol.Result{}, fmt.Errorf("%s appears more than once; duplicate paths are refused, merge its edits into one entry", p.path)
		}
		seenPaths[p.path] = true
		if p.identityOK {
			id := identity{p.dev, p.ino}
			if other, dup := seenIdentities[id]; dup {
				return protocol.Result{}, fmt.Errorf("%s and %s are the same file; duplicate paths are refused, merge their edits into one entry", other, p.path)
			}
			seenIdentities[id] = p.path
		}
		plans = append(plans, p)
	}

	if in.DryRun {
		for _, p := range plans {
			p.status = "would_commit"
		}
		return protocol.JSONResult(atomicResult(in, plans)), nil
	}

	// Stage new content and original bytes for every file before the
	// first rename, so rollback never depends on re-reading a file
	// that may have changed.
	defer func() {
		for _, p := range plans {
			// A rollback_failed plan keeps its staged original on
			// disk and names it in the result; everything else is
			// removed so no temps leak.
			if p.status != "rollback_failed" {
				p.cleanupTemps()
			} else if p.newTmp != "" {
				os.Remove(p.newTmp)
				p.newTmp = ""
			}
		}
	}()
	for _, p := range plans {
		dir := nativeDir(p.path)
		var err error
		if p.newTmp, err = stageAtomicTemp(dir, "new", p.after, p); err != nil {
			return protocol.Result{}, fmt.Errorf("staging %s failed, nothing was renamed: %w", p.path, err)
		}
		if p.origTmp, err = stageAtomicTemp(dir, "orig", p.before, p); err != nil {
			return protocol.Result{}, fmt.Errorf("staging original of %s failed, nothing was renamed: %w", p.path, err)
		}
	}

	committed := []int{}
	dirs := map[string]bool{}
	var commitErr error
	failedAt := -1
	for i, p := range plans {
		if err := reverifyAtomic(p); err != nil {
			commitErr, failedAt = err, i
			break
		}
		if err := atomicRename(p.newTmp, p.path); err != nil {
			commitErr, failedAt = fmt.Errorf("rename onto %s failed: %w", p.path, err), i
			break
		}
		p.newTmp = ""
		p.status = "committed"
		committed = append(committed, i)
		dirs[nativeDir(p.path)] = true
	}
	if commitErr == nil {
		for dir := range dirs {
			if err := fsyncDir(dir); err != nil {
				commitErr = fmt.Errorf("directory fsync failed for %s: %w", dir, err)
				break
			}
		}
	}
	if commitErr != nil {
		if failedAt >= 0 {
			plans[failedAt].errText = commitErr.Error()
		}
		rollbackAtomic(plans, committed)
		out := protocol.JSONResult(atomicResult(in, plans))
		rolled, failed := 0, 0
		for _, p := range plans {
			switch p.status {
			case "rolled_back":
				rolled++
			case "rollback_failed":
				failed++
			}
		}
		out.Error = fmt.Sprintf("atomic_edit commit failed: %v. %d file(s) rolled back, %d rollback failure(s); see per-path status. The multi-file edit is not a filesystem transaction (atomic_across_files: false)", commitErr, rolled, failed)
		return out, nil
	}
	return protocol.JSONResult(atomicResult(in, plans)), nil
}
