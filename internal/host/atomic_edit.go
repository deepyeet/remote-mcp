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
// after the renames. Rollback likewise re-verifies that a committed
// file still holds exactly the content/inode/mode/owner this call
// installed before restoring its original: a concurrent change is
// left in place and reported rollback_conflict, never clobbered.
// A crash or power loss between renames can still
// leave a partial set, and a writer racing the instant between
// re-verification and rename can still interleave — so results always
// report atomic_across_files: false plus a per-path status
// (committed|rolled_back|rollback_failed|rollback_conflict|
// not_attempted). Rename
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

// Fault-injection seams for tests; production code always uses the
// real rename, directory fsync and regular-file open.
var (
	atomicRename      = os.Rename
	atomicFsyncDir    = fsyncDir
	atomicOpenRegular = openRegular
)

type atomicPlan struct {
	path       string // resolved absolute path
	before     []byte
	after      []byte
	beforeSHA  string
	afterSHA   string
	mode       os.FileMode // permission bits (+sticky) to preserve
	info       os.FileInfo // validated identity/owner snapshot
	dev, ino   uint64
	identityOK bool
	// Validated metadata snapshot for re-verification (M1): full mode
	// including setuid/setgid/sticky, plus owner where the platform
	// exposes it. Drift since validation refuses the rename instead
	// of silently reverting a concurrent chmod/chown.
	validatedMode     os.FileMode
	uid, gid          uint32
	ownerOK           bool
	installedDev      uint64 // identity of the staged new temp, captured
	installedIno      uint64 // before its rename so rollback can verify
	installedIdentity bool   // the file at path is the one installed
	installedMode     os.FileMode
	installedUID      uint32
	installedGID      uint32
	installedOwnerOK  bool
	// shaInPlace is the sha256 of the content known to be at path
	// (would-be content for dry_run); "" when unknown, in which case
	// the result omits sha256 rather than reporting a false hash.
	shaInPlace   string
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
	// Re-check on the opened descriptor: setuid/setgid or a hard link
	// appearing between Lstat and open must not slip past validation.
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		f.Close()
		return nil, fmt.Errorf("%s has setuid/setgid bits; atomic_edit refuses it because rename install cannot preserve them safely", path)
	}
	if _, _, _, links, ok := statFields(info); ok && links > 1 {
		f.Close()
		return nil, fmt.Errorf("%s has %d hard links; atomic_edit refuses it because rename install would break the link relationship — use apply_patch to edit in place", path, links)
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
	uid, gid, _, _, ownerOK := statFields(info)
	return &atomicPlan{
		path: path, before: data, after: []byte(after),
		beforeSHA: beforeSHA, afterSHA: contentSHA256([]byte(after)),
		mode: info.Mode() & (os.ModePerm | os.ModeSticky), info: info,
		dev: dev, ino: ino, identityOK: identityOK,
		validatedMode: info.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky),
		uid:           uid, gid: gid, ownerOK: ownerOK,
		shaInPlace:   beforeSHA,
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

// atomicExpect is the exact state a path must still be in before a
// rename (commit: the validated original; rollback: the installed
// edit) for that rename to be safe.
type atomicExpect struct {
	sha        string
	dev, ino   uint64
	identityOK bool
	mode       os.FileMode // perm+setuid+setgid+sticky
	uid, gid   uint32
	ownerOK    bool
}

func atomicModeOctal(m os.FileMode) string {
	v := int(m.Perm())
	if m&os.ModeSetuid != 0 {
		v |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		v |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		v |= 0o1000
	}
	return fmt.Sprintf("%04o", v)
}

// checkAtomicMetadata verifies one stat snapshot (Lstat or opened
// descriptor) against exp: regular non-symlink, identity, full mode
// (perm+setuid+setgid+sticky), owner, and single link. since names
// the snapshot exp came from ("validation" or "commit").
func checkAtomicMetadata(p *atomicPlan, info os.FileInfo, exp atomicExpect, since string) error {
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%s was replaced by a non-regular file or symlink since %s", p.path, since)
	}
	if exp.identityOK {
		dev, ino, ok := fileIdentityOf(info)
		if !ok || dev != exp.dev || ino != exp.ino {
			return fmt.Errorf("%s was replaced since %s (different inode)", p.path, since)
		}
	}
	if got := info.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky); got != exp.mode {
		return fmt.Errorf("%s mode changed since %s: now %s, was %s", p.path, since, atomicModeOctal(got), atomicModeOctal(exp.mode))
	}
	if exp.ownerOK {
		uid, gid, _, _, ok := statFields(info)
		if !ok || uid != exp.uid || gid != exp.gid {
			return fmt.Errorf("%s owner changed since %s: now uid=%d gid=%d, was uid=%d gid=%d", p.path, since, uid, gid, exp.uid, exp.gid)
		}
	}
	if _, _, _, links, ok := statFields(info); ok && links > 1 {
		return fmt.Errorf("%s gained hard links since %s (%d links)", p.path, since, links)
	}
	return nil
}

// verifyAtomicCurrent proves the file at p.path is still exactly exp
// before a rename replaces it. Metadata is checked on the Lstat, on
// the opened descriptor (so a symlink/different-file swap between
// Lstat and open is caught by fd identity, not passed by a matching
// hash read through the link), and again on a re-Lstat after the
// content read (swap/chmod during the read). The residual race is
// only the instant between this returning and the rename.
// Returns the current content sha256 and whether it is known: known
// on success and on a pure content mismatch, unknown when the path
// no longer holds a verifiable regular file.
func verifyAtomicCurrent(p *atomicPlan, exp atomicExpect, since string) (string, bool, error) {
	linfo, err := os.Lstat(p.path)
	if err != nil {
		return "", false, fmt.Errorf("%s: %v", p.path, err)
	}
	if err := checkAtomicMetadata(p, linfo, exp, since); err != nil {
		return "", false, err
	}
	f, err := atomicOpenRegular(p.path, os.O_RDONLY, 0)
	if err != nil {
		return "", false, err
	}
	finfo, err := f.Stat()
	if err != nil {
		f.Close()
		return "", false, err
	}
	if err := checkAtomicMetadata(p, finfo, exp, since); err != nil {
		f.Close()
		return "", false, err
	}
	if ldev, lino, lok := fileIdentityOf(linfo); lok {
		if fdev, fino, fok := fileIdentityOf(finfo); fok && (ldev != fdev || lino != fino) {
			f.Close()
			return "", false, fmt.Errorf("%s was replaced while opening since %s (different inode)", p.path, since)
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxAtomicFileBytes+1))
	f.Close()
	if err != nil {
		return "", false, err
	}
	if len(data) > maxAtomicFileBytes {
		// Hash of a truncated read would be a false sha256; report
		// the change with the in-place hash unknown instead.
		return "", false, fmt.Errorf("%s has changed since %s: it now exceeds the 4 MiB atomic_edit per-file limit", p.path, since)
	}
	current := contentSHA256(data)
	if current != exp.sha {
		return current, true, fmt.Errorf("%s has changed since %s: its sha256 is now %s, not %s", p.path, since, current, exp.sha)
	}
	linfo, err = os.Lstat(p.path)
	if err != nil {
		return "", false, fmt.Errorf("%s: %v", p.path, err)
	}
	if err := checkAtomicMetadata(p, linfo, exp, since); err != nil {
		return "", false, err
	}
	return current, true, nil
}

// reverifyAtomic re-checks identity, mode, owner and content
// immediately before the commit rename, so a file changed since
// validation is never clobbered and a concurrent chmod/chown is
// never silently reverted by the stale staged mode/owner.
func reverifyAtomic(p *atomicPlan) error {
	exp := atomicExpect{
		sha: p.beforeSHA, dev: p.dev, ino: p.ino, identityOK: p.identityOK,
		mode: p.validatedMode, uid: p.uid, gid: p.gid, ownerOK: p.ownerOK,
	}
	current, known, err := verifyAtomicCurrent(p, exp, "validation")
	if err != nil {
		if known {
			p.shaInPlace = current
		} else {
			p.shaInPlace = ""
		}
		return fmt.Errorf("%v; not renamed. Read it again and retry", err)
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
// originals, newest first. Before each restore rename it verifies
// the path still holds exactly what this call installed (afterSHA,
// installed inode, mode, owner): a concurrent change is never
// clobbered — the file is left as-is, marked rollback_conflict, and
// the staged original is kept and named. A restore rename failure
// keeps the edited content (rollback_failed, sha256=afterSHA); a
// directory fsync failure after a successful restore rename is also
// rollback_failed but the original content is in place, so sha256
// reports beforeSHA — status and hash each tell their own truth.
func rollbackAtomic(plans []*atomicPlan, committed []int) {
	dirs := map[string]bool{}
	for i := len(committed) - 1; i >= 0; i-- {
		p := plans[committed[i]]
		exp := atomicExpect{
			sha: p.afterSHA, dev: p.installedDev, ino: p.installedIno,
			identityOK: p.installedIdentity, mode: p.installedMode,
			uid: p.installedUID, gid: p.installedGID, ownerOK: p.installedOwnerOK,
		}
		current, known, err := verifyAtomicCurrent(p, exp, "commit")
		if err != nil {
			p.status = "rollback_conflict"
			if known {
				p.shaInPlace = current
			} else {
				p.shaInPlace = ""
			}
			p.errText = fmt.Sprintf("rollback conflict: %v; concurrent change left in place, staged original kept at %s", err, p.origTmp)
			continue
		}
		if err := atomicRename(p.origTmp, p.path); err != nil {
			p.status = "rollback_failed"
			p.shaInPlace = p.afterSHA
			p.errText = fmt.Sprintf("rollback rename failed: %v; the edited content remains in place, staged original kept at %s", err, p.origTmp)
			continue
		}
		p.origTmp = ""
		p.status = "rolled_back"
		p.shaInPlace = p.beforeSHA
		dirs[nativeDir(p.path)] = true
	}
	for dir := range dirs {
		if err := atomicFsyncDir(dir); err != nil {
			for _, i := range committed {
				p := plans[i]
				if p.status == "rolled_back" && nativeDir(p.path) == dir {
					p.status = "rollback_failed"
					// Content truth stays beforeSHA; only
					// durability failed.
					p.shaInPlace = p.beforeSHA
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
		// sha256 reports the content known to be in place (or, for
		// dry_run, the would-be content), tracked per plan as
		// shaInPlace through commit/rollback/conflict. It is omitted
		// when unknown (e.g. path swapped for a symlink) rather than
		// reporting a hash that is not in place.
		entry := map[string]any{
			"path": p.path, "status": p.status,
			"previous_sha256": p.beforeSHA,
			"replacements":    p.replacements,
			"bytes_before":    len(p.before), "bytes_after": len(p.after),
		}
		if p.shaInPlace != "" {
			entry["sha256"] = p.shaInPlace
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
			p.shaInPlace = p.afterSHA
		}
		return protocol.JSONResult(atomicResult(in, plans)), nil
	}

	// Stage new content and original bytes for every file before the
	// first rename, so rollback never depends on re-reading a file
	// that may have changed.
	defer func() {
		for _, p := range plans {
			// A rollback_failed/rollback_conflict plan keeps its
			// staged original on disk and names it in the result;
			// everything else is removed so no temps leak.
			if p.status != "rollback_failed" && p.status != "rollback_conflict" {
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
		// Capture the staged temp's identity/mode/owner before the
		// rename: that is exactly what will be installed, and
		// rollback verifies against it (never a post-rename stat,
		// which a racing swap could poison).
		tmpInfo, err := os.Lstat(p.newTmp)
		if err != nil {
			commitErr, failedAt = fmt.Errorf("staging for %s vanished before rename: %w", p.path, err), i
			break
		}
		p.installedDev, p.installedIno, p.installedIdentity = fileIdentityOf(tmpInfo)
		p.installedMode = tmpInfo.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
		p.installedUID, p.installedGID, _, _, p.installedOwnerOK = statFields(tmpInfo)
		if err := atomicRename(p.newTmp, p.path); err != nil {
			commitErr, failedAt = fmt.Errorf("rename onto %s failed: %w", p.path, err), i
			break
		}
		p.newTmp = ""
		p.status = "committed"
		p.shaInPlace = p.afterSHA
		committed = append(committed, i)
		dirs[nativeDir(p.path)] = true
	}
	if commitErr == nil {
		for dir := range dirs {
			if err := atomicFsyncDir(dir); err != nil {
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
		rolled, failed, conflicts := 0, 0, 0
		for _, p := range plans {
			switch p.status {
			case "rolled_back":
				rolled++
			case "rollback_failed":
				failed++
			case "rollback_conflict":
				conflicts++
			}
		}
		out.Error = fmt.Sprintf("atomic_edit commit failed: %v. %d file(s) rolled back, %d rollback failure(s), %d rollback conflict(s) (concurrent change left in place); see per-path status. The multi-file edit is not a filesystem transaction (atomic_across_files: false)", commitErr, rolled, failed, conflicts)
		return out, nil
	}
	return protocol.JSONResult(atomicResult(in, plans)), nil
}
