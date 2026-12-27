//go:build linux

package docpack

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path"
	"strings"
	"unicode"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/worker"
	"golang.org/x/sys/unix"
)

var validStagedRoles = map[string]bool{
	"output": true, "variant": true, "sidecar": true, "overlay": true,
	"preview": true, "contact_sheet": true, "diff": true, "render": true,
	"manifest": true, "unflattened": true, "verify_render": true,
}

// validStagedRelPath requires an already-normalized relative path:
// "a//b", "a/./b", "./a", "a/b/", backslashes and control characters
// are rejected, so duplicate detection cannot be bypassed with an
// alias spelling of the same staged file (staging relpath minor).
// A name merely containing ".." as a substring ("a..b.png") is fine.
func validStagedRelPath(rel string) bool {
	if rel == "" || len(rel) > 512 || strings.HasPrefix(rel, "/") ||
		strings.Contains(rel, "\\") || path.Clean(rel) != rel {
		return false
	}
	for _, r := range rel {
		if unicode.IsControl(r) {
			return false
		}
	}
	for _, comp := range strings.Split(rel, "/") {
		if comp == "" || comp == "." || comp == ".." {
			return false
		}
	}
	return true
}

// readAndVerifyStagedFiles reads worker-produced staged files strictly
// beneath <docstoreDir>/jobs/<jobOrReqDir>/staging/ via pinned openat2
// descriptors (RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV,
// O_RDONLY|O_NONBLOCK|O_CLOEXEC), enforcing fstat regular file, nlink == 1,
// count/total-bytes caps, SHA-256 verification from that exact FD, label
// sanitization, and bounded media/derivative retention (never origin) (B3/M4).
func readAndVerifyStagedFiles(
	docstoreDir, jobOrReqDir string,
	files []worker.ProducedFile,
	maxCount int,
	maxTotalBytes int64,
	syncMode bool,
	san *Sanitizer,
) ([]docstore.ProducedBlob, *protocol.StructuredError) {
	if len(files) == 0 {
		return nil, nil
	}
	if maxCount > 0 && len(files) > maxCount {
		return nil, &protocol.StructuredError{
			ErrorCode: "resource_limit",
			Error:     "produced file count exceeds limit",
		}
	}
	if jobOrReqDir == "" || strings.ContainsAny(jobOrReqDir, "/\\\x00") || jobOrReqDir == "." || jobOrReqDir == ".." {
		return nil, &protocol.StructuredError{
			ErrorCode: "worker_crashed",
			Error:     "invalid staging directory identifier",
		}
	}

	// Pre-validate declared totals and unique relative paths before touching disk.
	seen := make(map[string]bool, len(files))
	var declaredTotal int64
	for _, pf := range files {
		if !validStagedRelPath(pf.RelPath) || seen[pf.RelPath] {
			return nil, &protocol.StructuredError{
				ErrorCode: "worker_crashed",
				Error:     "invalid or duplicate staged output path",
			}
		}
		seen[pf.RelPath] = true
		if pf.Role != "" && !validStagedRoles[pf.Role] {
			return nil, &protocol.StructuredError{
				ErrorCode: "worker_crashed",
				Error:     "invalid staged output role",
			}
		}
		if pf.Bytes < 0 || pf.Bytes > maxTotalBytes-declaredTotal {
			return nil, &protocol.StructuredError{
				ErrorCode: "resource_limit",
				Error:     "produced outputs exceed size cap",
			}
		}
		declaredTotal += pf.Bytes
	}

	// Pin docstore root -> jobs -> <jobOrReqDir> -> staging with RESOLVE_NO_SYMLINKS.
	dsFD, err := unix.Open(docstoreDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &protocol.StructuredError{
			ErrorCode: "worker_crashed",
			Error:     "docstore root is unavailable for staging verification",
		}
	}
	defer func() { _ = unix.Close(dsFD) }()

	dirHow := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	}
	jobsFD, err := unix.Openat2(dsFD, "jobs", dirHow)
	if err != nil {
		return nil, &protocol.StructuredError{
			ErrorCode: "worker_crashed",
			Error:     "worker jobs directory failed confinement check",
		}
	}
	defer func() { _ = unix.Close(jobsFD) }()

	jobFD, err := unix.Openat2(jobsFD, jobOrReqDir, dirHow)
	if err != nil {
		return nil, &protocol.StructuredError{
			ErrorCode: "worker_crashed",
			Error:     "worker job directory is missing or failed confinement check",
		}
	}
	defer func() { _ = unix.Close(jobFD) }()

	stagingFD, err := unix.Openat2(jobFD, "staging", dirHow)
	if err != nil {
		return nil, &protocol.StructuredError{
			ErrorCode: "worker_crashed",
			Error:     "worker staging directory is missing or failed confinement check",
		}
	}
	defer func() { _ = unix.Close(stagingFD) }()

	fileHow := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	}

	blobs := make([]docstore.ProducedBlob, 0, len(files))
	var actualTotal int64
	bySHA := map[string][]byte{}
	for _, pf := range files {
		fd, err := unix.Openat2(stagingFD, pf.RelPath, fileHow)
		if err != nil {
			return nil, &protocol.StructuredError{
				ErrorCode: "worker_crashed",
				Error:     "staged output file rejected by openat2 confinement",
			}
		}
		f := os.NewFile(uintptr(fd), "")
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			_ = f.Close()
			return nil, &protocol.StructuredError{
				ErrorCode: "worker_crashed",
				Error:     "failed inspecting staged output descriptor",
			}
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			_ = f.Close()
			return nil, &protocol.StructuredError{
				ErrorCode: "worker_crashed",
				Error:     "staged output is not a regular file",
			}
		}
		if st.Nlink != 1 {
			_ = f.Close()
			return nil, &protocol.StructuredError{
				ErrorCode: "worker_crashed",
				Error:     "staged output must not be hardlinked",
			}
		}
		if st.Size != pf.Bytes || st.Size < 0 || st.Size > maxTotalBytes-actualTotal {
			_ = f.Close()
			return nil, &protocol.StructuredError{
				ErrorCode: "worker_crashed",
				Error:     "staged output size does not match frame declaration or cap",
			}
		}
		// Exact-size buffer (declared size already capped and fstat-
		// verified); duplicate content reuses the first copy instead
		// of retaining one allocation per produced file (memory minor).
		data := make([]byte, pf.Bytes)
		_, rerr := io.ReadFull(f, data)
		var extra [1]byte
		if rerr == nil {
			if n, _ := f.Read(extra[:]); n > 0 {
				rerr = io.ErrUnexpectedEOF
			}
		}
		_ = f.Close()
		if rerr != nil {
			return nil, &protocol.StructuredError{
				ErrorCode: "worker_crashed",
				Error:     "failed reading staged output file from descriptor",
			}
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != pf.SHA256 {
			return nil, &protocol.StructuredError{
				ErrorCode: "worker_crashed",
				Error:     "staged output failed sha256 verification",
			}
		}
		if prev, dup := bySHA[pf.SHA256]; dup {
			data = prev
		} else {
			bySHA[pf.SHA256] = data
		}
		actualTotal += pf.Bytes

		role := pf.Role
		if role == "" {
			role = "output"
		}
		// M4: worker-produced outputs NEVER receive indefinite origin retention.
		// Sync read/render outputs strictly receive ephemeral read_cache (or
		// ephemeral_sensitive); async outputs receive derivative (or
		// ephemeral_sensitive for previews/overlays).
		var ret string
		if syncMode {
			if pf.Retention == docstore.RetentionEphemeralSensitive || role == "preview" || role == "overlay" {
				ret = docstore.RetentionEphemeralSensitive
			} else {
				ret = docstore.RetentionReadCache
			}
		} else {
			if pf.Retention == docstore.RetentionEphemeralSensitive || role == "preview" || role == "overlay" {
				ret = docstore.RetentionEphemeralSensitive
			} else {
				ret = docstore.RetentionDerivative
			}
		}

		label := san.SanitizeProducedLabel(pf.Label)

		blobs = append(blobs, docstore.ProducedBlob{
			Data:       data,
			MediaType:  san.SanitizeMediaType(pf.MediaType),
			Role:       role,
			Label:      label,
			Retention:  ret,
			ExpectedID: "sha256:" + pf.SHA256,
		})
	}
	return blobs, nil
}
