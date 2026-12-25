package host

// code_search: ranked multi-word lookup over a git repository, from
// the in-memory index in internal/codeidx. Opt-in per instance
// (code_index.enabled in config.json); disabled by default, in which
// case the tool is neither advertised nor callable. The query, glob
// and snippets never reach the audit log: SummarizeArgs redacts
// query/glob by default and error prose for this tool is withheld
// (internal/server/audit_error.go).

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/deepyeet/remote-mcp/internal/codeidx"
	"github.com/deepyeet/remote-mcp/internal/lsp"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/repofiles"
)

// Features gates opt-in tool groups, separate from disabled_tools
// (which still wins). Set once at startup from config; see
// PLAN2-OPUS 4.4.
type Features struct {
	CodeIndex bool
	LSP       bool
	LSPConfig lsp.Config
}

// SetFeatures applies the feature gates. Enabling a feature creates
// its manager; disabling closes and drops it.
func (r *Runtime) SetFeatures(f Features) {
	r.mu.Lock()
	r.features = f
	if f.CodeIndex && r.codeIdx == nil {
		r.codeIdx = codeidx.NewManager(codeidx.Options{})
	}
	if !f.CodeIndex && r.codeIdx != nil {
		r.codeIdx.Close()
		r.codeIdx = nil
	}
	oldLSP := r.lsp
	if f.LSP {
		r.lsp = lsp.NewManager(f.LSPConfig)
	} else {
		r.lsp = nil
	}
	r.mu.Unlock()
	if oldLSP != nil {
		oldLSP.Close()
	}
}

type CodeSearchInput struct {
	Query      string `json:"query"`
	Path       string `json:"path,omitempty"`
	Cwd        string `json:"cwd,omitempty"`
	Glob       string `json:"glob,omitempty"`
	MaxResults *int   `json:"max_results,omitempty"`
	MaxBytes   *int   `json:"max_bytes,omitempty"`
}

func (r *Runtime) codeSearch(ctx context.Context, in CodeSearchInput) (protocol.Result, error) {
	r.mu.Lock()
	manager := r.codeIdx
	r.mu.Unlock()
	if manager == nil {
		return protocol.Result{}, errors.New("not enabled on this instance; set code_index.enabled in config.json")
	}
	if len(in.Query) < 1 || len(in.Query) > 512 {
		return protocol.Result{}, errors.New("query must be between 1 and 512 bytes")
	}
	if len(in.Glob) > 1024 {
		return protocol.Result{}, errors.New("glob must be at most 1024 bytes")
	}
	maxResults, err := bounds(in.MaxResults, 10, 1, 50, "max_results")
	if err != nil {
		return protocol.Result{}, err
	}
	maxBytes, err := bounds(in.MaxBytes, 16384, 1024, 65536, "max_bytes")
	if err != nil {
		return protocol.Result{}, err
	}
	target := in.Path
	if target == "" {
		target = "."
	}
	abs, err := r.path(target, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return protocol.Result{}, err
	}
	dir := abs
	if !info.IsDir() {
		dir = filepath.Dir(abs)
	}
	root, err := repofiles.Root(ctx, dir)
	if err != nil {
		if errors.Is(err, repofiles.ErrNotRepo) {
			return protocol.Result{}, fmt.Errorf(
				"code_search needs a git repository: %s is not inside one; use search for exact text or regular expressions outside a repository", dir)
		}
		return protocol.Result{}, err
	}
	// Restrict to the named file/directory inside the repo, if any.
	// Resolve symlinks first so the prefix is in repo terms. A path
	// that resolves outside the root (a symlink into another tree)
	// is an error, never a silent widening to the whole repository:
	// the caller asked for a restriction, and snippets are the
	// exposure surface. The one exception is the default target
	// ("." in cwd, no path named): cwd inside the repo resolves
	// inside by construction, and cwd at the root means no prefix.
	prefix := ""
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return protocol.Result{}, err
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil {
		return protocol.Result{}, err
	}
	switch {
	case rel == ".":
		// The repository root itself: no restriction.
	case rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)):
		return protocol.Result{}, fmt.Errorf(
			"code_search path %s resolves outside the repository at %s; name a path inside the repository, or omit path to search the whole repository", target, root)
	default:
		prefix = filepath.ToSlash(rel)
	}
	res, err := manager.Search(ctx, root, codeidx.Query{
		Text:       in.Query,
		Glob:       in.Glob,
		Prefix:     prefix,
		MaxResults: maxResults,
		MaxBytes:   maxBytes,
	})
	if err != nil {
		return protocol.Result{}, err
	}
	return protocol.JSONResult(res), nil
}
