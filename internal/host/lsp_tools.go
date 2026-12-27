package host

// LSP host tools (PLAN2-OPUS 5.5): lsp_status, lsp_diagnostics,
// lsp_navigate, lsp_rename. Opt-in per instance via lsp.enabled in
// config.json (disabled by default: neither advertised nor callable).
// Rename writes nothing inside internal/lsp and commits through the
// U2 engine (planContent + commitAtomicPlans) holding filesMu for the
// commit step only.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/deepyeet/remote-mcp/internal/lsp"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/repofiles"
)

const errLSPNotEnabled = "not enabled on this instance; set lsp.enabled in config.json"

func (r *Runtime) lspManager() *lsp.Manager {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lsp
}

type LSPDiagnosticsInput struct {
	Path       string   `json:"path,omitempty"`
	Cwd        string   `json:"cwd,omitempty"`
	Language   string   `json:"language,omitempty"`
	Paths      []string `json:"paths,omitempty"`
	Severity   string   `json:"severity,omitempty"`
	MaxResults *int     `json:"max_results,omitempty"`
}

type LSPNavigateInput struct {
	Action     string `json:"action"`
	Path       string `json:"path,omitempty"`
	Line       *int   `json:"line,omitempty"`
	Symbol     string `json:"symbol,omitempty"`
	Column     *int   `json:"column,omitempty"`
	Query      string `json:"query,omitempty"`
	Language   string `json:"language,omitempty"`
	Cwd        string `json:"cwd,omitempty"`
	MaxResults *int   `json:"max_results,omitempty"`
}

type LSPRenameInput struct {
	Path     string `json:"path"`
	Line     int    `json:"line"`
	Symbol   string `json:"symbol,omitempty"`
	Column   *int   `json:"column,omitempty"`
	Language string `json:"language,omitempty"`
	NewName  string `json:"new_name"`
	DryRun   bool   `json:"dry_run,omitempty"`
	Cwd      string `json:"cwd,omitempty"`
}

func (r *Runtime) lspStatus(ctx context.Context) (protocol.Result, error) {
	mgr := r.lspManager()
	if mgr == nil {
		return protocol.Result{}, errors.New(errLSPNotEnabled)
	}
	return protocol.JSONResult(mgr.Status(ctx)), nil
}

func (r *Runtime) lspDiagnostics(ctx context.Context, in LSPDiagnosticsInput) (protocol.Result, error) {
	mgr := r.lspManager()
	if mgr == nil {
		return protocol.Result{}, errors.New(errLSPNotEnabled)
	}
	maxRes, err := bounds(in.MaxResults, 50, 1, 1000, "max_results")
	if err != nil {
		return protocol.Result{}, err
	}
	if len(in.Paths) > 64 {
		return protocol.Result{}, errors.New("paths must contain at most 64 entries")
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
			return protocol.Result{}, fmt.Errorf("lsp_diagnostics requires a git repository: %s is not inside one", dir)
		}
		return protocol.Result{}, err
	}

	resolvedPaths := make([]string, 0, len(in.Paths))
	for _, p := range in.Paths {
		if p == "" {
			return protocol.Result{}, errors.New("paths entries must not be empty")
		}
		rp, err := r.path(p, in.Cwd)
		if err != nil {
			return protocol.Result{}, err
		}
		resolvedPaths = append(resolvedPaths, rp)
	}

	lang := in.Language
	if lang == "" {
		if !info.IsDir() {
			lang = languageFromExt(abs)
		}
		if lang == "" && len(resolvedPaths) > 0 {
			lang = languageFromExt(resolvedPaths[0])
		}
		if lang == "" {
			lang, err = detectRepoLanguage(ctx, root)
			if err != nil {
				return protocol.Result{}, err
			}
		}
	}

	res, err := mgr.Diagnostics(ctx, root, lang, lsp.DiagQuery{
		Paths:      resolvedPaths,
		Severity:   in.Severity,
		MaxResults: maxRes,
	})
	if err != nil {
		return protocol.Result{}, err
	}
	return protocol.JSONResult(res), nil
}

func (r *Runtime) lspNavigate(ctx context.Context, in LSPNavigateInput) (protocol.Result, error) {
	mgr := r.lspManager()
	if mgr == nil {
		return protocol.Result{}, errors.New(errLSPNotEnabled)
	}
	maxRes, err := bounds(in.MaxResults, 50, 1, 500, "max_results")
	if err != nil {
		return protocol.Result{}, err
	}

	var absPath string
	var dir string
	if in.Path != "" {
		absPath, err = r.path(in.Path, in.Cwd)
		if err != nil {
			return protocol.Result{}, err
		}
		info, err := os.Stat(absPath)
		if err != nil {
			return protocol.Result{}, err
		}
		dir = absPath
		if !info.IsDir() {
			dir = filepath.Dir(absPath)
		}
	} else {
		dir, err = r.path(".", in.Cwd)
		if err != nil {
			return protocol.Result{}, err
		}
	}

	root, err := repofiles.Root(ctx, dir)
	if err != nil {
		if errors.Is(err, repofiles.ErrNotRepo) {
			return protocol.Result{}, fmt.Errorf("lsp_navigate requires a git repository: %s is not inside one", dir)
		}
		return protocol.Result{}, err
	}

	lang := in.Language
	if in.Action == lsp.ActionWorkspaceSymbols && lang == "" && absPath == "" {
		if detected, derr := detectRepoLanguage(ctx, root); derr == nil {
			lang = detected
		}
	}

	line := 0
	if in.Line != nil {
		line = *in.Line
	}
	col := 0
	if in.Column != nil {
		col = *in.Column
	}

	res, err := mgr.Navigate(ctx, root, lsp.NavQuery{
		Action:     in.Action,
		Language:   lang,
		Path:       absPath,
		Line:       line,
		Column:     col,
		Symbol:     in.Symbol,
		Query:      in.Query,
		MaxResults: maxRes,
	})
	if err != nil {
		return protocol.Result{}, err
	}
	return protocol.JSONResult(res), nil
}

func (r *Runtime) lspRename(ctx context.Context, in LSPRenameInput) (protocol.Result, error) {
	mgr := r.lspManager()
	if mgr == nil {
		return protocol.Result{}, errors.New(errLSPNotEnabled)
	}
	if in.Path == "" {
		return protocol.Result{}, errors.New("path must not be empty")
	}
	absPath, err := r.path(in.Path, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	info, err := os.Stat(absPath)
	if err != nil {
		return protocol.Result{}, err
	}
	if info.IsDir() {
		return protocol.Result{}, fmt.Errorf("%s is a directory; lsp_rename requires a source file", absPath)
	}
	root, err := repofiles.Root(ctx, filepath.Dir(absPath))
	if err != nil {
		if errors.Is(err, repofiles.ErrNotRepo) {
			return protocol.Result{}, fmt.Errorf("lsp_rename requires a git repository: %s is not inside one", filepath.Dir(absPath))
		}
		return protocol.Result{}, err
	}

	col := 0
	if in.Column != nil {
		col = *in.Column
	}

	// Plan rename through the language server WITHOUT holding filesMu;
	// Manager.Rename writes nothing to disk.
	edits, matches, err := mgr.Rename(ctx, root, lsp.RenameQuery{
		Path:     absPath,
		Line:     in.Line,
		Column:   col,
		Symbol:   in.Symbol,
		Language: in.Language,
		NewName:  in.NewName,
	})
	if err != nil {
		return protocol.Result{}, err
	}

	// Hold filesMu for the U2 commit step only.
	r.filesMu.Lock()
	defer r.filesMu.Unlock()
	if err := ctx.Err(); err != nil {
		return protocol.Result{}, err
	}
	plans := make([]*atomicPlan, 0, len(edits))
	for _, e := range edits {
		p, err := r.planContent(e.Path, e.BeforeSHA, e.After, e.Replacements)
		if err != nil {
			return protocol.Result{}, err
		}
		plans = append(plans, p)
	}
	res, err := r.commitAtomicPlans(plans, in.DryRun)
	if err != nil {
		return protocol.Result{}, err
	}

	// Result has the atomic_edit shape plus unrenamed_matches.
	var payload map[string]any
	if err := json.Unmarshal(res.Data, &payload); err != nil {
		return protocol.Result{}, err
	}
	if matches == nil {
		matches = []lsp.Match{}
	}
	payload["unrenamed_matches"] = matches
	encoded, err := json.Marshal(payload)
	if err != nil {
		return protocol.Result{}, err
	}
	res.Data = encoded
	return res, nil
}

func languageFromExt(p string) string {
	switch strings.ToLower(path.Ext(filepath.ToSlash(p))) {
	case ".go":
		return "go"
	case ".py", ".pyi":
		return "python"
	case ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs":
		return "typescript"
	default:
		return ""
	}
}

// detectRepoLanguage picks a single language for root when the caller
// omitted language. Project marker files at root take precedence; if
// ambiguous or absent it falls back to snapshot file extensions and
// fails closed when more than one language is present.
func detectRepoLanguage(ctx context.Context, root string) (string, error) {
	markers := map[string][]string{
		"go":         {"go.mod", "go.work"},
		"python":     {"pyrightconfig.json", "pyproject.toml", "setup.py", "setup.cfg"},
		"typescript": {"tsconfig.json", "jsconfig.json", "package.json"},
	}
	foundMarkers := []string{}
	for _, lang := range []string{"go", "python", "typescript"} {
		for _, m := range markers[lang] {
			if info, err := os.Stat(filepath.Join(root, m)); err == nil && info.Mode().IsRegular() {
				foundMarkers = append(foundMarkers, lang)
				break
			}
		}
	}
	if len(foundMarkers) == 1 {
		return foundMarkers[0], nil
	}
	if len(foundMarkers) > 1 {
		return "", fmt.Errorf("multiple languages detected in %s (%s); pass language explicitly", root, strings.Join(foundMarkers, ", "))
	}

	snap, err := repofiles.Take(ctx, root)
	if err != nil {
		return "", err
	}
	langs := map[string]bool{}
	for _, f := range snap.Files {
		if l := languageFromExt(f.Rel); l != "" {
			langs[l] = true
		}
	}
	if len(langs) == 1 {
		for l := range langs {
			return l, nil
		}
	}
	if len(langs) == 0 {
		return "", fmt.Errorf("no supported language files found in %s; pass language explicitly (go, python, typescript)", root)
	}
	names := make([]string, 0, len(langs))
	for l := range langs {
		names = append(names, l)
	}
	sort.Strings(names)
	return "", fmt.Errorf("multiple languages found in %s (%s); pass language explicitly", root, strings.Join(names, ", "))
}
