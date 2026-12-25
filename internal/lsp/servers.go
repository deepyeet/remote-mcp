package lsp

// The server table: how each language server is run, what it is told,
// and how an operator installs it. This package never installs or
// downloads anything.

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

type language struct {
	name string
	// ids maps a file extension to the LSP languageId.
	ids  map[string]string
	args []string
	// install is the command an operator runs; only shown, never run.
	install string
	// dollar lets "$" appear in identifiers.
	dollar bool
	// env is the environment on top of the base one, for an instance
	// capped at capMiB of memory.
	env func(capMiB int64) []string
	// settings returns the initializationOptions (nil for none) and the
	// answers to workspace/configuration by section.
	settings func(root string) (initOptions any, sections map[string]any)
	// project reports whether a file name configures the project, so
	// that changing it can change diagnostics elsewhere.
	project func(base string) bool
}

// languageNames lists the served languages in display order.
var languageNames = []string{"go", "python", "typescript"}

var languages = map[string]*language{
	"go": {
		name:    "go",
		ids:     map[string]string{".go": "go"},
		args:    []string{"serve"},
		install: "GOBIN=$HOME/.local/bin go install golang.org/x/tools/gopls@v0.25.0",
		env: func(capMiB int64) []string {
			return []string{
				"GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local",
				"GOPACKAGESDRIVER=off", "GOENV=off", "GOFLAGS=-mod=readonly",
				"CGO_ENABLED=0",
				fmt.Sprintf("GOMEMLIMIT=%dMiB", capMiB*3/4),
			}
		},
		// gopls reads the same map both as initializationOptions and
		// as the answer for its "gopls" configuration section.
		settings: func(string) (any, map[string]any) {
			opts := map[string]any{"pullDiagnostics": true}
			return opts, map[string]any{"gopls": opts}
		},
		project: func(base string) bool {
			switch base {
			case "go.mod", "go.sum", "go.work", "go.work.sum":
				return true
			}
			return false
		},
	},
	"python": {
		name:    "python",
		ids:     map[string]string{".py": "python", ".pyi": "python"},
		args:    []string{"--stdio"},
		install: "npm install --prefix ~/.local/lib/lsp --ignore-scripts basedpyright@1.40.3",
		env: func(capMiB int64) []string {
			return []string{fmt.Sprintf("NODE_OPTIONS=--max-old-space-size=%d", capMiB*3/4)}
		},
		settings: pythonSettings,
		project: func(base string) bool {
			switch base {
			case "pyrightconfig.json", "pyproject.toml", "setup.py", "setup.cfg", "requirements.txt":
				return true
			}
			return false
		},
	},
	"typescript": {
		name: "typescript",
		ids: map[string]string{
			".ts": "typescript", ".mts": "typescript", ".cts": "typescript",
			".tsx": "typescriptreact",
			".js":  "javascript", ".mjs": "javascript", ".cjs": "javascript",
			".jsx": "javascriptreact",
		},
		args:    []string{"--lsp", "--stdio"},
		install: "npm install --prefix ~/.local/lib/lsp --ignore-scripts typescript@7.1.2",
		dollar:  true,
		// Offline npm is what keeps automatic type acquisition from
		// downloading anything.
		env: func(int64) []string { return []string{"npm_config_offline=true"} },
		// The server needs no settings.
		settings: func(string) (any, map[string]any) { return nil, nil },
		project: func(base string) bool {
			return base == "package.json" || base == "jsconfig.json" ||
				(strings.HasPrefix(base, "tsconfig") && strings.HasSuffix(base, ".json"))
		},
	},
}

// lookupLanguage normalizes a language name. "javascript" is served by
// the typescript server. Unknown names are an error, never a guess.
func lookupLanguage(name string) (*language, error) {
	if name == "javascript" {
		name = "typescript"
	}
	if l, ok := languages[name]; ok {
		return l, nil
	}
	return nil, fmt.Errorf("unknown language %q (go, python, typescript or javascript)", capString(name, 40))
}

// languageForPath derives the language from a file's extension, or
// returns nil.
func languageForPath(p string) *language {
	ext := filepath.Ext(p)
	for _, name := range languageNames {
		if _, ok := languages[name].ids[ext]; ok {
			return languages[name]
		}
	}
	return nil
}

// owns reports whether the slash-separated file belongs to l.
func (l *language) owns(rel string) bool {
	_, ok := l.ids[path.Ext(rel)]
	return ok
}

// pythonSettings configures basedpyright, which takes its settings
// from workspace/configuration. The interpreter is always the system
// one: running the repository's own would run a repo-supplied binary.
// The repository's .venv packages are only read, as extra search paths.
func pythonSettings(root string) (any, map[string]any) {
	analysis := map[string]any{
		"diagnosticMode":         "openFilesOnly",
		"autoSearchPaths":        true,
		"useLibraryCodeForTypes": true,
		"extraPaths":             venvSitePackages(root),
	}
	if !repoSetsTypeChecking(root) {
		analysis["typeCheckingMode"] = "basic"
	}
	python := map[string]any{"pythonPath": "/usr/bin/python3", "analysis": analysis}
	based := map[string]any{"analysis": analysis}
	return nil, map[string]any{
		"python": python, "python.analysis": analysis,
		"basedpyright": based, "basedpyright.analysis": analysis,
		"pyright": based, "pyright.analysis": analysis,
	}
}

func venvSitePackages(root string) []string {
	out := []string{}
	for _, pattern := range []string{
		".venv/lib/python*/site-packages",
		".venv/lib64/python*/site-packages",
		".venv/Lib/site-packages",
	} {
		// root is matched literally; only the pattern is a glob.
		matches, err := filepath.Glob(filepath.Join(globEscape(root), filepath.FromSlash(pattern)))
		if err != nil {
			continue
		}
		for _, m := range matches {
			if info, err := os.Stat(m); err == nil && info.IsDir() {
				out = append(out, m)
			}
		}
	}
	return out
}

func globEscape(p string) string {
	if filepath.Separator == '\\' {
		return p // backslash is the separator, so it cannot escape
	}
	return strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`).Replace(p)
}

// repoSetsTypeChecking reports whether the repository's own pyright
// configuration chooses a type checking mode.
func repoSetsTypeChecking(root string) bool {
	if data, ok := readSmall(filepath.Join(root, "pyrightconfig.json")); ok {
		if strings.Contains(data, `"typeCheckingMode"`) {
			return true
		}
	}
	data, ok := readSmall(filepath.Join(root, "pyproject.toml"))
	if !ok {
		return false
	}
	inPyright := false
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			inPyright = strings.HasPrefix(line, "[tool.pyright") || strings.HasPrefix(line, "[tool.basedpyright")
			continue
		}
		if inPyright && strings.HasPrefix(line, "typeCheckingMode") {
			return true
		}
	}
	return false
}

// readSmall reads a regular file of at most 1 MiB.
func readSmall(p string) (string, bool) {
	data, err := readRegular(p, 1<<20)
	if err != nil {
		return "", false
	}
	return string(data), true
}

// serverVersion reduces serverInfo.version to a short line. gopls puts
// a JSON build description there.
func serverVersion(v string) string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "{") {
		var build struct {
			Version string
			Main    struct{ Version string }
		}
		if json.Unmarshal([]byte(v), &build) == nil {
			if build.Main.Version != "" {
				v = build.Main.Version
			} else if build.Version != "" {
				v = build.Version
			}
		}
	}
	if i := strings.IndexAny(v, "\r\n"); i >= 0 {
		v = v[:i]
	}
	return capString(v, 100)
}
