# Spawn brief header (paste at top of every subagent brief)
- Hosts: dev/build/test on juju-vm; Pi = services only. Never edit
  Muse VM mirrors (read-only inventory).
- `vm` below = `~/workspace/bin/vm` (not on PATH; use the full path).
  Full words lead; aliases (x/r/s/g/e/w/...) are kept, not taught.

## Tool card (core first; `@repo` = this brief's repo/worktree name,
## `@repo[/sub]` sets cwd, no cd, warns if behind its upstream)
```
vm @repo exec go test ./...           # argv-safe; one quoted arg = shell string
vm @repo read path/to/file.go:10-40   # --sha adds whole-file hash (stderr)
vm @repo write path/to/new.go <<'MCP_EOF'   # create-only; overwrite/append exist
...content...
MCP_EOF
vm @repo edit path/to/file.go 'old' 'new'   # exact, count 1; multiline: stdin @@@OLD@@@/@@@NEW@@@ blocks
vm @repo search 'pattern' internal/   # RE2 regex; -F = exact string
vm @repo code-search rollback concurrent write   # ranked "where/how" (code_search)
vm @repo lsp references internal/x.go:42 Symbol   # diagnostics [paths]; rename x.go:42 old new --dry-run
vm @repo atomic-edit --dry-run <<'MCP_EOF'   # multi-file (atomic_edit); drop --dry-run to apply
{"files":[{"path":"a.go","expected_sha256":"<from read --sha>","edits":[{"old_string":"old","new_string":"new"}]}]}
MCP_EOF
vm @repo git status                   # structured; also git log|diff
vm tools NAME                         # schema/example; vm repos list = @names
```
Where/how questions: code-search. Exact text: search -F. Symbols/
rename/diagnostics: lsp. Several files together: atomic-edit. Shell
via exec is fine for builds/tests; do not read through sed/cat when
read/search fits. No @repo: `vm --cwd DIR exec ...` or `VM_CWD`.

- Quota/waiting: `vm bridge usage` before bridge rounds. Wait with
  `vm wait unit|port|file|bridge --turn <id>` or background handoff;
  no sleep-polling, no sleep as a progress proxy, no long sleep before
  a cheap check. A bounded wait to a known reset/event is allowed
  only when this brief states why and what happens after.
- Git: one worktree per task; fetch first, branch from `origin/main`,
  never shared local main as base or scratchpad. Stacked commits on
  the named branch; push early when authorized (unpushed = invisible);
  no bundle-transfer. Pre-merge, list ride-along
  commits; merge/install only if the brief names it.
- Scope: named files only; Muse VM docs are proposed in templates,
  not edited live. Checkpoint STATE each step; report commits,
  tests run, and blockers in full sentences.
