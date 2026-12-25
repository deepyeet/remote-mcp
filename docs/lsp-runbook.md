# Language Server (LSP) Operator Runbook

This runbook covers installing, enabling, operating, and rolling back the
opt-in language-server tools (`lsp_status`, `lsp_diagnostics`, `lsp_navigate`,
`lsp_rename`) on a `remote-mcp` host.

## Security Model and Plain Limitations

- **`lsp.allowed_roots` is the real trust boundary.** Starting a language server
  on a directory can run build metadata, analysis, or project tooling tied to
  that tree. Only list directories containing trusted repositories and
  worktrees, such as:
  - `/home/muse/workspace/dev/repos`
  - `/home/muse/workspace/dev/worktrees`
  - **Never** list `/tmp`, `/`, or the home directory itself (`/home/muse`).
    `remote-mcp` fails startup if `lsp.allowed_roots` contains `/`, the home
    directory, a relative path, or a missing path, or if `lsp.enabled` is `true`
    with an empty `allowed_roots`.
  - Every requested repository root is resolved through symlinks and matched by
    whole path components (a sibling directory such as `repos-evil` or a symlink
    escaping an allowed root is refused).
- **Network access is NOT blocked for language server child processes.**
  Linux unprivileged network namespaces (`PrivateNetwork=yes`,
  `bwrap --unshare-net`) do not isolate on this host. Offline environment
  settings (`GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`,
  `GOFLAGS=-mod=readonly`, `npm_config_offline=true`) are **best effort** only.
- **Child environment is built from scratch:** only `HOME`, `USER`, `LANG`, a
  fixed `PATH`, and per-language offline/memory variables are passed. No other
  environment variables from `remote-mcp` are inherited.
- **Binary safety:** configured server binaries are checked at `lsp_status` and
  again at every spawn: after resolving symlinks they must be regular files
  owned by the service user or `root`, executable, and not writable by group or
  others.
- **Python interpreter:** `basedpyright` always runs with `/usr/bin/python3`
  (never a repository's `.venv/bin/python3`); repository `.venv`
  `site-packages` directories are passed read-only as `extraPaths`.
- **No server-initiated writes:** `workspace/applyEdit` is always refused with
  an error response. `lsp_rename` refuses resource operations, edits outside
  the repository or snapshot, symlinks, and overlapping edits, and commits
  exclusively through the hash-guarded U2 commit engine (`atomic_edit`).
- **Audit logging:** `query`, `symbol`, `new_name`, diagnostic messages, hover
  text, source snippets, and server stderr never reach the audit log or server
  log. Error prose is withheld for all four `lsp_*` tools.

## Raspberry Pi Policy

Leave `lsp` **disabled** on Raspberry Pi nodes (`"lsp": {"enabled": false, ...}`
or omit the block). `gopls` uses 530–900 MiB on small repositories and Pi
kernels commonly ship with the cgroup memory controller disabled.

## Pinned Operator Install Commands

`remote-mcp` never downloads or installs language servers. A missing binary is
not a startup error (`lsp_status` reports `present: false` and the install
command). Install pinned versions manually on `juju-vm`:

- **Go (`gopls v0.25.0`):**
  ```sh
  GOBIN=$HOME/.local/bin go install golang.org/x/tools/gopls@v0.25.0
  ```
- **Python (`basedpyright@1.40.3`):**
  ```sh
  npm install --prefix ~/.local/lib/lsp --ignore-scripts basedpyright@1.40.3
  ```
- **TypeScript / JavaScript (`typescript@7.1.2`, native `tsc --lsp`):**
  ```sh
  npm install --prefix ~/.local/lib/lsp --ignore-scripts typescript@7.1.2
  ```

Verify binaries are owned by `muse` and not group/world-writable (`chmod go-w`
if needed).

## Memory Limits and Process Cleanup

On Linux, `remote-mcp` probes once on first server start whether
`systemd-run --user --scope --collect -p MemoryMax=<cap>M -p MemorySwapMax=0 -p TasksMax=256`
actually enforces `memory.max` in the kernel.

- If enforced: instances spawn in transient scopes (`memory_limit: "cgroup"`).
- Otherwise: a 5-second RSS watchdog sums process-group resident memory from
  `/proc` and kills the process group at `max_rss_mb` (`memory_limit: "watchdog"`).
- All three pinned servers exit immediately on stdin EOF, so a crash of
  `remote-mcp` cleans up transient scopes; graceful shutdown sends
  `shutdown`/`exit`, closes stdin, kills the process group, and reaps it.

## Enabling LSP on an Instance

1. Ensure the `remote-mcp` binary includes U4 and the pinned servers above are
   installed.
2. Add the `lsp` block to `config.json` (mode `0600`) with `"enabled": true`
   and explicit `allowed_roots`:
   ```json
   "lsp": {
     "enabled": true,
     "allowed_roots": [
       "/home/muse/workspace/dev/repos",
       "/home/muse/workspace/dev/worktrees"
     ],
     "max_instances": 2,
     "idle_timeout_seconds": 600,
     "max_rss_mb": 1536,
     "servers": {
       "go": "/home/muse/.local/bin/gopls",
       "python": "/home/muse/.local/lib/lsp/node_modules/.bin/basedpyright-langserver",
       "typescript": "/home/muse/.local/lib/lsp/node_modules/.bin/tsc"
     }
   }
   ```
3. Restart `remote-mcp.service`.
4. Update `client.py` and `connector.json` together (adding `lsp_status`,
   `lsp_diagnostics`, `lsp_navigate`, `lsp_rename` to the connector's `tools`
   allowlist) and promote the updated CLI (`mcp`, `mcp_lib.py`).
5. Verify with `vm lsp status` (starts nothing; reports `enabled=True` and
   `usable=True` for installed languages).

## Disabling and Rollback

- **Disable without binary rollback:** set `"lsp": {"enabled": false, ...}` in
  `config.json` and restart `remote-mcp.service`. All four `lsp_*` tools
  immediately stop being advertised and callable.
- **Rolling back to an older `remote-mcp` binary (CRITICAL):** the config
  decoder rejects unknown JSON fields. **Remove the entire `lsp` block (and any
  `lsp_*` entries in `disabled_tools`) from `config.json` BEFORE restoring an
  older `remote-mcp` binary**, or the old binary will fail to start.
- **Rolling back the client:** restore `bin/client.py.prev` and
  `connector.json.prev` **together** as a pair (an older `client.py` with a
  newer `connector.json` naming `lsp_*` fails allowlist validation and disables
  the connector), then stop the running daemon (`client.py daemon-stop`).
