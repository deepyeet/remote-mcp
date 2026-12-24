# remote-mcp

Native MCP tools for one OS account on the Raspberry Pi (`muse`), served as
its own tailnet node via [tsnet](https://tailscale.com/docs/features/tsnet).
No LAN or loopback listener in production, no Hub, no auto-update.

Forked from [soren-labs/rmc](https://github.com/soren-labs/hostmcp) (MIT,
see LICENSE) at audited commit `fa0d4cb`. Kept: the host tool layer
(`exec_command` with PTY/non-PTY sessions, `write_stdin`,
`list_processes`/`terminate_process`, `read`, `search`, `write_file`,
`move_path`, `apply_patch`, `view_image`, `device_info`) and the MCP SDK
mapping. Deleted, not disabled: Hub, node/WebSocket enrollment,
invitations, OAuth, Cloudflare Access, multi-device routing,
`transfer_file`, the connect/call client, service installers, and the
signed auto-updater (upstream default-on; deleting it removes the
upstream signing key's path to code execution here). Future upstream
merges are new untrusted code: re-audit before taking them.

## Security model, honestly

- A valid credential grants the **full authority of the `muse` account**:
  any command, any file that account can reach. No command or directory
  allowlist, by design. The boundaries are the account itself (no sudo),
  the tailnet ACL, and the two auth factors below.
- Auth factor 1: bearer token, checked in constant time against a
  SHA-256 hash in a `0600` config. Plaintext exists only in Muse's
  credential vault, never on the Pi. Missing/permissive config fails
  startup.
- Auth factor 2: tsnet WhoIs caller allowlist (`node:`/`user:`/`tag:`
  entries in config), fail closed. A leaked token is useless from a
  node that is not allowlisted.
- Every tool call and auth rejection is audit-logged as JSONL (0600)
  with redacted argument summaries (env/content/patch/stdin values are
  never logged), plus stderr.
- The process makes no outbound connections of its own; the only network
  traffic is tsnet's tailnet traffic (control plane pinned to
  controlplane.tailscale.com, logtail disabled via no-logs-no-support,
  enrollment env secrets scrubbed before serving so exec children never
  inherit them). There is no update mechanism.
- `--listen 127.0.0.1:PORT` is a test mode: loopback only (enforced),
  bearer still required, WhoIs check disabled and loudly logged. Never
  use it in the unit.

## Build

Toolchain used: Go 1.25.5 installed user-space, auto-upgraded by the
module graph to go1.27.4 (`tailscale.com v1.106.7` requires it). On this
VM `/tmp` is a 512 MiB tmpfs, too small for tsnet builds; point GOTMPDIR
at disk:

```sh
export PATH=$HOME/workspace/toolchains/go1.25.5/bin:$PATH
export GOPATH=$HOME/workspace/toolchains/gopath
export GOCACHE=$HOME/workspace/toolchains/gocache
export GOTMPDIR=$HOME/workspace/toolchains/gotmp
go vet ./... && go test ./...
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath \
  -o remote-mcp-arm64 ./cmd/remote-mcp
```

## Enrollment (the owner's steps, in order)

1. Tailnet policy: create tag `tag:pi-muse`; grant only Muse's VM node
   inbound `tcp:443` to `tag:pi-muse`; grant `tag:pi-muse` **no**
   outbound access to anything. No Funnel.
2. Mint a one-time, pre-authorized auth key with `tag:pi-muse`.
3. Token: run `remote-mcp gen-token` yourself. Put the plaintext token
   in Muse's credential vault (custom connector `custom.pi_muse`,
   host `pi-muse.tail1d4696.ts.net`, Bearer placement) when Muse
   presents the setup link; put only `token_sha256` in
   `~/.config/remote-mcp/config.json` (0600) on the Pi, with
   `allowed_callers` naming Muse's VM node and `audit_log` set.
   See `deploy/config.example.json`.
4. Install binary to `~/.local/bin/remote-mcp` and
   `deploy/remote-mcp.service` to `~/.config/systemd/user/`.
   First start only: provide the auth key via a temporary drop-in
   (`Environment=TS_AUTHKEY=...`), start, verify the node appears as
   `pi-muse`, then remove the drop-in and restart. Node keys persist in
   `~/.local/state/remote-mcp/tsnet` (0700).
5. `systemctl --user enable --now remote-mcp` (linger already on for
   `muse`). Verify: unauthenticated request 401, authenticated
   `tools/list` through the connector, audit log entries appearing.

Unit hardening notes: `ProtectSystem=strict` with `ReadWritePaths=%h
-/mnt/expansion/muse` means exec children cannot write outside home, the
expansion disk, and private `/tmp` (invisible to interactive shells);
`UMask=0077` makes tool-created files 0600/0700. Rootless Docker must
already run as its own user service — launching a daemon from an exec
child fails under NoNewPrivileges/ProtectControlGroups, but reaching the
running daemon's socket works. `systemctl --user` works; the binary
fills in `XDG_RUNTIME_DIR`/`DBUS_SESSION_BUS_ADDRESS` when unset. Relax
any of this in a drop-in if a workflow needs more.

## Desktop route (`/desktop/`)

With `desktop_socket` set in config (absolute path), `/desktop/<path>`
is forwarded to the agent-owned desktop service on that unix socket
(deskgw engine, api=2), behind the same bearer + WhoIs auth. Only
`GET|POST /v1/session/status` and `/v1/host/*` pass; the
Authorization header is stripped before forwarding. A dial failure
is 503 `DESKTOP_UNAVAILABLE` (nothing was sent); a failure after
dialling drops the connection so the client polls the batch outcome
instead of resending input. Audit records method/path/status/bytes,
never bodies.

## Client (one client, every instance)

`deploy/client.py` serves every connector instance; per-instance
identity is `connector.json` beside the connector's `bin/`
(`{provider, endpoint, tools}` — see `deploy/connector.example.json`).
Install with `deploy/install_client.py --dest <connector dir>`
(atomic, diff shown, symlinks refused). Missing/invalid
connector.json is an error, never a silent default. Image content
from tools is saved to /tmp (0600) and returned as a path; text
duplicating structuredContent is dropped.

Instances: Pi `muse`/`muse2` (strict hardening) and muse-vm
`muse` (dev hardening — the VM is the sandbox; gpu/docker tools
disabled; `/desktop/` route on). The WSL instance is retired;
its tsnet identity moves to the VM (DESIGN467 V2).
