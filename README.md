# remote-mcp

Native MCP tools for one OS account, served as its own tailnet node via
[tsnet](https://tailscale.com/docs/features/tsnet). One instance runs per
host/account pair (for example a VM development host, a Raspberry Pi, and
optionally a separate tenant instance with its own config and state). No
LAN or loopback listener in production, no Hub, no auto-update.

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

- A valid credential grants the **full authority of the `agent` account**:
  any command, any file that account can reach. No command or directory
  allowlist, by design. The boundaries are the account itself (no sudo),
  the tailnet ACL, and the two auth factors below.
- Auth factor 1: bearer token, checked in constant time against a
  SHA-256 hash in a `0600` config. Plaintext exists only in the client's
  credential vault, never on the host. Missing/permissive config fails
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

Build with Go 1.27.4+ (the module graph requires it).
`deploy/build.sh` builds all three targets with checksums into
`$OUT_DIR` (default `./dist`):

```sh
go vet ./... && go test -race ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./cmd/remote-mcp   # VM / x86_64
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./cmd/remote-mcp   # Pi / arm64
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./cmd/remote-mcp
```

## Enrollment (the owner's steps, in order)

1. Tailnet policy: create the instance tag (e.g. `tag:remote-mcp`);
   grant only the client node inbound `tcp:443` to that tag; grant the
   tag **no** outbound access to anything. No Funnel. The instance
   hostname and tags are runtime flags (`--hostname`, `--tags`), not
   compiled in.
2. Mint a one-time, pre-authorized auth key with the instance tag.
3. Token: run `remote-mcp gen-token` yourself. Put the plaintext token
   in the client's credential vault (endpoint
   `https://pi-node.example.ts.net/mcp`); put only `token_sha256` in
   `~/.config/remote-mcp/config.json` (0600) on the host, with
   `allowed_callers` naming the client node (for example
   `node:client-node.example.ts.net`) and `audit_log` set.
   See `deploy/config.example.json`.
4. Install binary to `~/.local/bin/remote-mcp` and
   `deploy/remote-mcp.service` to `~/.config/systemd/user/`.
   Parent safety is checked for every ancestor up to the root, so
   no ancestor of the audit log, roots or sockets may be
   group/other writable (sticky directories owned by root or the
   service account, like `/tmp`, excepted) — `deploy/enroll.sh`
   chmods `~/.local` and friends 0700 for this.
   First start only: provide the auth key via a temporary drop-in
   (`Environment=TS_AUTHKEY=...`), start, verify the node appears as
   the instance hostname, then remove the drop-in and restart. Node
   keys persist in
   `~/.local/state/remote-mcp/tsnet` (0700).
5. `systemctl --user enable --now remote-mcp` (enable linger for the
   service account first if it must survive logout). Verify: unauthenticated request 401, authenticated
   `tools/list` through the connector, audit log entries appearing.

Unit hardening notes: `ProtectSystem=strict` with `ReadWritePaths=%h
-/mnt/data/agent` means exec children cannot write outside home, the
data disk, and private `/tmp` (invisible to interactive shells);
`UMask=0077` makes tool-created files 0600/0700. Rootless Docker must
already run as its own user service — launching a daemon from an exec
child fails under NoNewPrivileges/ProtectControlGroups, but reaching the
running daemon's socket works. `systemctl --user` works; the binary
fills in `XDG_RUNTIME_DIR`/`DBUS_SESSION_BUS_ADDRESS` when unset. Relax
any of this in a drop-in if a workflow needs more.

## Desktop route (`/desktop/`)

With `desktop_socket` set in config (absolute path), `/desktop/<path>`
is forwarded to the agent-owned desktop service on that unix socket
(desktop-gateway engine, api=2), behind the same bearer + WhoIs auth. Only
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

Typical instances: a VM host (dev hardening — the VM is the sandbox;
gpu/docker tools disabled; `/desktop/` route on) and a Pi (strict
hardening, separate configs and state per tenant). The low-token CLI in
`deploy/cli/` takes its connector names and homes from the environment
(`MCP_VM_CONNECTOR`, `MCP_PI_CONNECTOR`, `MCP_HOST_HOME`,
`MCP_LOCAL_HOME`).

## Document pack (optional, Linux only)

With a `document_pack` object in config, the instance also advertises
document/job tools (19 document + 2 job) with bundled JSON Schema
2020-12 input/output contracts and full MCP annotations; the 36 legacy
host tools are unchanged and carry no output schema. Two independent
knobs govern it:

- `deployment_profile` (`vm-doc` for VM-class hosts, `pi-doc` for
  Pi-class hosts, `off`)
  is per-instance. `enabled: true` requires a non-off profile and a
  complete, in-bounds config (worker socket, docstore, allowed/export
  roots that exist, do not overlap and do not cover sensitive trees —
  system trees, the effective account's credential directories
  resolved from the account database rather than `$HOME`, and this
  instance's own config file, audit log, desktop socket and tsnet
  state directory; the docstore and the worker socket parent
  directory are `0700` owned by the service account with no special
  mode bits, allowed/export roots are service-owned and not
  group/other writable under non-replaceable parents, and the
  password-refs file and
  worker socket are disjoint from the docstore, allowed/export
  roots, each other and those sensitive/instance paths, resolved
  paths including dangling symlinks and hard-link aliases;
  `pi-doc` caps heavy/light slots at 1); anything malformed fails
  startup. Config JSON is strict: duplicate or case-variant keys at
  any level and malformed or duplicate caller entries fail startup.
  `audit_log` is validated with or without the pack (absolute,
  non-symlink, single-link, `0600`, never aliasing the config file,
  desktop socket or tsnet state) and opened with `O_NOFOLLOW`. Capability flags
  (`allow_hardlinks`, `allow_ghostscript_fallback`, `enable_docling`,
  `enable_mineru`, `enable_semantic_search`, `enable_url_fetch`)
  must stay false while the pack is enabled until worker capability
  negotiation lands — a true flag fails startup instead of being
  silently ignored. Omitting `document_pack` entirely keeps existing
  configs valid with host tools only.
- `document_access` (`off` | `read` | `full`) is per-principal,
  resolved from `principal_access` rules (same `node:`/`user:`/`tag:`
  syntax as `allowed_callers`, first match wins) over
  `default_document_access`, both fail-closed to `off`.
  `loopback_document_access` applies only to `--listen` test mode.
  Read principals discover 9 read/job-status tools, full principals
  all 21, off principals none. `disabled_tools` overrides access for
  every principal. Each MCP session is bound to its creating
  principal and resolved document access (`Mcp-Session-Id` reuse by
  another principal, or by the same principal after its access
  changes, is 403 and the client re-initializes; the owning
  principal may always `DELETE` its own session), and access is
  re-checked on every call. Sessions idle for 24h are closed by the
  SDK and their bindings pruned, but never while a POST for the
  session is still in flight (the SDK idle timer pauses during a
  POST, however slow; GET/DELETE do not refresh the binding, as
  they do not reset that timer). A session ended by DELETE/404
  under an in-flight POST keeps its binding marked terminated —
  still counting toward both caps, owner 404, others 403 — until
  the last in-flight POST completes and drops it; completions
  never rebind. Failed initializes are never bound, only a
  session-creating POST reserves binding capacity (a stale session
  ID at the cap still gets the SDK 404, not a 503), and capacity is
  capped per principal as well as globally, so one caller looping
  initialize cannot exhaust sessions for the others.

Honest scope: `document_access: read` is a tool-surface guardrail, not
OS isolation — while mutating host tools (`exec_command`, `write_file`)
are enabled, a valid caller still holds the `agent` account's
authority. Tenant isolation (e.g. `pi-node-2`) comes from a separate
instance with its own config, `document_pack` disabled, and its own
docstore.

Until the worker dispatch unit lands, document/job handlers return a
structured `worker_unavailable` error; the registry, schemas, access
control and session binding are live.

Accepted fail-closed deviations, pending a maintainer staging
decision (documented here so they are choices, not drift):
`artifact_visibility` accepts only `"principal"` — the plan's
`"instance"` opt-in is rejected at startup until per-principal grant
enforcement is live and a maintainer stages the wider visibility deliberately.
Likewise `allow_ghostscript_fallback: true` (staged in
`deploy/config.example.json` while the pack is disabled) is rejected
while the pack is enabled: Ghostscript stays out until worker
capability negotiation exists and the AGPL/private-build staging
decision is taken. Enabling the pack before then means flipping the
flag to false, not silently running without the fallback.
