# remote-mcp on native Windows — runbook

Same pattern as Linux: tsnet node `remote-mcp-windows`, ListenTLS :443, bearer
hash in config, WhoIs allowlist, JSONL audit. Runs as your Windows user,
no WSL dependency. Access window = process running.

Binary: `remote-mcp-windows-amd64.exe` from `deploy/build.sh`
(verify against `SHA256SUMS.remote-mcp`). Unsigned binary: SmartScreen
may warn on first run; verify the hash instead of clicking through blind.

## Windows semantics (untested on real hardware — verify at install)

- `exec_command` shell: PowerShell 7 (`pwsh.exe`) if present, else Windows
  PowerShell, else `cmd.exe`. `login=false` adds `-NoProfile`. Explicit
  `shell` arg can pick Git Bash etc. (`-c` semantics for non-PowerShell).
- No PTY: `tty=true` returns a clean error (ConPTY not wired up).
  Non-PTY sessions, stdin, polling all work.
- Signals: TERM/KILL terminate the process; detached children may survive
  (no POSIX process groups). INT returns a clean unsupported error.
- Paths: drive letters and backslashes accepted, normalized internally.
  `~` expands to the user profile. File modes are advisory; ACLs govern.
- `host_overview`: identity, uptime, memory, per-drive disk; loadavg,
  top processes, thermal reported unavailable in `errors`.
- `unit_status`/`unit_logs`/`docker_*`: structured `available=false`
  (systemd/rootless Docker are Linux/WSL; use exec for Docker Desktop).
- `gpu_status`: finds `C:\Windows\System32\nvidia-smi.exe`.
- Config permission check: POSIX 0600 check skipped on Windows; protect
  the folder with ACLs instead (below).

## Install

```powershell
$dir = "$env:LOCALAPPDATA\remote-mcp"
New-Item -ItemType Directory -Force "$dir\state" | Out-Null
Copy-Item remote-mcp-windows-amd64.exe "$dir\remote-mcp.exe"
# Restrict the folder to your account (remove inherited access):
icacls $dir /inheritance:r /grant:r "$env:USERNAME:(OI)(CI)F"
& "$dir\remote-mcp.exe" gen-token   # token -> vault, hash -> config
@'
{"allowed_callers":["node:client-node.example.ts.net"],"audit_log":"C:/Users/<you>/AppData/Local/remote-mcp/audit.jsonl","token_sha256":"<hash from gen-token>"}
'@ | Set-Content "$dir\config.json" -Encoding ascii
```

Defaults already point at `%LOCALAPPDATA%\remote-mcp\config.json` and
`...\state`, so no flags needed beyond hostname/tags:

```powershell
& "$dir\remote-mcp.exe" --hostname remote-mcp-windows --tags tag:remote-mcp-windows
```

Run on demand in a terminal (Ctrl-C stops, node goes offline), or a
Task Scheduler task with no trigger for one-click start. Do not install
as an always-on service unless you want standing access.

## Enrollment (once)

1. Tailscale admin: `tag:remote-mcp-windows`; ACL: client node -> tag
   tcp:443 only,
   no outbound, no Funnel.
2. One-time pre-authorized auth key; first run with
   `$env:TS_AUTHKEY = "<key>"` in that terminal only, confirm node
   appears, then unset and restart without it. Key spent; node keys
   persist in `%LOCALAPPDATA%\remote-mcp\state\tsnet`.
3. Token into the client vault (host
   `windows-node.example.ts.net`); copy
   `deploy/client.py` + a `connector.json` (see
   `deploy/connector.example.json`) into the connector folder via
   `deploy/install_client.py`.

## Verify

- Unauthenticated request to `https://windows-node.example.ts.net/mcp`
  from an allowed node returns 401.
- Connector `list-tools` returns 24; batch device_info + host_overview +
  gpu_status; exec `Get-Process | Select-Object -First 3` roundtrip;
  edit_block on a temp file.

## Shutdown / revoke

- Temporary: Ctrl-C / stop the scheduled task.
- Permanent: delete the `remote-mcp-windows` device in Tailscale admin, remove
  `%LOCALAPPDATA%\remote-mcp`, delete vault credential.
