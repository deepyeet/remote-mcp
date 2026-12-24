# juju-muse in WSL — runbook

Same binary pattern as pi-muse: process-embedded tsnet node `juju-muse`,
ListenTLS :443, bearer hash in 0600 config, WhoIs allowlist, JSONL audit.
Access window = process running. No Tailscale SSH policy involved.

Binary: `remote-mcp-linux-amd64` from `deploy/build.sh`
(`~/workspace/toolchains/`, verify against `SHA256SUMS.remote-mcp`).

## Account choice

### Option A: restricted `muse` user (preferred, the November goal)

```bash
# as root in the distro: wsl -u root
useradd -m -s /bin/bash muse
loginctl enable-linger muse   # user services survive logout; optional
```

- Home-only by default. Grant exactly what tasks need, e.g. read access to
  ComfyUI/Qwen trees via ACLs (`setfacl -R -m u:muse:rX <dir>`) or a shared
  group — decide per tree, do not chmod -R 777.
- GPU: WSL exposes `/dev/dxg`. Check `ls -l /dev/dxg` and, as muse,
  `/usr/lib/wsl/lib/nvidia-smi`. If permission-denied, add muse to the
  owning group or a udev rule; `gpu_status` reports available=false until
  nvidia-smi works as muse.
- Interop caveat: `.exe` calls from WSL execute as the Windows account
  regardless of Linux user. WSL is not a security sandbox; this is
  accident/least-privilege isolation, not containment.
- `/mnt/c`, `/mnt/d` automounts are world-accessible by default (777, no
  metadata). If that matters, metadata+umask options in wsl.conf — note
  umask=077 also locks /mnt/d photo-pipeline folders until granted back.

### Option B: run as `owner` (fallback)

Same authority Muse already has over SSH today. Zero setup friction,
ComfyUI/Qwen/GPU all just work. Choose if Option A fights file ownership.

## Install (as the chosen user)

```bash
install -d -m 700 ~/.local/bin ~/.config/remote-mcp ~/.local/state/remote-mcp
install -m 700 remote-mcp-linux-amd64 ~/.local/bin/remote-mcp
~/.local/bin/remote-mcp gen-token   # token -> vault, hash -> config
cat > ~/.config/remote-mcp/config.json <<EOF
{"allowed_callers":["node:muse.tail1d4696.ts.net"],"audit_log":"$HOME/.local/state/remote-mcp/audit.jsonl","token_sha256":"<hash from gen-token>"}
EOF
chmod 600 ~/.config/remote-mcp/config.json
chmod 700 ~/.local ~/.local/state
```

Systemd user unit at `~/.config/systemd/user/juju-muse.service`
(adapt `deploy/remote-mcp.service`: `--hostname juju-muse --tags tag:juju-muse`).
Do NOT enable it: spin up on demand with `systemctl --user start juju-muse`,
stop with `systemctl --user stop juju-muse`. Process down = node offline =
no access.

## Enrollment (once)

1. Tailscale admin: create `tag:juju-muse`; ACL grant: Muse VM node ->
   `tag:juju-muse` tcp:443 only. No outbound, no Funnel.
2. Mint a one-time, pre-authorized auth key for the tag.
3. Temporary drop-in `~/.config/systemd/user/juju-muse.service.d/enroll.conf`
   (0600) with `Environment=TS_AUTHKEY=<key>`, `daemon-reload`, start once,
   confirm node `juju-muse` appears, delete drop-in, restart. Key is spent;
   node keys persist in `~/.local/state/remote-mcp/tsnet/` (0700).
4. Token: save plaintext in Muse vault as connector `custom.juju_muse`
   (host `juju-muse.tail1d4696.ts.net`, bearer header), copy
   `deploy/juju/client.py` to
   `~/workspace/custom-connectors/custom.juju_muse/bin/client.py`, scaffold
   connector doc.

## Verify

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://juju-muse.tail1d4696.ts.net/mcp  # 401 unauthenticated, from an allowed node
python3 ~/workspace/custom-connectors/custom.juju_muse/bin/client.py list-tools   # 36 tools
# batch: device_info + host_overview + gpu_status in one invocation
```

## Shutdown / revoke

- Temporary: `systemctl --user stop juju-muse`.
- Permanent: stop, delete the `juju-muse` device in Tailscale admin,
  remove state dir and config, delete vault credential.
