#!/bin/bash
# Run as root in WSL. Reads Tailscale auth key from stdin first line.
# Creates restricted muse user, installs juju-muse, enrolls once.
set -euo pipefail
read -r TSKEY
test -n "$TSKEY"
id muse >/dev/null 2>&1 || useradd -m -s /bin/bash muse
loginctl enable-linger muse || true
sha256sum /tmp/remote-mcp-linux-amd64
install -d -o muse -g muse -m 700 /home/muse/.local /home/muse/.local/bin \
  /home/muse/.local/state /home/muse/.local/state/remote-mcp \
  /home/muse/.config /home/muse/.config/remote-mcp \
  /home/muse/.config/systemd /home/muse/.config/systemd/user
install -o muse -g muse -m 700 /tmp/remote-mcp-linux-amd64 /home/muse/.local/bin/remote-mcp
rm /tmp/remote-mcp-linux-amd64
HASH=$(runuser -u muse -- /home/muse/.local/bin/remote-mcp gen-token | awk -F': ' '/^token_sha256/{print $2}')
test "${#HASH}" -eq 64
umask 077
printf '{"allowed_callers":["node:muse.tail1d4696.ts.net"],"audit_log":"/home/muse/.local/state/remote-mcp/audit.jsonl","token_sha256":"%s"}\n' "$HASH" \
  > /home/muse/.config/remote-mcp/config.json
cat > /home/muse/.config/systemd/user/juju-muse.service <<'UNIT'
[Unit]
Description=juju-muse (native MCP tools as user muse, tsnet node)

[Service]
Type=simple
ExecStart=%h/.local/bin/remote-mcp --hostname juju-muse --tags tag:juju-muse
Restart=on-failure
RestartSec=5
StartLimitIntervalSec=300
StartLimitBurst=10
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=%h
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
UMask=0077

[Install]
WantedBy=default.target
UNIT
mkdir -p /home/muse/.config/systemd/user/juju-muse.service.d
printf '[Service]\nEnvironment=TS_AUTHKEY=%s\n' "$TSKEY" \
  > /home/muse/.config/systemd/user/juju-muse.service.d/enroll.conf
unset TSKEY HASH
chown -R muse:muse /home/muse/.local /home/muse/.config
chmod 600 /home/muse/.config/remote-mcp/config.json \
  /home/muse/.config/systemd/user/juju-muse.service.d/enroll.conf
chmod 700 /home/muse/.config/systemd/user/juju-muse.service.d
# start user manager + service as muse
systemctl start user@$(id -u muse).service || true
sleep 3
runuser -u muse -- env XDG_RUNTIME_DIR=/run/user/$(id -u muse) systemctl --user daemon-reload
runuser -u muse -- env XDG_RUNTIME_DIR=/run/user/$(id -u muse) systemctl --user start juju-muse
sleep 10
runuser -u muse -- env XDG_RUNTIME_DIR=/run/user/$(id -u muse) systemctl --user is-active juju-muse
cat /home/muse/.local/state/remote-mcp/audit.jsonl
