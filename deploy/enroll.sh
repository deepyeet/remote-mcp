#!/bin/bash
# One-time enrollment. Reads the Tailscale auth key from stdin (first line),
# never from argv. Placeholder bearer hash: plaintext generated and discarded
# in-pipe; rotate by replacing token_sha256 in config.json with the hash of
# the real vault token.
set -euo pipefail
# Required: ALLOWED_CALLER=node:<client MagicDNS name> (or user:/tag:).
: "${ALLOWED_CALLER:?set ALLOWED_CALLER=node:<client MagicDNS name>}"
case "$ALLOWED_CALLER" in node:*|user:*|tag:*) ;; *)
  echo "enroll: ALLOWED_CALLER must start with node:, user: or tag:" >&2; exit 2;;
esac
read -r TSKEY
test -n "$TSKEY"

chmod 700 "$HOME/.local" "$HOME/.local/bin" "$HOME/.local/state" \
  "$HOME/.local/state/remote-mcp" "$HOME/.config" \
  "$HOME/.config/remote-mcp" "$HOME/.config/systemd" \
  "$HOME/.config/systemd/user" 2>/dev/null || true
chmod 700 "$HOME/.local/bin/remote-mcp"

HASH=$("$HOME/.local/bin/remote-mcp" gen-token | awk -F': ' '/^token_sha256/{print $2}')
test "${#HASH}" -eq 64
umask 077
printf '{"allowed_callers":["%s"],"audit_log":"%s/.local/state/remote-mcp/audit.jsonl","token_sha256":"%s"}\n' "$ALLOWED_CALLER" "$HOME" "$HASH" \
  > "$HOME/.config/remote-mcp/config.json"
chmod 600 "$HOME/.config/remote-mcp/config.json"
unset HASH

mkdir -p "$HOME/.config/systemd/user/remote-mcp.service.d"
chmod 700 "$HOME/.config/systemd/user/remote-mcp.service.d"
printf '[Service]\nEnvironment=TS_AUTHKEY=%s\n' "$TSKEY" \
  > "$HOME/.config/systemd/user/remote-mcp.service.d/enroll.conf"
chmod 600 "$HOME/.config/systemd/user/remote-mcp.service.d/enroll.conf"
unset TSKEY

systemctl --user daemon-reload
systemctl --user enable --now remote-mcp
for i in $(seq 1 30); do
  systemctl --user is-active --quiet remote-mcp && break
  sleep 2
done
systemctl --user is-active remote-mcp
sleep 5
journalctl --user -u remote-mcp -n 30 --no-pager | tail -30
stat -c '%a %n' "$HOME/.local" "$HOME/.local/state" \
  "$HOME/.local/state/remote-mcp" "$HOME/.config/remote-mcp" \
  "$HOME/.config/remote-mcp/config.json"
find "$HOME/.local/state/remote-mcp" -maxdepth 2 -printf '%m %p\n'
