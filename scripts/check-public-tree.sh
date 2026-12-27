#!/bin/sh
# Public-tree gate: fail if personal/infrastructure identifiers leak
# back into the tree. Patterns use bracket tricks so this script does
# not match itself. Tailnet hosts must use the example.ts.net suffix.
set -eu
cd "$(dirname "$0")/.."
fail=0
pattern='[y]iyang|[w]ing fei|[g]lory|[e]lise|[e]stelle|[p]i-muse|[j]uju|[d]eskgw|[s]lot-sniper|[d]ikciz|[f]recency|[m]use2|/home/([m]use|[h]atch)([^a-z0-9_-]|$)|/mnt/([e]xpansion|[p]ixel)([^a-z0-9_-]|$)|[f]ukuoka|[s]hatin|[s]henzhen|[s]ammamish|[b]ellevue|[i]ssaquah'
if git rev-parse --git-dir >/dev/null 2>&1; then
  files=$(git ls-files --cached --others --exclude-standard | while read -r f; do [ -f "$f" ] && echo "$f"; done)
else
  files=$(find . -type f -not -path './.git/*' | sed 's|^\./||')
fi
# shellcheck disable=SC2086
if grep -I -n -i -E "$pattern" $files; then
  echo "check-public-tree: forbidden identifier found (above)" >&2
  fail=1
fi
# shellcheck disable=SC2086
hosts=$(grep -I -h -o -E '[a-z0-9.-]+\.ts\.net' $files | sort -u \
  | grep -v '\.example\.ts\.net$' | grep -v '^\.\?example\.ts\.net$' \
  | grep -v '^\.\?your-tailnet\.ts\.net$' || true)
if [ -n "$hosts" ]; then
  echo "check-public-tree: non-example tailnet host(s):" >&2
  echo "$hosts" >&2
  fail=1
fi
# No private/tailnet IPs, vault ciphertext, or tracked vault files.
if grep -I -n -E '\b(192\.168\.[0-9]+\.[0-9]+|10\.[0-9]+\.[0-9]+\.[0-9]+|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.[0-9]+|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]+\.[0-9]+)\b|^\$ANSIBLE_VAULT;' $files | grep -vE '(^|/)(tests?|test_[^/]*)(/|:)'; then
  echo "check-public-tree: private IP or vault ciphertext found (above)" >&2
  fail=1
fi
if printf '%s\n' $files | grep -E '(^|/)vault\.yml$'; then
  echo "check-public-tree: tracked vault.yml" >&2
  fail=1
fi
# No architecture/state/brief/plan/review narrative docs in public tree.
if printf '%s\n' $files | grep -iE '(^|/)(docs/.*|.*(architecture|state|brief|plan|review|runbook|handoff|fanfic).*\.md)$' | grep -v '^docs/license-ledger.md$'; then
  echo "check-public-tree: narrative doc in public tree (above)" >&2
  fail=1
fi
if [ "$fail" -eq 0 ]; then
  echo "check-public-tree: clean"
fi
exit "$fail"
