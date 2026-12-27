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
if [ "$fail" -eq 0 ]; then
  echo "check-public-tree: clean"
fi
exit "$fail"
