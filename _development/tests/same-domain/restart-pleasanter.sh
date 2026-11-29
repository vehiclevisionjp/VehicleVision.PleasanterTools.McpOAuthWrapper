#!/usr/bin/env bash
# Pleasanter だけを作り直して起動待ちする（設定変更の反映用）
set -euo pipefail
bash "$(dirname "$0")/up.sh" "$1" pleasanter >/dev/null
for i in $(seq 1 60); do
  c=$(curl -s -o /dev/null -w '%{http_code}' http://localhost:${PORT:-18211}/users/login || true)
  [ "$c" = "200" ] || [ "$c" = "403" ] && echo "ready" && exit 0
  sleep 2
done
echo "timeout"; exit 1
