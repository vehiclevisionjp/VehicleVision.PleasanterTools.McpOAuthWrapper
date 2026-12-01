#!/usr/bin/env bash
# #213 実機試験の後片付け。vv213- で始まるコンテナとネットワークだけを削除する。
set -uo pipefail
for c in $(docker ps -a --format '{{.Names}}' | grep '^vv213-' || true); do
  docker rm -f "$c" >/dev/null
  echo "removed container $c"
done
docker network inspect vv213-net >/dev/null 2>&1 && docker network rm vv213-net >/dev/null && echo "removed network vv213-net"
exit 0
