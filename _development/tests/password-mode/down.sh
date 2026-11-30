#!/usr/bin/env bash
# #216 実機試験の後片付け。vv216 で始まるコンテナとネットワークだけを削除する。
set -uo pipefail
for c in $(docker ps -a --format '{{.Names}}' | grep '^vv216-' || true); do
  docker rm -f "$c" >/dev/null
  echo "removed container $c"
done
docker network inspect vv216-net >/dev/null 2>&1 && docker network rm vv216-net >/dev/null && echo "removed network vv216-net"
exit 0
