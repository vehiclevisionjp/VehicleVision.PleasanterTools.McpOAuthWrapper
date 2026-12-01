#!/usr/bin/env bash
# #215 実機試験の後片付け。vv215- で始まるコンテナとネットワークだけを削除する。
set -uo pipefail
for c in $(docker ps -a --format '{{.Names}}' | grep '^vv215-' || true); do
  docker rm -f "$c" >/dev/null
  echo "removed container $c"
done
docker network inspect vv215-net >/dev/null 2>&1 && docker network rm vv215-net >/dev/null && echo "removed network vv215-net"
exit 0
