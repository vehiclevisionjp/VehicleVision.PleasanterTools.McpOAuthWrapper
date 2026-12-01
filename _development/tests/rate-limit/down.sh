#!/usr/bin/env bash
# #250 実機試験の後片付け。vv250- で始まるコンテナとネットワークだけを削除する。
set -uo pipefail
for c in $(docker ps -a --format '{{.Names}}' | grep '^vv250-' || true); do
  docker rm -f "$c" >/dev/null
  echo "removed container $c"
done
docker network inspect vv250-net >/dev/null 2>&1 && docker network rm vv250-net >/dev/null && echo "removed network vv250-net"
exit 0
