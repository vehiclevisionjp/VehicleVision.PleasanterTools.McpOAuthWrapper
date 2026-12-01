#!/usr/bin/env bash
# #213 実機試験の後片付け。vv213- で始まるコンテナとネットワークだけを削除する。
set -uo pipefail
PFX="${VV_PREFIX:-vv213}"
for c in $(docker ps -a --format '{{.Names}}' | grep "^${PFX}-" || true); do
  docker rm -f "$c" >/dev/null
  echo "removed container $c"
done
docker network inspect "${PFX}-net" >/dev/null 2>&1 && docker network rm "${PFX}-net" >/dev/null && echo "removed network ${PFX}-net"
exit 0
