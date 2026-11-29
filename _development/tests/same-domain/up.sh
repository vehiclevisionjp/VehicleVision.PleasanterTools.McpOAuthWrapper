#!/usr/bin/env bash
# #211 検証環境の起動。専用の vv211- 名のコンテナ・ネットワークだけを扱う。
# 使い方: bash up.sh <workdir>   workdir は ignored の temp 配下（secrets.env と Parameters/ を置く）
# 事前: vv211-net と vv211-pg が存在し、CodeDefiner で初期化済みであること（検証記録の手順）。
set -euo pipefail
export MSYS_NO_PATHCONV=1
HERE="$(cd "$(dirname "$0")" && pwd -W 2>/dev/null || pwd)"
WORK="$(cd "$1" && pwd -W 2>/dev/null || pwd)"
. "$1/secrets.env"
TAG="${PLEASANTER_TAG:-1.5.10.0}"
PORT="${PORT:-18211}"

recreate_pleasanter() {
  docker rm -f vv211-pleasanter >/dev/null 2>&1 || true
  docker run -d --name vv211-pleasanter --network vv211-net \
    -v "$WORK/Parameters:/app/App_Data/Parameters:ro" \
    -e Implem.Pleasanter_Rds_PostgreSQL_SaConnectionString="Server=vv211-pg;Database=postgres;UID=postgres;PWD=$PG_PASSWORD" \
    -e Implem.Pleasanter_Rds_PostgreSQL_OwnerConnectionString="Server=vv211-pg;Database=Implem.Pleasanter;UID=Implem.Pleasanter_Owner;PWD=$OWNER_PASSWORD" \
    -e Implem.Pleasanter_Rds_PostgreSQL_UserConnectionString="Server=vv211-pg;Database=Implem.Pleasanter;UID=Implem.Pleasanter_User;PWD=$USER_PASSWORD" \
    "implem/pleasanter:$TAG" >/dev/null
}

case "${2:-all}" in
  pleasanter) recreate_pleasanter ;;
  probe)
    cp "$HERE/probe/Program.cs" "$1/probe-build/" && docker restart vv211-probe >/dev/null ;;
  all)
    recreate_pleasanter
    rm -rf "$1/probe-build" && mkdir -p "$1/probe-build" && cp "$HERE/probe/Probe.csproj" "$HERE/probe/Program.cs" "$1/probe-build/"
    docker rm -f vv211-probe >/dev/null 2>&1 || true
    docker run -d --name vv211-probe --network vv211-net -v "$WORK/probe-build:/src" -w /src \
      mcr.microsoft.com/dotnet/sdk:10.0 dotnet run -c Release >/dev/null
    docker rm -f vv211-nginx >/dev/null 2>&1 || true
    docker run -d --name vv211-nginx --network vv211-net -p "127.0.0.1:$PORT:80" -p "127.0.0.1:${TLS_PORT:-18443}:443" \
      -v "$WORK/cert:/etc/nginx/vv211-cert:ro" \
      -v "$HERE/vv211-locations.inc:/etc/nginx/vv211-locations.inc:ro" \
      -v "$HERE/nginx.conf:/etc/nginx/conf.d/default.conf:ro" \
      -v "$HERE/vv211-proxy.inc:/etc/nginx/vv211-proxy.inc:ro" nginx:stable >/dev/null
    ;;
esac
echo started
