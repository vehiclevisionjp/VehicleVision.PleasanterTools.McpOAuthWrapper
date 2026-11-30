#!/usr/bin/env bash
# #211 検証環境の起動。専用の vv211- 名のコンテナ・ネットワークだけを扱う。
# 使い方: bash up.sh <workdir> [db|pleasanter|probe|all]
#   workdir は ignored の temp 配下（secrets.env と Parameters/ を置く）
#   DBMS=pg（既定）|mssql|mysql で DBMS を選ぶ。db は DB コンテナの起動と CodeDefiner の初期化（Parameters/Rds.json の Dbms は呼び出し側で設定）
set -euo pipefail
export MSYS_NO_PATHCONV=1
HERE="$(cd "$(dirname "$0")" && pwd -W 2>/dev/null || pwd)"
WORK="$(cd "$1" && pwd -W 2>/dev/null || pwd)"
. "$1/secrets.env"
TAG="${PLEASANTER_TAG:-1.5.10.0}"
PORT="${PORT:-18211}"
DBMS="${DBMS:-pg}"

case "$DBMS" in
  pg)    DBC=vv211-pg;    RDS=PostgreSQL; SA="Server=$DBC;Database=postgres;UID=postgres;PWD=$PG_PASSWORD"
         OW="Server=$DBC;Database=Implem.Pleasanter;UID=Implem.Pleasanter_Owner;PWD=$OWNER_PASSWORD"
         US="Server=$DBC;Database=Implem.Pleasanter;UID=Implem.Pleasanter_User;PWD=$USER_PASSWORD" ;;
  mssql) DBC=vv211-mssql; RDS=SQLServer;  SA="Server=$DBC,1433;Database=master;UID=sa;PWD=Aa1!$PG_PASSWORD;TrustServerCertificate=True"
         OW="Server=$DBC,1433;Database=Implem.Pleasanter;UID=Implem.Pleasanter_Owner;PWD=Aa1!$OWNER_PASSWORD;TrustServerCertificate=True"
         US="Server=$DBC,1433;Database=Implem.Pleasanter;UID=Implem.Pleasanter_User;PWD=Aa1!$USER_PASSWORD;TrustServerCertificate=True" ;;
  mysql) DBC=vv211-mysql; RDS=MySQL;      SA="Server=$DBC;Database=mysql;UID=root;PWD=$PG_PASSWORD"
         OW="Server=$DBC;Database=Implem.Pleasanter;UID=Implem.Pleasanter_Owner;PWD=$OWNER_PASSWORD"
         US="Server=$DBC;Database=Implem.Pleasanter;UID=Implem.Pleasanter_User;PWD=$USER_PASSWORD" ;;
esac
dbenv() {
  echo -e "Implem.Pleasanter_Rds_${RDS}_SaConnectionString=$SA\nImplem.Pleasanter_Rds_${RDS}_OwnerConnectionString=$OW\nImplem.Pleasanter_Rds_${RDS}_UserConnectionString=$US"
}

start_db() {
  docker network inspect vv211-net >/dev/null 2>&1 || docker network create vv211-net >/dev/null
  docker rm -f $DBC >/dev/null 2>&1 || true
  case "$DBMS" in
    pg) docker run -d --name $DBC --network vv211-net -e POSTGRES_PASSWORD="$PG_PASSWORD" postgres:17 >/dev/null
        for i in $(seq 1 40); do docker exec $DBC pg_isready -U postgres >/dev/null 2>&1 && break; sleep 2; done; sleep 3 ;;
    mssql) docker run -d --name $DBC --network vv211-net -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD="Aa1!$PG_PASSWORD" mcr.microsoft.com/mssql/server:${MSSQL_TAG:-2025-latest} >/dev/null
        for i in $(seq 1 60); do docker exec $DBC /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P "Aa1!$PG_PASSWORD" -Q "select 1" >/dev/null 2>&1 && break; sleep 3; done ;;
    mysql) docker run -d --name $DBC --network vv211-net -e MYSQL_ROOT_PASSWORD="$PG_PASSWORD" mysql:8.0 >/dev/null
        for i in $(seq 1 60); do docker exec $DBC mysqladmin -uroot -p"$PG_PASSWORD" ping >/dev/null 2>&1 && break; sleep 3; done; sleep 5 ;;
  esac
  dbenv > "$WORK/dbenv.tmp"
  docker run --rm --network vv211-net --env-file "$WORK/dbenv.tmp" \
    -v "$WORK/Parameters:/app/Implem.Pleasanter/App_Data/Parameters:ro" \
    implem/pleasanter:codedefiner _rds /y
  rm -f "$WORK/dbenv.tmp"
}

recreate_pleasanter() {
  docker rm -f vv211-pleasanter >/dev/null 2>&1 || true
  dbenv > "$WORK/dbenv.tmp"
  docker run -d --name vv211-pleasanter --network vv211-net ${PLEASANTER_PUBLISH:+-p $PLEASANTER_PUBLISH} --env-file "$WORK/dbenv.tmp" \
    -v "$WORK/Parameters:/app/App_Data/Parameters:ro" \
    "implem/pleasanter:$TAG" >/dev/null
  sleep 1; rm -f "$WORK/dbenv.tmp"
}

recreate_front() {
  rm -rf "$1/probe-build" && mkdir -p "$1/probe-build" && cp "$HERE/probe/Probe.csproj" "$HERE/probe/Program.cs" "$1/probe-build/"
  docker rm -f vv211-probe >/dev/null 2>&1 || true
  docker run -d --name vv211-probe --network vv211-net -v "$WORK/probe-build:/src" -w /src \
    ${PROBE_ENV:-} mcr.microsoft.com/dotnet/sdk:10.0 dotnet run -c Release >/dev/null
  docker rm -f vv211-nginx >/dev/null 2>&1 || true
  docker run -d --name vv211-nginx --network vv211-net -p "127.0.0.1:$PORT:80" -p "127.0.0.1:${TLS_PORT:-18443}:443" -p "127.0.0.1:${NOPROTO_PORT:-18444}:444" \
    -v "$WORK/cert:/etc/nginx/vv211-cert:ro" \
    -v "$HERE/vv211-locations.inc:/etc/nginx/vv211-locations.inc:ro" \
    -v "$HERE/nginx.conf:/etc/nginx/conf.d/default.conf:ro" \
    -v "$HERE/vv211-proxy.inc:/etc/nginx/vv211-proxy.inc:ro" \
    -v "$HERE/vv211-proxy-noproto.inc:/etc/nginx/vv211-proxy-noproto.inc:ro" \
    -v "$HERE/vv211-locations-noproto.inc:/etc/nginx/vv211-locations-noproto.inc:ro" nginx:stable >/dev/null
}

case "${2:-all}" in
  db) start_db ;;
  pleasanter) recreate_pleasanter ;;
  probe) cp "$HERE/probe/Program.cs" "$1/probe-build/" && docker restart vv211-probe >/dev/null ;;
  nginx) docker restart vv211-nginx >/dev/null ;;
  all) recreate_pleasanter; recreate_front "$1" ;;
  front) recreate_front "$1" ;;
esac
echo started
