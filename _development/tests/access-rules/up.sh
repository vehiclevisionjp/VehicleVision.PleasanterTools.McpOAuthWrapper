#!/usr/bin/env bash
# #213 実機試験の環境。専用の vv213- 名のコンテナ・ネットワークだけを扱う（vvdealer-*・k8s_* などには触れない）。
# 使い方: bash up.sh <workdir> <pg|mssql|mysql>
#   workdir は ignored の temp 配下。secrets.env（無ければ乱数で作る）と <dbms>/ を置く。
#   DB コンテナ（vv213-<dbms>-db）を起動し、Pleasanter 1.5.10.0 の CodeDefiner でスキーマを作り、
#   Pleasanter 本体（vv213-<dbms>-app）を起動する。ポートは 127.0.0.1 の空きポート（<dbms>/ports.env に書く）。
set -euo pipefail
PFX="${VV_PREFIX:-vv213}"
export MSYS_NO_PATHCONV=1
WORK="$(cd "$1" && pwd -W 2>/dev/null || pwd)"
KIND="$2"
TAG="${PLEASANTER_TAG:-1.5.10.0}"
NET=${PFX}-net
DBC="${PFX}-$KIND-db"
APP="${PFX}-$KIND-app"

[ -f "$WORK/secrets.env" ] || {
  r() { head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20; }
  { echo "DB_ADMIN_PASSWORD=Aa1!$(r)"; echo "OWNER_PASSWORD=Aa1!$(r)"; echo "USER_PASSWORD=Aa1!$(r)"; echo "ADMIN_NEW_PASSWORD=Aa1!$(r)"; } > "$WORK/secrets.env"
}
. "$WORK/secrets.env"
mkdir -p "$WORK/$KIND"

case "$KIND" in
  pg)    RDS=PostgreSQL; IMAGE=postgres:17; DBPORT=5432
         SA="Server=$DBC;Database=postgres;UID=postgres;PWD=$DB_ADMIN_PASSWORD"
         OW="Server=$DBC;Database=Implem.Pleasanter;UID=Implem.Pleasanter_Owner;PWD=$OWNER_PASSWORD"
         US="Server=$DBC;Database=Implem.Pleasanter;UID=Implem.Pleasanter_User;PWD=$USER_PASSWORD" ;;
  mssql) RDS=SQLServer; IMAGE="mcr.microsoft.com/mssql/server:${MSSQL_TAG:-2022-latest}"; DBPORT=1433
         SA="Server=$DBC,1433;Database=master;UID=sa;PWD=$DB_ADMIN_PASSWORD;TrustServerCertificate=True"
         OW="Server=$DBC,1433;Database=Implem.Pleasanter;UID=Implem.Pleasanter_Owner;PWD=$OWNER_PASSWORD;TrustServerCertificate=True"
         US="Server=$DBC,1433;Database=Implem.Pleasanter;UID=Implem.Pleasanter_User;PWD=$USER_PASSWORD;TrustServerCertificate=True" ;;
  mysql) RDS=MySQL; IMAGE=mysql:8.0; DBPORT=3306
         SA="Server=$DBC;Database=mysql;UID=root;PWD=$DB_ADMIN_PASSWORD"
         OW="Server=$DBC;Database=Implem.Pleasanter;UID=Implem.Pleasanter_Owner;PWD=$OWNER_PASSWORD"
         US="Server=$DBC;Database=Implem.Pleasanter;UID=Implem.Pleasanter_User;PWD=$USER_PASSWORD" ;;
  *) echo "unknown dbms: $KIND" >&2; exit 2 ;;
esac

# 既定のパラメーターをイメージから取り出し、Dbms だけを変える。
if [ ! -d "$WORK/$KIND/Parameters" ]; then
  cid=$(docker create "implem/pleasanter:$TAG")
  docker cp "$cid:/app/App_Data/Parameters" "$WORK/$KIND/Parameters"
  docker rm "$cid" >/dev/null
  sed -i "s/\"Dbms\": \"[A-Za-z]*\"/\"Dbms\": \"$RDS\"/" "$WORK/$KIND/Parameters/Rds.json"
fi

# 本体の MCP サーバー機能（McpServer.json の先頭の Enabled だけ。RateLimit は触らない）を、起動の前に有効にする。
if [ -n "${ENABLE_MCP_SERVER:-}" ]; then
  sed -i 's/^    "Enabled": false,/    "Enabled": true,/' "$WORK/$KIND/Parameters/McpServer.json"
fi

dbenv() {
  printf 'Implem.Pleasanter_Rds_%s_SaConnectionString=%s\nImplem.Pleasanter_Rds_%s_OwnerConnectionString=%s\nImplem.Pleasanter_Rds_%s_UserConnectionString=%s\n' \
    "$RDS" "$SA" "$RDS" "$OW" "$RDS" "$US"
}

docker network inspect $NET >/dev/null 2>&1 || docker network create $NET >/dev/null
docker rm -f "$APP" "$DBC" >/dev/null 2>&1 || true
case "$KIND" in
  pg)    docker run -d --name $DBC --network $NET -p "127.0.0.1::$DBPORT" -e POSTGRES_PASSWORD="$DB_ADMIN_PASSWORD" $IMAGE >/dev/null
         for i in $(seq 1 40); do docker exec $DBC pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1 && break; sleep 2; done; sleep 3 ;;
  mssql) docker run -d --name $DBC --network $NET -p "127.0.0.1::$DBPORT" -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD="$DB_ADMIN_PASSWORD" $IMAGE >/dev/null
         for i in $(seq 1 60); do docker exec $DBC /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P "$DB_ADMIN_PASSWORD" -Q "select 1" >/dev/null 2>&1 && break; sleep 3; done ;;
  mysql) docker run -d --name $DBC --network $NET -p "127.0.0.1::$DBPORT" -e MYSQL_ROOT_PASSWORD="$DB_ADMIN_PASSWORD" $IMAGE >/dev/null
         for i in $(seq 1 60); do docker exec $DBC mysqladmin -uroot -p"$DB_ADMIN_PASSWORD" ping >/dev/null 2>&1 && break; sleep 3; done; sleep 5 ;;
esac

dbenv > "$WORK/$KIND/dbenv.tmp"
docker run --rm --network $NET --env-file "$WORK/$KIND/dbenv.tmp" \
  -v "$WORK/$KIND/Parameters:/app/Implem.Pleasanter/App_Data/Parameters:ro" \
  implem/pleasanter:codedefiner _rds /y
docker run -d --name "$APP" --network $NET -p "127.0.0.1::8080" --env-file "$WORK/$KIND/dbenv.tmp" \
  -v "$WORK/$KIND/Parameters:/app/App_Data/Parameters:ro" "implem/pleasanter:$TAG" >/dev/null
sleep 2
rm -f "$WORK/$KIND/dbenv.tmp"
{
  echo "DBPORT=$(docker port $DBC $DBPORT/tcp | head -1 | awk -F: '{print $NF}')"
  echo "APPPORT=$(docker port $APP 8080/tcp | head -1 | awk -F: '{print $NF}')"
} > "$WORK/$KIND/ports.env"
# 本体が応答するまで待つ（ランナーは遅い）。
. "$WORK/$KIND/ports.env"
for i in $(seq 1 90); do curl -s "http://127.0.0.1:$APPPORT/users/login" >/dev/null && break; sleep 2; done
curl -s "http://127.0.0.1:$APPPORT/users/login" >/dev/null || { echo "Pleasanter が応答しません" >&2; exit 1; }
echo "started $KIND"
