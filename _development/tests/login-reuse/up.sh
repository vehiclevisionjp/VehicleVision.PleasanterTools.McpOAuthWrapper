#!/usr/bin/env bash
# #212・#220 の通し確認用の環境。既定は vv212-（VV=vv220 などで変更）で始まる専用のコンテナ・ネットワークだけを扱う（既存の vvdealer-* や k8s_* には触れない）。
# 使い方: bash up.sh <workdir> <command>
#   workdir は git 管理外の temp/yyyyMMdd_内容/。secrets.env（自動生成）、Parameters/（Pleasanter の既定の設定をコピーしておく）、
#   wrapper/（dotnet publish の出力）を置く。秘密は workdir の外へ出さない。
#   command: secrets | db | pleasanter | wrapper | nginx | all | down
set -euo pipefail
export MSYS_NO_PATHCONV=1
HERE="$(cd "$(dirname "$0")" && pwd -W 2>/dev/null || pwd)"
WORK="$(cd "$1" && pwd -W 2>/dev/null || pwd)"
TAG="${PLEASANTER_TAG:-1.5.10.0}"
PORT="${PORT:-18212}"
VV="${VV:-vv212}"
NETID="${NETID:-212}"
SUBNET="10.252.$NETID.0/24"
NGINX_IP="10.252.$NETID.10"
# NGINX_CONF: 振り分けの設定（既定は nginx.conf）。中の vv212- は VV に置き換えて workdir へ書き出す。

gen() { head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
if [ ! -f "$WORK/secrets.env" ] && [ "${2:-}" != "down" ]; then
  umask 077
  printf 'PG_PASSWORD=%s\nOWNER_PASSWORD=%s\nUSER_PASSWORD=%s\nADMIN_PASSWORD=%sAa1!\nUSER1_PASSWORD=%sAa1!\nUSER2_PASSWORD=%sAa1!\n' \
    "$(gen)" "$(gen)" "$(gen)" "$(gen)" "$(gen)" "$(gen)" > "$WORK/secrets.env"
fi
[ -f "$WORK/secrets.env" ] && . "$WORK/secrets.env"

SA="Server=${VV}-pg;Database=postgres;UID=postgres;PWD=${PG_PASSWORD:-}"
OW="Server=${VV}-pg;Database=Implem.Pleasanter;UID=Implem.Pleasanter_Owner;PWD=${OWNER_PASSWORD:-}"
US="Server=${VV}-pg;Database=Implem.Pleasanter;UID=Implem.Pleasanter_User;PWD=${USER_PASSWORD:-}"
dbenv() {
  printf 'Implem.Pleasanter_Rds_PostgreSQL_SaConnectionString=%s\nImplem.Pleasanter_Rds_PostgreSQL_OwnerConnectionString=%s\nImplem.Pleasanter_Rds_PostgreSQL_UserConnectionString=%s\n' "$SA" "$OW" "$US"
}

net() { docker network inspect ${VV}-net >/dev/null 2>&1 || docker network create --subnet $SUBNET ${VV}-net >/dev/null; }

start_db() {
  net
  docker rm -f ${VV}-pg >/dev/null 2>&1 || true
  docker run -d --name ${VV}-pg --network ${VV}-net -e POSTGRES_PASSWORD="$PG_PASSWORD" postgres:17 >/dev/null
  for i in $(seq 1 40); do docker exec ${VV}-pg pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1 && break; sleep 2; done; sleep 3
  dbenv > "$WORK/dbenv.tmp"
  docker run --rm --network ${VV}-net --env-file "$WORK/dbenv.tmp" \
    -v "$WORK/Parameters:/app/Implem.Pleasanter/App_Data/Parameters:ro" implem/pleasanter:codedefiner _rds /y
  rm -f "$WORK/dbenv.tmp"
}

start_pleasanter() {
  net
  docker rm -f ${VV}-pleasanter >/dev/null 2>&1 || true
  dbenv > "$WORK/dbenv.tmp"
  docker run -d --name ${VV}-pleasanter --network ${VV}-net --env-file "$WORK/dbenv.tmp" \
    -v "$WORK/Parameters:/app/App_Data/Parameters:ro" "implem/pleasanter:$TAG" >/dev/null
  sleep 1; rm -f "$WORK/dbenv.tmp"
}

# wrapper/ は dotnet publish の出力。設定は workdir の wrapper-config/（General.json・Rds.json）から重ねる。
start_wrapper() {
  net
  mkdir -p "$WORK/wrapper/App_Data/Parameters"
  cp "$WORK/wrapper-config/General.json" "$WORK/wrapper-config/Rds.json" "$WORK/wrapper/App_Data/Parameters/"
  docker rm -f ${VV}-wrapper >/dev/null 2>&1 || true
  docker run -d ${E2E_WRAPPER_USER:+--user $E2E_WRAPPER_USER -e HOME=/tmp} --name ${VV}-wrapper --network ${VV}-net -v "$WORK/wrapper:/app" -w /app \
    ${WRAPPER_ENV:-} -e ASPNETCORE_ENVIRONMENT=Development -e ASPNETCORE_URLS=http://0.0.0.0:8080 -e DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    mcr.microsoft.com/dotnet/sdk:10.0 dotnet VehicleVision.PleasanterTools.McpOAuthWrapper.dll >/dev/null
}

start_nginx() {
  net
  sed -E "s/vv212-(pg|pleasanter|wrapper|nginx)/${VV}-\1/g" "$HERE/${NGINX_CONF:-nginx.conf}" > "$WORK/nginx.generated.conf"
  docker rm -f ${VV}-nginx >/dev/null 2>&1 || true
  docker run -d --name ${VV}-nginx --network ${VV}-net --ip $NGINX_IP -p "127.0.0.1:$PORT:80" \
    -v "$WORK/nginx.generated.conf:/etc/nginx/conf.d/default.conf:ro" -v "$HERE/vv212-proxy.inc:/etc/nginx/vv212-proxy.inc:ro" nginx:1.30 >/dev/null
}

down() {
  for c in ${VV}-nginx ${VV}-wrapper ${VV}-pleasanter ${VV}-pg; do docker rm -f "$c" >/dev/null 2>&1 || true; done
  docker network rm ${VV}-net >/dev/null 2>&1 || true
}

case "${2:-all}" in
  secrets) echo "secrets.env を用意しました（値は表示しません）" ;;
  db) start_db ;;
  pleasanter) start_pleasanter ;;
  wrapper) start_wrapper ;;
  nginx) start_nginx ;;
  all) start_pleasanter; start_wrapper; start_nginx ;;
  down) down ;;
esac
echo done
