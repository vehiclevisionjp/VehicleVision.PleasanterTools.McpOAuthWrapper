#!/usr/bin/env bash
# #255 SAML 連携の実機試験の環境。vv255- 名のコンテナ・ネットワークだけを扱う（vvdealer-*・k8s_*・pleasanter-testenv-* などには触れない）。
# 使い方: bash up.sh <workdir> <command>   （workdir は git 管理外の temp/yyyyMMdd_内容/）
#   command: db | pleasanter | keycloak | wrapper | nginx | all | down
# 構成: nginx（localhost:18255）が Pleasanter とラッパーへ振り分ける。Keycloak（localhost:18256）は、ラッパーと同じネットワークの名前空間を共有し、
#   ブラウザーとラッパーの両方から同じ URL（http://localhost:18256/realms/vv255）で届く（Authority を 1 つにするため）。
# 環境変数: TRUSTED_PROXY_NETWORKS（CIDR。指定すると TrustedProxyAddresses の代わりに TrustedProxyNetworks を使う）、ALLOW_CREATE_API_KEY（空でなければ createapikey を許可）、SUB（空ならルート配置、/wrapper ならサブパス）、LOGIN_MODES_JSON（既定 ["Saml"]）、SAML_SOURCE（metadata＝IdP 記述子の URL から取得、static＝証明書ファイルを置く。既定 metadata）、WRAPPER_ENV（docker run へ渡す -e の並び）、
#   ACCESS_RULES_JSON（ConnectionAccess の JSON。既定なし）、SAML_EXTRA_JSON（Saml に足す JSON の断片。例 ,"ClockSkewSeconds":30）
set -euo pipefail
export MSYS_NO_PATHCONV=1
HERE="$(cd "$(dirname "$0")" && pwd -W 2>/dev/null || pwd)"
LR="$HERE/../login-reuse"
WORK="$(cd "$1" && pwd -W 2>/dev/null || pwd)"
VV=vv255; NET=vv255-net; SUBNET=10.252.255.0/24; NGINX_IP=10.252.255.10
PORT=18255; KCPORT=18256; TAG=1.5.10.0
SUB="${SUB-}"
BASE="http://localhost:$PORT"
ISSUER="$BASE$SUB/"
gen() { head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
mkdir -p "$WORK"
if [ ! -f "$WORK/secrets.env" ] && [ "${2:-}" != "down" ]; then
  umask 077
  printf 'PG_PASSWORD=%s\nOWNER_PASSWORD=%s\nUSER_PASSWORD=%s\nADMIN_PASSWORD=%sAa1!\nUSER1_PASSWORD=%sAa1!\nUSER2_PASSWORD=%sAa1!\nKC_ADMIN_PASSWORD=%s\nKC_CLIENT_SECRET=%s\nKC_USER_PASSWORD=%sAa1!\n' \
    "$(gen)" "$(gen)" "$(gen)" "$(gen)" "$(gen)" "$(gen)" "$(gen)" "$(gen)" "$(gen)" > "$WORK/secrets.env"
fi
[ -f "$WORK/secrets.env" ] && . "$WORK/secrets.env"
SA="Server=${VV}-pg;Database=postgres;UID=postgres;PWD=${PG_PASSWORD:-}"
OW="Server=${VV}-pg;Database=Implem.Pleasanter;UID=Implem.Pleasanter_Owner;PWD=${OWNER_PASSWORD:-}"
US="Server=${VV}-pg;Database=Implem.Pleasanter;UID=Implem.Pleasanter_User;PWD=${USER_PASSWORD:-}"
dbenv() { printf 'Implem.Pleasanter_Rds_PostgreSQL_SaConnectionString=%s\nImplem.Pleasanter_Rds_PostgreSQL_OwnerConnectionString=%s\nImplem.Pleasanter_Rds_PostgreSQL_UserConnectionString=%s\n' "$SA" "$OW" "$US"; }
net() { docker network inspect $NET >/dev/null 2>&1 || docker network create --subnet $SUBNET $NET >/dev/null; }

params() {
  if [ ! -d "$WORK/Parameters" ]; then
    cid=$(docker create "implem/pleasanter:$TAG"); docker cp "$cid:/app/App_Data/Parameters" "$WORK/Parameters"; docker rm "$cid" >/dev/null
    sed -i 's/"Enabled": false/"Enabled": true/' "$WORK/Parameters/McpServer.json"
  fi
}
start_db() {
  net; params
  docker rm -f ${VV}-pg >/dev/null 2>&1 || true
  docker run -d --name ${VV}-pg --network $NET -e POSTGRES_PASSWORD="$PG_PASSWORD" postgres:17 >/dev/null
  for i in $(seq 1 40); do docker exec ${VV}-pg pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1 && break; sleep 2; done; sleep 3
  dbenv > "$WORK/dbenv.tmp"
  docker run --rm --network $NET --env-file "$WORK/dbenv.tmp" -v "$WORK/Parameters:/app/Implem.Pleasanter/App_Data/Parameters:ro" implem/pleasanter:codedefiner _rds /y
  rm -f "$WORK/dbenv.tmp"
}
start_pleasanter() {
  net; params
  docker rm -f ${VV}-pleasanter >/dev/null 2>&1 || true
  dbenv > "$WORK/dbenv.tmp"
  docker run -d --name ${VV}-pleasanter --network $NET --env-file "$WORK/dbenv.tmp" -v "$WORK/Parameters:/app/App_Data/Parameters:ro" "implem/pleasanter:$TAG" >/dev/null
  sleep 1; rm -f "$WORK/dbenv.tmp"
}
# Keycloak。ラッパーと名前空間を共有するため、nginx からは vv255-wrapper の名前でこのコンテナへ届くようにする（別名を付ける）。
start_keycloak() {
  net
  docker rm -f ${VV}-keycloak >/dev/null 2>&1 || true
  docker run -d --name ${VV}-keycloak --network $NET --network-alias ${VV}-wrapper -p "127.0.0.1:$KCPORT:$KCPORT" \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=kcadmin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$KC_ADMIN_PASSWORD" -e KC_HTTP_PORT=$KCPORT \
    -e KC_HOSTNAME="http://localhost:$KCPORT" -e KC_HTTP_ENABLED=true -e KC_HEALTH_ENABLED=true \
    quay.io/keycloak/keycloak:26.4 start-dev >/dev/null
  for i in $(seq 1 60); do curl -s "http://localhost:$KCPORT/realms/master" >/dev/null && break; sleep 3; done
  curl -s "http://localhost:$KCPORT/realms/master" >/dev/null || { echo "Keycloak が応答しません" >&2; exit 1; }
}
start_wrapper() {
  modes='["Saml"]'; [ -n "${LOGIN_MODES_JSON:-}" ] && modes="$LOGIN_MODES_JSON"
  rules=""; [ -n "${ACCESS_RULES_JSON:-}" ] && rules="\"ConnectionAccess\": $ACCESS_RULES_JSON,"
  extra="${SAML_EXTRA_JSON:-}"
  proxy="\"TrustedProxyAddresses\": [\"$NGINX_IP\"],"; [ -n "${TRUSTED_PROXY_NETWORKS:-}" ] && proxy="\"TrustedProxyNetworks\": [\"$TRUSTED_PROXY_NETWORKS\"],"
  createkey=""; [ -n "${ALLOW_CREATE_API_KEY:-}" ] && createkey="\"AllowCreateApiKey\": true,"
  idp="http://localhost:$KCPORT/realms/vv255"
  if [ "${SAML_SOURCE:-metadata}" = static ]; then
    # IdP の署名証明書を記述子から取り出して PEM で置く（ファイルは公開鍵のみ）。
    cert=$(curl -s "$idp/protocol/saml/descriptor" | grep -o '<dsig:X509Certificate>[^<]*\|<ds:X509Certificate>[^<]*\|<X509Certificate>[^<]*' | head -1 | sed 's/.*>//')
    mkdir -p "$WORK/wrapper/certs"
    printf -- '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' "$cert" > "$WORK/wrapper/certs/idp.pem"
    samlsrc="\"IdpEntityId\": \"$idp\", \"SingleSignOnUrl\": \"$idp/protocol/saml\", \"SigningCertificatePaths\": [\"/app/certs/idp.pem\"],"
  else
    samlsrc="\"IdpEntityId\": \"$idp\", \"IdpMetadataUrl\": \"$idp/protocol/saml/descriptor\","
  fi
  mkdir -p "$WORK/wrapper/App_Data/Parameters"
  cat > "$WORK/wrapper/App_Data/Parameters/General.json" <<JSON
{ "Enabled": true, "Issuer": "$ISSUER", "PleasanterUrl": "http://${VV}-pleasanter:8080/", "TenantId": 1, "AllowDevelopmentHttp": true,
  "AllowIssuerSubPath": $([ -n "$SUB" ] && echo true || echo false),
  "AllowDynamicClientRegistration": true, "AllowedRedirectUris": ["http://localhost:18299/callback"], "StateDirectory": "App_Data/Wrapper",
  $proxy
  "PleasanterSession": { "AllowInternalHttp": true, $createkey "PublicUrl": "$BASE/" },
  "LoginModes": $modes,
  $rules
  "Saml": { $samlsrc "MatchAttribute": ""$extra } }
JSON
  cat > "$WORK/wrapper/App_Data/Parameters/Rds.json" <<JSON
{ "Dbms": "PostgreSQL", "Provider": "Local", "UserConnectionString": "Server=${VV}-pg;Database=Implem.Pleasanter;UID=Implem.Pleasanter_User;PWD=$USER_PASSWORD;Search Path='\"Implem.Pleasanter\"'", "SqlCommandTimeOut": 30 }
JSON
  docker rm -f ${VV}-wrapper >/dev/null 2>&1 || true
  # SAML は共有の秘密を持たない（IdP の公開証明書だけ）。
  docker run -d ${E2E_WRAPPER_USER:+--user $E2E_WRAPPER_USER -e HOME=/tmp} --name ${VV}-wrapper --network container:${VV}-keycloak -v "$WORK/wrapper:/app" -w /app \
    ${WRAPPER_ENV:-} \
    -e ASPNETCORE_ENVIRONMENT=Development -e ASPNETCORE_URLS=http://0.0.0.0:8080 -e DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    mcr.microsoft.com/dotnet/sdk:10.0 dotnet VehicleVision.PleasanterTools.McpOAuthWrapper.dll >/dev/null
}
start_nginx() {
  net
  conf=nginx.conf; [ -n "$SUB" ] && conf=nginx-subpath.conf
  sed -E "s/vv212-(pg|pleasanter|wrapper|nginx)/${VV}-\1/g" "$LR/$conf" > "$WORK/nginx.generated.conf"
  docker rm -f ${VV}-nginx >/dev/null 2>&1 || true
  docker run -d --name ${VV}-nginx --network $NET --ip $NGINX_IP -p "127.0.0.1:$PORT:80" \
    -v "$WORK/nginx.generated.conf:/etc/nginx/conf.d/default.conf:ro" -v "$LR/vv212-proxy.inc:/etc/nginx/vv212-proxy.inc:ro" nginx:1.30 >/dev/null
}
down() {
  for c in ${VV}-nginx ${VV}-wrapper ${VV}-keycloak ${VV}-pleasanter ${VV}-pg; do docker rm -f "$c" >/dev/null 2>&1 || true; done
  docker network rm $NET >/dev/null 2>&1 || true
}
case "${2:-all}" in
  db) start_db ;; pleasanter) start_pleasanter ;; keycloak) start_keycloak ;; wrapper) start_wrapper ;; nginx) start_nginx ;;
  all) start_pleasanter; start_keycloak; start_wrapper; start_nginx ;;
  down) down ;;
esac
echo done
