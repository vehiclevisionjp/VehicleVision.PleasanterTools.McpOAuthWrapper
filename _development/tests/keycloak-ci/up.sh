#!/usr/bin/env bash
# #367 Keycloak を使う SAML・OIDC の実 IdP 試験（CI と手元）の環境。vv367- 名のコンテナ・ネットワークだけを扱う。
# 使い方: bash up.sh <workdir> [down]
#   workdir/keycloak.env に、管理者・クライアント・利用者の資格情報を乱数で作る（リポジトリに秘密を置かない。値は出力しない）。
#   Keycloak は localhost:18367 で待ち受ける。ラッパー（試験のホスト）と試験の HttpClient から同じ URL（http://localhost:18367/realms/vv367）で届く。
#   realm・クライアント・利用者は、試験（BridgeFlowTests.Keycloak.cs）が管理 API で作る。
set -euo pipefail
export MSYS_NO_PATHCONV=1
WORK="$(mkdir -p "$1" && cd "$1" && pwd -W 2>/dev/null || pwd)"
C=vv367-keycloak
NET=vv367-net
PORT=18367
IMAGE=quay.io/keycloak/keycloak:26.4
if [ "${2:-}" = "down" ]; then
  docker rm -f $C >/dev/null 2>&1 || true
  docker network rm $NET >/dev/null 2>&1 || true
  exit 0
fi
r() { head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }
if [ ! -f "$WORK/keycloak.env" ]; then
  umask 077
  printf 'KC_URL=http://localhost:%s\nKC_ADMIN_PASSWORD=Aa1%s\nKC_CLIENT_SECRET=%s\nKC_USER_PASSWORD=Aa1%s\n' "$PORT" "$(r)" "$(r)" "$(r)" > "$WORK/keycloak.env"
fi
. "$WORK/keycloak.env"
docker network inspect $NET >/dev/null 2>&1 || docker network create $NET >/dev/null
docker rm -f $C >/dev/null 2>&1 || true
docker run -d --name $C --network $NET -p "127.0.0.1:$PORT:$PORT" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=kcadmin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$KC_ADMIN_PASSWORD" -e KC_HTTP_PORT=$PORT \
  -e KC_HOSTNAME="http://localhost:$PORT" -e KC_HTTP_ENABLED=true \
  $IMAGE start-dev >/dev/null
ready=false
for i in $(seq 1 60); do
  if curl -s -f "http://localhost:$PORT/realms/master" >/dev/null; then ready=true; break; fi
  sleep 3
done
if [ "$ready" != true ]; then
  echo "Keycloak が起動しませんでした。" >&2
  docker logs --tail 50 $C 2>&1 | grep -v -i 'password' || true
  exit 1
fi
echo "started keycloak"
