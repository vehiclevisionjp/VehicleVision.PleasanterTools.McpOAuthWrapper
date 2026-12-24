#!/usr/bin/env bash
# #415 ログイン再利用モードで TOTP・LDAP・SAML のログインを経る通し確認の環境と実行。vv415- 名のコンテナ・ネットワークだけを扱う。
# 使い方: PLAYWRIGHT_CORE=<playwright-core のパス> bash routes.sh <workdir> <base|totp|ldap|saml|down>
#   前提: dotnet publish -c Release -o <workdir>/wrapper。base（DB・本体・利用者）を最初に 1 回実行する。
#   SAML は本体の状態 Cookie が HTTP で保存されないため、自己署名の HTTPS（https://localhost:18443）で公開する。
set -euo pipefail
export MSYS_NO_PATHCONV=1
HERE="$(cd "$(dirname "$0")" && pwd -W 2>/dev/null || pwd)"
mkdir -p "$1"
W="$(cd "$1" && pwd -W 2>/dev/null || pwd)"
export VV=vv415 NETID=215 PORT=18412
BASE="http://localhost:$PORT"
TAG=1.5.10.0
NET=$VV-net

json() { node -e '
const fs = require("fs"); const [f, expr] = process.argv.slice(1);
const raw = fs.readFileSync(f, "utf8"); const bom = raw.startsWith("\uFEFF"); const o = JSON.parse(raw.replace(/^\uFEFF/, ""));
new Function("o", "env", expr)(o, process.env); fs.writeFileSync(f, (bom ? "\uFEFF" : "") + JSON.stringify(o, null, 4));' "$W/Parameters/$1" "$2"; }

wrapper_config() {
  mkdir -p "$W/wrapper-config"
  cat > "$W/wrapper-config/General.json" <<JSON
{ "Enabled": true, "Issuer": "$1/", "PleasanterUrl": "http://$VV-pleasanter:8080/", "TenantId": 1, "AllowDevelopmentHttp": true,
  "AllowDynamicClientRegistration": true, "AllowedRedirectUris": ["http://localhost:18299/callback"], "StateDirectory": "App_Data/Wrapper",
  "TrustedProxyAddresses": ["10.252.$NETID.10"],
  "PleasanterSession": { "AllowInternalHttp": true, "PublicUrl": "$1/" },
  "LoginModes": ["PleasanterSession"] }
JSON
  cat > "$W/wrapper-config/Rds.json" <<JSON
{ "Dbms": "PostgreSQL", "Provider": "Local", "UserConnectionString": "Server=$VV-pg;Database=Implem.Pleasanter;UID=Implem.Pleasanter_User;PWD=$USER_PASSWORD;Search Path='\"Implem.Pleasanter\"'", "SqlCommandTimeOut": 30 }
JSON
}

wait_url() { for _ in $(seq 1 90); do curl -skf "$1" >/dev/null && return 0; sleep 2; done; echo "応答しません: $1" >&2; return 1; }

down() {
  for c in $VV-ldap $VV-keycloak; do docker rm -f $c >/dev/null 2>&1 || true; done
  bash "$HERE/up.sh" "$W" down
}

if [ "$2" = down ]; then down; exit 0; fi
bash "$HERE/up.sh" "$W" secrets
. "$W/secrets.env"
[ -f "$W/routes.env" ] || printf 'LDAP_ADMIN_PASSWORD=Aa1%s\nLDAP_USER_PASSWORD=Aa1%s\nKC_ADMIN_PASSWORD=Aa1%s\nKC_USER_PASSWORD=Aa1%s\n' \
  "$(openssl rand -hex 12)" "$(openssl rand -hex 12)" "$(openssl rand -hex 12)" "$(openssl rand -hex 12)" > "$W/routes.env"
. "$W/routes.env"
export KC_ADMIN_PASSWORD KC_USER_PASSWORD LDAP_ADMIN_PASSWORD

if [ "$2" = base ]; then
  cid=$(docker create "implem/pleasanter:$TAG"); rm_dir="$W/Parameters"; [ -d "$rm_dir" ] || docker cp "$cid:/app/App_Data/Parameters" "$rm_dir"; docker rm "$cid" >/dev/null
  json McpServer.json 'o.Enabled = true;'
  # 前の経路の設定が残っていれば、初回に控えた既定へ戻す。
  if [ -d "$W/Parameters.orig" ]; then cp "$W/Parameters.orig/"*.json "$W/Parameters/"; else cp -r "$W/Parameters" "$W/Parameters.orig"; fi
  wrapper_config "$BASE"
  bash "$HERE/up.sh" "$W" db
  bash "$HERE/up.sh" "$W" all
  wait_url "$BASE/users/login"
  BASE="$BASE" node "$HERE/e2e.cjs" "$W" setup
  exit 0
fi

# 経路ごとに、本体の設定を既定へ戻してから変える。
cp "$W/Parameters.orig/"Security.json "$W/Parameters.orig/"Authentication.json "$W/Parameters/"
case "$2" in
  totp)
    json Security.json 'o.SecondaryAuthentication.Mode = "DefaultEnable"; o.SecondaryAuthentication.NotificationType = "Totp";'
    ;;
  ldap)
    docker rm -f $VV-ldap >/dev/null 2>&1 || true
    docker run -d --name $VV-ldap --network $NET -e LDAP_ORGANISATION=vv415 -e LDAP_DOMAIN=example.test -e LDAP_ADMIN_PASSWORD="$LDAP_ADMIN_PASSWORD" -e LDAP_TLS=false osixia/openldap:1.5.0 >/dev/null
    for _ in $(seq 1 60); do docker exec $VV-ldap ldapsearch -x -H ldap://localhost -b dc=example,dc=test -D cn=admin,dc=example,dc=test -w "$LDAP_ADMIN_PASSWORD" -s base >/dev/null 2>&1 && break; sleep 2; done
    printf 'dn: uid=ldapuser1,dc=example,dc=test\nobjectClass: inetOrgPerson\ncn: LDAP User One\nsn: One\nuid: ldapuser1\nuserPassword: %s\n' "$LDAP_USER_PASSWORD" \
      | docker exec -i $VV-ldap ldapadd -x -H ldap://localhost -D cn=admin,dc=example,dc=test -w "$LDAP_ADMIN_PASSWORD" >/dev/null
    export LDAP_ROOT="ldap://$VV-ldap/dc=example,dc=test"
    json Authentication.json 'o.Provider = "LDAP"; o.DsProvider = "Novell"; Object.assign(o.LdapParameters[0], { LdapSearchRoot: env.LDAP_ROOT, LdapSearchProperty: "uid", LdapSyncUser: "cn=admin,dc=example,dc=test", LdapSyncPassword: env.LDAP_ADMIN_PASSWORD });'
    ;;
  saml)
    BASE=https://localhost:18443
    KC=http://localhost:18444
    docker rm -f $VV-keycloak >/dev/null 2>&1 || true
    KC_BOOTSTRAP_ADMIN_PASSWORD="$KC_ADMIN_PASSWORD" docker run -d --name $VV-keycloak --network $NET -p 127.0.0.1:18444:18444 \
      -e KC_BOOTSTRAP_ADMIN_USERNAME=kcadmin -e KC_BOOTSTRAP_ADMIN_PASSWORD -e KC_HTTP_PORT=18444 -e KC_HOSTNAME=$KC -e KC_HTTP_ENABLED=true \
      quay.io/keycloak/keycloak:26.4 start-dev >/dev/null
    wait_url "$KC/realms/master"
    SP="$BASE" KC="$KC" node -e '
      (async () => {
        const e = process.env;
        const t = (await (await fetch(e.KC + "/realms/master/protocol/openid-connect/token", { method: "POST", body: new URLSearchParams({ grant_type: "password", client_id: "admin-cli", username: "kcadmin", password: e.KC_ADMIN_PASSWORD }) })).json()).access_token;
        const post = async (p, b) => { const r = await fetch(e.KC + "/admin/realms" + p, { method: "POST", headers: { authorization: "Bearer " + t, "content-type": "application/json" }, body: JSON.stringify(b) }); if (!r.ok) { throw new Error(p + " " + r.status); } };
        await post("", { realm: "vv415", enabled: true, sslRequired: "none" });
        await post("/vv415/users", { username: "samluser1", enabled: true, email: "samluser1@example.invalid", emailVerified: true, firstName: "Saml", lastName: "User1", credentials: [{ type: "password", value: e.KC_USER_PASSWORD, temporary: false }] });
        await post("/vv415/clients", { clientId: e.SP + "/Saml2", protocol: "saml", enabled: true, redirectUris: [e.SP + "/*"], attributes: { "saml.server.signature": "true", "saml.assertion.signature": "false", "saml.client.signature": "false", saml_name_id_format: "username", "saml.force.post.binding": "true", saml_assertion_consumer_url_post: e.SP + "/Saml2/Acs", "saml.authnstatement": "true" } });
      })().catch(x => { console.error(x.message); process.exit(1); });'
    export SP="$BASE" KCURL="$KC" VVNAME=$VV
    json Authentication.json '
      o.Provider = "SAML";
      const p = o.SamlParameters;
      Object.assign(p.SPOptions, { EntityId: env.SP + "/Saml2", ReturnUrl: env.SP + "/Users/SamlLogin", AuthenticateRequestSigningBehavior: "Never", PublicOrigin: env.SP });
      Object.assign(p.IdentityProviders[0], { EntityId: env.KCURL + "/realms/vv415", SignOnUrl: env.KCURL + "/realms/vv415/protocol/saml", Binding: "HttpRedirect", LoadMetadata: true, MetadataLocation: "http://" + env.VVNAME + "-keycloak:18444/realms/vv415/protocol/saml/descriptor", SigningCertificate: null });'
    ;;
  *) echo "unknown route: $2" >&2; exit 2 ;;
esac

wrapper_config "$BASE"
bash "$HERE/up.sh" "$W" all
if [ "$2" = saml ]; then
  mkdir -p "$W/tls"
  [ -f "$W/tls/c.pem" ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/tls/k.pem" -out "$W/tls/c.pem" -days 2 -subj "//CN=localhost" -addext "subjectAltName=DNS:localhost" >/dev/null 2>&1
  sed -E 's/listen 80;/listen 443 ssl; ssl_certificate \/tls\/c.pem; ssl_certificate_key \/tls\/k.pem; proxy_buffer_size 32k; proxy_buffers 8 32k;/' "$W/nginx.generated.conf" > "$W/nginx.tls.conf"
  docker rm -f $VV-nginx >/dev/null
  docker run -d --name $VV-nginx --network $NET --ip 10.252.$NETID.10 -p 127.0.0.1:18443:443 -v "$W/nginx.tls.conf:/etc/nginx/conf.d/default.conf:ro" \
    -v "$HERE/vv212-proxy.inc:/etc/nginx/vv212-proxy.inc:ro" -v "$W/tls:/tls:ro" nginx:1.30 >/dev/null
fi
wait_url "$BASE/users/login"
wait_url "$BASE/.well-known/openid-configuration"
BASE="$BASE" node "$HERE/routes.cjs" "$W" "$2"
