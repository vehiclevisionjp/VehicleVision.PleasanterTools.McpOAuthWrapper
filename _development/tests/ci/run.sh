#!/usr/bin/env bash
# 通し確認（Docker の Pleasanter・Keycloak・nginx・LDAP・DB とブラウザー）を、モードごとに最初から最後まで通す。CI（.github/workflows/e2e.yml）と手元で同じ手順を使う。
# 使い方: bash run.sh <mode> <workdir> [down]
#   mode: idp-mode | saml-mode | password-mode | auto-issue | access-rules | rate-limit | apikey-issuer | login-reuse
#   workdir: Git 管理外の作業ディレクトリー（CI は $RUNNER_TEMP 配下。手元は temp/yyyyMMdd_内容/work）。
#   down: 通さずに、そのモードのコンテナ・ネットワーク（各モードの接頭辞のものだけ）を削除する。
# 前提:
#   - `dotnet publish -c Release src/VehicleVision.PleasanterTools.McpOAuthWrapper -o <workdir>/wrapper` を済ませる。
#   - ブラウザーを使うモード（idp-mode・saml-mode・login-reuse）は、<workdir>/browser に playwright-core を入れる。
#     CI は E2E_BROWSER=chromium で Playwright の Chromium を使う。未指定なら手元の Microsoft Edge を使う。
#   - apikey-issuer は、`dotnet build -c Release` を済ませる。
# 秘密（DB・利用者・IdP のパスワード、クライアントシークレット）は各 up.sh が乱数で作り、workdir の外へ出さない。
# 失敗時の診断のため、通した後の後片付けはしない。呼び出し側が、診断を採ってから down を実行する。
set -euo pipefail
export MSYS_NO_PATHCONV=1
# Windows の Git Bash では、Node へ渡すパスを Windows の形（pwd -W）にする。Linux では pwd -W が無いので pwd になる。
HERE="$(cd "$(dirname "$0")" && pwd -W 2>/dev/null || pwd)"
T="$(cd "$HERE/.." && pwd -W 2>/dev/null || pwd)"
MODE="${1:?mode を指定してください}"
mkdir -p "${2:?workdir を指定してください}"
W="$(cd "$2" && pwd -W 2>/dev/null || pwd)"
TAG=1.5.10.0

step() { echo; echo "=== $* ==="; }
# URL が成功（2xx・3xx）を返すまで待つ。起動中の nginx は 502 を返すため、応答の有無だけでは足りない。ランナーは遅いので、固定の sleep ではなく応答を待つ。
wait_url() {
  local url="$1" tries="${2:-90}"
  for _ in $(seq 1 "$tries"); do curl -sf "$url" >/dev/null && return 0; sleep 2; done
  echo "応答しません: $url" >&2
  return 1
}

if [ "${3:-}" = down ]; then
  case "$MODE" in
    idp-mode) bash "$T/idp-mode/up.sh" "$W" down ;;
    saml-mode) bash "$T/saml-mode/up.sh" "$W" down ;;
    login-reuse) bash "$T/login-reuse/up.sh" "$W" down ;;
    password-mode|auto-issue) bash "$T/password-mode/down.sh" ;;
    access-rules|rate-limit|apikey-issuer) bash "$T/$MODE/down.sh" ;;
    *) echo "unknown mode: $MODE" >&2; exit 2 ;;
  esac
  exit 0
fi

case "$MODE" in
  idp-mode)
    U=$T/idp-mode
    step "DB と CodeDefiner"; bash "$U/up.sh" "$W" db
    step "Pleasanter・Keycloak・ラッパー・nginx"; bash "$U/up.sh" "$W" all
    wait_url http://localhost:18214/users/login
    step "Keycloak の設定（realm・クライアント・利用者）"; node "$U/kc-setup.cjs" "$W" setup
    step "Pleasanter の利用者と API キー"; VV=vv214 BASE=http://localhost:18214 node "$T/login-reuse/e2e.cjs" "$W" setup
    step "通し確認（flow）"; node "$U/e2e.cjs" "$W" flow
    step "鍵のローテーション（rotate）"; node "$U/e2e.cjs" "$W" rotate
    step "完了の票の Cookie 結び付け（bind）"; node "$U/e2e.cjs" "$W" bind
    step "認証の新しさ・無効（recent-off）"; node "$U/e2e.cjs" "$W" recent-off
    step "認証の新しさ・有効（recent-on）"
    OIDC_EXTRA_JSON=',"ForceReauthentication":true,"RequireRecentAuthentication":true' bash "$U/up.sh" "$W" wrapper
    wait_url http://localhost:18214/.well-known/openid-configuration
    node "$U/e2e.cjs" "$W" recent-on
    step "許可・拒否リスト（rules）"
    ACCESS_RULES_JSON='{"Deny":{"UserIds":[2]}}' bash "$U/up.sh" "$W" wrapper
    wait_url http://localhost:18214/.well-known/openid-configuration
    node "$U/e2e.cjs" "$W" rules
    step "サブパス配置（flow）"
    SUB=/wrapper bash "$U/up.sh" "$W" wrapper
    SUB=/wrapper bash "$U/up.sh" "$W" nginx
    wait_url http://localhost:18214/wrapper/.well-known/openid-configuration
    SUB=/wrapper node "$U/e2e.cjs" "$W" flow
    ;;
  saml-mode)
    U=$T/saml-mode
    step "DB と CodeDefiner"; bash "$U/up.sh" "$W" db
    step "Pleasanter・Keycloak"; bash "$U/up.sh" "$W" pleasanter; bash "$U/up.sh" "$W" keycloak
    step "Keycloak の設定（realm・SAML クライアント・利用者）"; node "$U/kc-setup.cjs" "$W" setup
    step "ラッパー・nginx"; bash "$U/up.sh" "$W" wrapper; bash "$U/up.sh" "$W" nginx
    wait_url http://localhost:18255/users/login
    step "Pleasanter の利用者と API キー"; VV=vv255 BASE=http://localhost:18255 node "$T/login-reuse/e2e.cjs" "$W" setup
    step "通し確認（flow）"; node "$U/e2e.cjs" "$W" flow
    step "署名なしのアサーションの拒否（unsigned）"; node "$U/e2e.cjs" "$W" unsigned
    step "完了の票の Cookie 結び付け（bind）"; node "$U/e2e.cjs" "$W" bind
    step "認証の新しさ・無効（recent-off）"; node "$U/e2e.cjs" "$W" recent-off
    step "認証の新しさ・有効（recent-on）"
    SAML_EXTRA_JSON=',"ForceReauthentication":true,"RequireRecentAuthentication":true' bash "$U/up.sh" "$W" wrapper
    wait_url http://localhost:18255/account/saml/metadata
    node "$U/e2e.cjs" "$W" recent-on
    step "鍵のローテーション（rotate）"
    SAML_EXTRA_JSON=',"MinimumRefreshMinutes":1' bash "$U/up.sh" "$W" wrapper
    wait_url http://localhost:18255/account/saml/metadata
    node "$U/e2e.cjs" "$W" rotate
    step "静的な証明書（flow）"
    SAML_SOURCE=static bash "$U/up.sh" "$W" wrapper
    wait_url http://localhost:18255/account/saml/metadata
    node "$U/e2e.cjs" "$W" flow
    step "サブパス配置（flow）"
    SUB=/wrapper bash "$U/up.sh" "$W" wrapper
    SUB=/wrapper bash "$U/up.sh" "$W" nginx
    wait_url http://localhost:18255/wrapper/account/saml/metadata
    SUB=/wrapper node "$U/e2e.cjs" "$W" flow
    ;;
  password-mode)
    U=$T/password-mode
    step "DB・Pleasanter（PostgreSQL）"; ENABLE_MCP_SERVER=1 bash "$U/up.sh" "$W" pg
    step "OpenLDAP"; bash "$U/ldap-up.sh" "$W"
    for c in setup local limit apikey ldap totp config; do step "e2e $c"; node "$U/e2e.cjs" "$W" pg "$c"; done
    ;;
  auto-issue)
    U=$T/password-mode
    step "DB・Pleasanter（PostgreSQL）"; ENABLE_MCP_SERVER=1 bash "$U/up.sh" "$W" pg
    for c in setup autoissue; do step "e2e $c"; node "$U/e2e.cjs" "$W" pg "$c"; done
    ;;
  access-rules)
    U=$T/access-rules
    step "DB・Pleasanter（PostgreSQL）"; ENABLE_MCP_SERVER=1 bash "$U/up.sh" "$W" pg
    step "e2e setup"; node "$U/e2e.cjs" "$W" pg setup
    step "e2e run（QUICK=1）"; QUICK=1 node "$U/e2e.cjs" "$W" pg run
    step "e2e rund（ログイン再利用モード）"; node "$U/e2e.cjs" "$W" pg rund
    ;;
  rate-limit)
    U=$T/rate-limit
    step "DB・Pleasanter（PostgreSQL）"; ENABLE_MCP_SERVER=1 bash "$U/up.sh" "$W" pg
    step "e2e setup"; node "$U/e2e.cjs" "$W" pg setup
    step "e2e run"; node "$U/e2e.cjs" "$W" pg run
    ;;
  apikey-issuer)
    U=$T/apikey-issuer
    ISSUER_DLL="$(cd "$T/../.." && { pwd -W 2>/dev/null || pwd; })/src/VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer/bin/Release/net10.0/apikey-issuer.dll"
    step "DB・Pleasanter（PostgreSQL）"; ENABLE_MCP_SERVER=1 bash "$U/up.sh" "$W" pg
    step "CLI の結合試験"
    dotnet "$U/IntegrationTests/bin/Release/net10.0/IntegrationTests.dll" "$W" pg "$ISSUER_DLL"
    step "ツールで発行したキーを、本体の API と MCP が受け付けること"
    out="$(node "$U/cli-key-works.cjs" "$W" pg "$ISSUER_DLL")"
    echo "$out"
    echo "$out" | tail -n 1 | node -e 'const r = JSON.parse(require("fs").readFileSync(0, "utf8")); const ok = r.cliExit === 0 && r.keyIsHex128 === true && r.api === 200 && r.mcp === 200; console.log(ok ? "OK" : "NG"); process.exit(ok ? 0 : 1);'
    ;;
  login-reuse)
    U=$T/login-reuse
    export VV=vv212 BASE=http://localhost:18212
    if [ ! -d "$W/Parameters" ]; then
      cid=$(docker create "implem/pleasanter:$TAG"); docker cp "$cid:/app/App_Data/Parameters" "$W/Parameters"; docker rm "$cid" >/dev/null
      sed -i 's/^    "Enabled": false,/    "Enabled": true,/' "$W/Parameters/McpServer.json"
    fi
    mkdir -p "$W/wrapper-config"
    bash "$U/up.sh" "$W" secrets
    . "$W/secrets.env"
    cat > "$W/wrapper-config/General.json" <<JSON
{ "Enabled": true, "Issuer": "$BASE/", "PleasanterUrl": "http://vv212-pleasanter:8080/", "TenantId": 1, "AllowDevelopmentHttp": true,
  "AllowDynamicClientRegistration": true, "AllowedRedirectUris": ["http://localhost:18299/callback"], "StateDirectory": "App_Data/Wrapper",
  "TrustedProxyAddresses": ["10.252.212.10"],
  "PleasanterSession": { "AllowInternalHttp": true, "PublicUrl": "$BASE/" },
  "LoginModes": ["PleasanterSession"] }
JSON
    cat > "$W/wrapper-config/Rds.json" <<JSON
{ "Dbms": "PostgreSQL", "Provider": "Local", "UserConnectionString": "Server=vv212-pg;Database=Implem.Pleasanter;UID=Implem.Pleasanter_User;PWD=$USER_PASSWORD;Search Path='\"Implem.Pleasanter\"'", "SqlCommandTimeOut": 30 }
JSON
    step "DB と CodeDefiner"; bash "$U/up.sh" "$W" db
    step "Pleasanter・ラッパー・nginx"; bash "$U/up.sh" "$W" all
    wait_url "$BASE/users/login"
    step "Pleasanter の利用者と API キー（setup）"; node "$U/e2e.cjs" "$W" setup
    step "通し確認（flow）"; node "$U/e2e.cjs" "$W" flow
    ;;
  *)
    echo "unknown mode: $MODE" >&2; exit 2 ;;
esac
step "完了: $MODE"
