# SAML 連携の実機試験（#255）

Docker の Pleasanter 1.5.10.0（PostgreSQL 17）・Keycloak 26.4（SAML）・nginx と、Docker 上のラッパー（Release の publish 出力）で、IdP 連携モード（SAML）を通します。
結果は [検証記録](../../SAML連携モードの検証記録.md) です。CI では、E2E の workflow（`.github/workflows/e2e.yml`）が `_development/tests/ci/run.sh saml-mode` で通します（手元の手順は下記。CI の仕組みは [開発ガイド](../../../_documents/開発ガイド.md) の「Docker の通し確認」）。 なお、Keycloak のログイン画面を使う一部の確認は、別に `keycloak-tests` でも実行します（[keycloak-ci](../keycloak-ci/README.md)）。

## 前提

- Docker、Node.js 24 以上、.NET SDK 10、Microsoft Edge を使えること。イメージは `idp-mode`（OIDC）と同じです
- 作業ディレクトリーは、Git 管理外の `temp/yyyyMMdd_内容/work` に置きます。秘密（`secrets.env`）はスクリプトが乱数で作ります。`work/browser` に `npm i playwright-core` します（`PLAYWRIGHT_CORE` で場所を指定できます）
- コンテナ・ネットワークは `vv255` で始まる名前だけを扱います。ほかの名前には触れません。ポートは 127.0.0.1 の 18255（nginx）・18256（Keycloak）です

## 手順

```bash
W=$(pwd -W)/temp/20261217_saml/work   # Windows の Git Bash の場合。ほかは絶対パス
export MSYS_NO_PATHCONV=1
dotnet publish -c Release src/VehicleVision.PleasanterTools.McpOAuthWrapper -o $W/wrapper
bash _development/tests/saml-mode/up.sh $W db
bash _development/tests/saml-mode/up.sh $W pleasanter
bash _development/tests/saml-mode/up.sh $W keycloak
node _development/tests/saml-mode/kc-setup.cjs $W setup          # realm・SAML クライアント（ルート用とサブパス用）・利用者
bash _development/tests/saml-mode/up.sh $W wrapper               # 既定は IdP の記述子（メタデータ URL）から取得
bash _development/tests/saml-mode/up.sh $W nginx
VV=vv255 BASE=http://localhost:18255 PLAYWRIGHT_CORE=$W/browser/node_modules/playwright-core \
  node _development/tests/login-reuse/e2e.cjs $W setup           # Pleasanter の利用者と API キー
export PLAYWRIGHT_CORE=$W/browser/node_modules/playwright-core
node _development/tests/saml-mode/e2e.cjs $W flow                # 通し確認
node _development/tests/saml-mode/e2e.cjs $W unsigned            # アサーションの署名なしを拒否すること
node _development/tests/saml-mode/e2e.cjs $W bind                # 完了の票の Cookie 結び付け（#330）
node _development/tests/saml-mode/e2e.cjs $W recent-off          # 認証の新しさ（#332）が無効（既定）のとき、再認証されないこと

# 認証の新しさ（Saml:ForceReauthentication と RequireRecentAuthentication を有効にして起動し直す）
SAML_EXTRA_JSON=',"ForceReauthentication":true,"RequireRecentAuthentication":true' bash _development/tests/saml-mode/up.sh $W wrapper
node _development/tests/saml-mode/e2e.cjs $W recent-on           # ForceAuthn で再認証され、AuthnInstant の検証を通ること

# 鍵のローテーション（最小の間隔を 1 分にして起動し直す。約 3 分）
SAML_EXTRA_JSON=',"MinimumRefreshMinutes":1' bash _development/tests/saml-mode/up.sh $W wrapper
node _development/tests/saml-mode/e2e.cjs $W rotate

# 静的な証明書のモード
SAML_SOURCE=static bash _development/tests/saml-mode/up.sh $W wrapper
node _development/tests/saml-mode/e2e.cjs $W flow

# サブパス配置（Issuer が /wrapper/）
export SUB=/wrapper
bash _development/tests/saml-mode/up.sh $W wrapper
bash _development/tests/saml-mode/up.sh $W nginx
node _development/tests/saml-mode/e2e.cjs $W flow

# 後片付け（vv255 のコンテナとネットワークを削除）
bash _development/tests/saml-mode/up.sh $W down
```

## 構成

`idp-mode` と同じく、Keycloak はラッパーと同じネットワークの名前空間を共有します。ブラウザーとラッパーの両方から、同じ URL（`http://localhost:18256/realms/vv255`）で IdP に届くため、IdP の EntityID と SSO の URL を 1 つにできます。
SAML クライアントは Keycloak に 2 つ（ルート用とサブパス用）作ります。EntityID は `{Issuer}account/saml/metadata`（ラッパーの既定）です。

## 注意

- `bind` は、ACS の応答（302）を受けて完了の URL を控え、ブラウザーには無害な転送先を返します。HTTP の構成では Cookie の SameSite は常に Lax で、SAML が使う `SameSite=None` は HTTPS のときだけ付くため、ここでは確かめられません
- `recent-on` は Keycloak が `ForceAuthn` に従うことに依存します（Keycloak 26.4 で確認）。古い `AuthnInstant` の拒否は Docker では作れず、単体試験だけで確かめます
