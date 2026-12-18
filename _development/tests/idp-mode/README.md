# IdP 連携（OIDC）の実機試験（#214）

Docker の Pleasanter 1.5.10.0（PostgreSQL 17）・Keycloak 26.4・nginx と、Docker 上のラッパー（Release の publish 出力）で、IdP 連携モード（OIDC）を通します。
結果は [検証記録](../../IdP連携モード（OIDC）の検証記録.md) です。CI では、E2E の workflow（`.github/workflows/e2e.yml`）が `_development/tests/ci/run.sh idp-mode` で通します（手元の手順は下記。CI の仕組みは [開発ガイド](../../../_documents/開発ガイド.md) の「Docker の通し確認」）。 なお、Keycloak のログイン画面を使う一部の確認は、別に `keycloak-tests` でも実行します（[keycloak-ci](../keycloak-ci/README.md)）。

## 前提

- Docker、Node.js 24 以上、.NET SDK 10、Microsoft Edge を使えること。イメージは `implem/pleasanter:1.5.10.0`・`implem/pleasanter:codedefiner`・`postgres:17`・`quay.io/keycloak/keycloak:26.4`・`nginx:stable`・`mcr.microsoft.com/dotnet/sdk:10.0`
- 作業ディレクトリーは、Git 管理外の `temp/yyyyMMdd_内容/work` に置きます。秘密（`secrets.env`）はスクリプトが乱数で作ります。`work/browser` に `npm i playwright-core` します（`PLAYWRIGHT_CORE` で場所を指定できます）
- コンテナ・ネットワークは `vv214` で始まる名前だけを扱います。ほかの名前（`vvdealer-*`・`k8s_*` など）には触れません。ポートは 127.0.0.1 の 18214（nginx）・18215（Keycloak）です

## 手順

```bash
W=$(pwd -W)/temp/20261201_idp/work   # Windows の Git Bash の場合。ほかは絶対パス
dotnet publish -c Release src/VehicleVision.PleasanterTools.McpOAuthWrapper -o $W/wrapper
bash _development/tests/idp-mode/up.sh $W db          # DB と CodeDefiner
bash _development/tests/idp-mode/up.sh $W all         # Pleasanter・Keycloak・ラッパー・nginx（ルート配置）
node _development/tests/idp-mode/kc-setup.cjs $W setup                     # realm・クライアント・利用者
VV=vv214 BASE=http://localhost:18214 PLAYWRIGHT_CORE=$W/browser/node_modules/playwright-core \
  node _development/tests/login-reuse/e2e.cjs $W setup                      # Pleasanter の利用者と API キー
PLAYWRIGHT_CORE=... node _development/tests/idp-mode/e2e.cjs $W flow       # 通し確認
PLAYWRIGHT_CORE=... node _development/tests/idp-mode/e2e.cjs $W rotate     # 鍵のローテーション（約 2 分）
PLAYWRIGHT_CORE=... node _development/tests/idp-mode/e2e.cjs $W bind       # 完了の票の Cookie 結び付け（#330）
PLAYWRIGHT_CORE=... node _development/tests/idp-mode/e2e.cjs $W recent-off # 認証の新しさ（#345）が無効（既定）のとき、再認証されないこと

# 認証の新しさ（Oidc:ForceReauthentication と RequireRecentAuthentication を有効にして起動し直す）
OIDC_EXTRA_JSON=',"ForceReauthentication":true,"RequireRecentAuthentication":true' bash _development/tests/idp-mode/up.sh $W wrapper
PLAYWRIGHT_CORE=... node _development/tests/idp-mode/e2e.cjs $W recent-on  # max_age=0 で再認証され、auth_time の検証を通ること

# サブパス配置（Issuer が /wrapper/）。ラッパーと nginx を、SUB 付きで起動し直す
SUB=/wrapper bash _development/tests/idp-mode/up.sh $W wrapper
SUB=/wrapper bash _development/tests/idp-mode/up.sh $W nginx
SUB=/wrapper PLAYWRIGHT_CORE=... node _development/tests/idp-mode/e2e.cjs $W flow

# 許可・拒否リスト（ACCESS_RULES_JSON 付きで起動し直す）
ACCESS_RULES_JSON='{"Deny":{"UserIds":[2]}}' bash _development/tests/idp-mode/up.sh $W wrapper
PLAYWRIGHT_CORE=... node _development/tests/idp-mode/e2e.cjs $W rules

# 後片付け（vv214 のコンテナとネットワークを削除）
bash _development/tests/idp-mode/up.sh $W down
```

## 構成

Keycloak は、ラッパーと同じネットワークの名前空間を共有します（`--network container:`）。ブラウザーとラッパーの両方から、同じ URL（`http://localhost:18215/realms/vv214`）で IdP に届くため、`Authority` を 1 つにできます。nginx からは、ネットワークの別名 `vv214-wrapper` で Keycloak のコンテナ（＝ラッパーの待ち受け）へ届きます。

## 注意

- 試験用の環境にだけ実行します。利用者の作成・状態の変更を行うため、既存・本番の DB へ向けてはいけません
- ラッパーの OAuth の入口の制限（接続元ごとに 1 分 30 回）に当たらないよう、スクリプトは 1 回の通しの間隔を空けます
- `bind` は、IdP から戻る最後の転送（リダイレクト）を止め、完了の URL を別のブラウザーへ渡します（Playwright の route は転送の 2 つ目以降を捕まえられないため、IdP の応答から戻り先を控えて開き直します）。HTTP の構成では Cookie の SameSite は常に Lax で、HTTPS のときだけ指定どおりになります
- `recent-on` は Keycloak が `max_age=0` に従うことに依存します（Keycloak 26.4 で確認）。IdP が再認証を無視して古い `auth_time` を返す場合の拒否は、Docker では作れず、単体試験（`OidcAuthTimeRules`）だけで確かめます
- 出力・記録にパスワード・キー・トークンの値は含めません（ログと OAuth の状態を grep して 0 件を確認します）
