# ID／パスワードモードの実機試験（#216）

Docker の試験用 DB・Pleasanter 1.5.10.0・OpenLDAP と、Docker（Linux）上のラッパーで、ID／パスワードモードを通します。
結果は [検証記録](../../パスワードモードの検証記録.md) です。CI では、6 の LDAP への接続の自動試験を `ldap-tests` ジョブで、通し確認の全体を E2E の workflow（`.github/workflows/e2e.yml`、`_development/tests/ci/run.sh password-mode`）で実行します（[開発ガイド](../../../_documents/開発ガイド.md) の「Docker の通し確認」）。

## 前提

- Docker、Node.js 24 以上、.NET SDK 10、openssl を使えること。イメージは `implem/pleasanter:1.5.10.0`・`implem/pleasanter:codedefiner`・`postgres:17`・`mysql:8.0`・`mcr.microsoft.com/mssql/server:2022-latest`・`osixia/openldap:1.5.0`・`mcr.microsoft.com/dotnet/sdk:10.0`
- 作業ディレクトリーは、Git 管理外の `temp/yyyyMMdd_内容/work` に置きます。秘密（`secrets.env`・`users.env`・`ldap.env`）は、スクリプトが乱数で作ります
- コンテナ・ネットワークは `vv216` で始まる名前だけを扱います。ほかの名前（`vvdealer-*`・`k8s_*` など）には触れません。ポートは 127.0.0.1 の空きポートです（ラッパーだけ 18216）

## 手順

```bash
W=temp/20261130_216_password-mode/work
mkdir -p $W

# 1. DB と Pleasanter（pg・mssql・mysql のそれぞれ）。Pleasanter の McpServer.json の Enabled を true にして、アプリを再起動する
bash _development/tests/password-mode/up.sh $W pg
# （再起動すると公開ポートが変わるため、$W/<dbms>/ports.env の APPPORT を docker port の値に直す）

# 2. LDAP（TLS 付きの OpenLDAP と、試験用の CA・証明書）
bash _development/tests/password-mode/ldap-up.sh $W

# 3. ラッパーの発行
dotnet publish -c Release src/VehicleVision.PleasanterTools.McpOAuthWrapper -o $W/wrapper

# 4. 利用者・最小権限のロールの作成（本体が利用者を作るので、本体のハッシュで照合できる）。DBMS ごとに 1 回
node _development/tests/password-mode/e2e.cjs $W pg setup

# 5. 通し確認
node _development/tests/password-mode/e2e.cjs $W pg local     # ローカルの照合（mssql・mysql でも）
node _development/tests/password-mode/e2e.cjs $W pg limit     # 試行制限
node _development/tests/password-mode/e2e.cjs $W pg apikey    # API キーモード（#238）。Trace ログ・状態に API キーが残らないこと
node _development/tests/password-mode/e2e.cjs $W pg ldap      # LDAP・LDAP+Local・StartTLS・証明書の検証・LDAP の停止中（ldap-up.sh の後。LDAP コンテナの停止と起動を伴う）

# 6. LDAP への接続の自動試験（実機の OpenLDAP。LDAP コンテナを再起動したら、$W/ldap-ports.env の公開ポートを直す）
MCP_TEST_LDAP_DIR=$(pwd)/$W dotnet test -c Release tests/VehicleVision.PleasanterTools.McpOAuthWrapper.Tests --filter "FullyQualifiedName~LdapIntegrationTests"

# 7. 後片付け（vv216 のコンテナとネットワークを削除）
bash _development/tests/password-mode/down.sh
```

## 注意

- 試験用の環境にだけ実行します。利用者の作成・権限の付与を行うため、既存・本番の DB へ向けてはいけません
- `e2e.cjs` は、ラッパーの OAuth の入口の制限（接続元ごとに 1 分 30 回）に当たったとき、待ってやり直します
- SQL Server のコンテナには Full-Text Search が入っておらず、CodeDefiner が全文検索の設定でエラーを 1 件出しますが、この試験には影響しません
- 出力・記録にパスワード・ハッシュ・キーの値は含めません（検証は、ログ・OAuth の状態・トークンの応答を grep して 0 件を確認します）
