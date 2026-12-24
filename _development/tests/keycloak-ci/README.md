# Keycloak を使う SAML・OIDC の実 IdP 試験（#367）

実在の IdP（Keycloak 26.4）との相性を、CI の `keycloak-tests` ジョブで確かめます。
IdP が偽物（`FakeSamlIdp`・`FakeIdp`）の単体・フロー試験は `build-test` で通常どおり回ります。

## CI で確かめること・手元の通しに残すこと

CI は Keycloak だけを Docker で起動します。ラッパーは試験のホスト内で動かし（Pleasanter は偽、DB は SQLite）、Keycloak のログイン画面を HttpClient で操作します。
試験は `tests/VehicleVision.PleasanterTools.McpOAuthWrapper.Tests/BridgeFlowTests.Keycloak.cs` で、環境変数 `MCP_TEST_KEYCLOAK_DIR` があるときだけ実行します（無ければスキップ）。

| 区分 | 内容 |
| --- | --- |
| CI（7 件） | SAML のログイン（同意・トークン・MCP まで。レスポンスとアサーションの両方に署名が付く実際の応答）、アサーションに署名がない応答の拒否（レスポンスだけ署名）、署名済みの応答を書き換えた場合の拒否、SAML のログインで API キーが未発行のときの自動発行（証左の経路が `login_idp_saml`。Users は試験の SQLite で、実際の DBMS への書き込みは対象外）、OIDC のログイン（認可コード + PKCE・同意・トークン・MCP まで）、state の不一致の拒否、nonce の不一致の拒否 |
| 手元の通し（CI では実行しない） | [saml-mode](../saml-mode/README.md)・[idp-mode](../idp-mode/README.md)。Pleasanter 実機・nginx・ブラウザー（Playwright）を通す確認。サブパス配置、IdP の署名鍵のローテーション、信頼するプロキシ、Pleasanter のセッション再利用など |

ジョブの最後で、スキップされず 7 件が成功したことを trx の件数で確かめます（`ldap-tests` と同じ）。失敗したときは、Keycloak のコンテナのログの末尾（`password` を含む行は除く）を残します。

## 資格情報

`up.sh` が、管理者・クライアントのシークレット・利用者のパスワードを乱数で作業ディレクトリーの `keycloak.env` に作ります（権限 600）。リポジトリには秘密を置きません。realm・クライアント・利用者は、試験が Keycloak の管理 API で作ります。

## 手元で走らせる

Docker と curl が要ります。コンテナ・ネットワークは `vv367` で始まる名前だけを扱い、ポートは 127.0.0.1 の 18367 です。作業ディレクトリーは Git 管理外の `temp/` 以下に置きます。

```bash
W=temp/yyyyMMdd_keycloak
bash _development/tests/keycloak-ci/up.sh $W
MCP_TEST_KEYCLOAK_DIR=$(pwd)/$W dotnet test -c Release tests/VehicleVision.PleasanterTools.McpOAuthWrapper.Tests --filter "FullyQualifiedName~Keycloak_"
bash _development/tests/keycloak-ci/up.sh $W down
```
