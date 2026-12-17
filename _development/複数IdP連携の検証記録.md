# 複数 IdP 連携（IdentityProviders）の検証記録（#297）

IdP 連携モードで、追加の IdP を名前つきの配列（`IdentityProviders`）で登録できるようにした変更（#297）の、確認した範囲の記録です。設計は [アーキテクチャ方針](../_documents/アーキテクチャ方針.md) の「複数の IdP」、設定と運用は [導入手順](../_documents/導入手順.md) の第 19 節です。

**実機（実在の IdP・Pleasanter・実ブラウザー）では確認していません。** 確認したのは、自動テストと、試験用の偽の IdP（OIDC は `FakeIdp`、SAML は `FakeSamlIdp`）の範囲だけです。

## 確認した内容（自動テスト）

試験は `BridgeFlowTests.IdentityProviders.cs`。2026-12-17 時点で、全体 `dotnet test -c Release` は合格 620・スキップ 12（KVS の接続が要る試験）・失敗 0（実装前 605 に、新規 15 を加えた）。

| 観点 | 確認した内容 |
| --- | --- |
| 後方互換 | 単一の `Oidc`・`Saml` の既存の試験（URL・Cookie 名・ログの文言を含む）を書き換えずに通る |
| OIDC 2 つ | ボタンが設定の順に並び、それぞれの IdP で認可画面から同意・トークン・MCP まで通る。コールバックは `/account/oidc/{id}/callback` |
| SAML 2 つ | 各 ACS・メタデータの URL で通る。開始の Cookie は `McpBridge.Saml.{id}`、Path は `{id}` の ACS |
| 混在 | OIDC と SAML を並べて通る。単一の設定が未設定なら従来の URL は 404 |
| 取り違え（OIDC） | A で開始して B の戻り先へ、A・B の両方を開始して応答を入れ替え（B の正しいコード・state を A へ）、いずれも拒否 |
| 取り違え（SAML） | A で開始して B の署名の正しい応答を B の ACS／A の ACS へ、B も開始して A の要求 ID への応答、A の Cookie の値を B の Cookie の名前へ付け替え、いずれも拒否。正しい組は通る |
| 存在しない `Id` | 開始・コールバック・ACS・メタデータが 404 |
| 対応付けの衝突 | 接頭辞で照合が分かれ、A の IdP が別の IdP の人の値を名乗っても対応しない。接頭辞なし・一部だけ・重なり・混在・併用の起動拒否。共有の明示・接頭辞つき・別の列は起動できる |
| 起動時検査 | `Id` の形式・重複・予約語、`Protocol`、入れ子との整合、`LoginModes` との整合、表示名・必須項目、同じ IdP（Authority・IdpEntityId・EntityId）の二重登録、生の設定の未知の項目・型・構造、`Totp:Required` と追加の IdP |
| 画面 | ボタンの並びは設定の順。有効な手段が 1 つの IdP だけなら画面を挟まず IdP へ進み、API キーなどとの併用・IdP が 2 つならボタンの画面 |
| サブパス | `Issuer` が `/wrapper/` のとき、コールバック・ACS・メタデータ・Cookie の Path・ボタンの URL が PathBase を含む |
| 監査 | ログに `Id` が残り、クレームの値（メール）・クライアントのシークレットは残らない |

## 確認していないこと

- 実在の IdP（Keycloak・Microsoft Entra ID・Okta・AD FS・Google Workspace など）と複数同時に接続した動作
- 実ブラウザー・HTTPS 公開（`__Secure-` の Cookie・`SameSite=None`）での動作。試験は HTTP の開発モード
- Pleasanter 本体・各 DBMS（試験は SQLite の `Users` の代用）・KVS（Redis／Valkey。KVS の試験は接続がなく実行していない）
- 3 つ以上の IdP の運用の規模、IdP の鍵のローテーションを複数の IdP で同時に行う場合
- 更新前に発行した進行中の同意の票（2 分以内）が、更新後に無効になることの実機での確認（設計上の動作。票の使い捨ての印の形式を変えたため）
