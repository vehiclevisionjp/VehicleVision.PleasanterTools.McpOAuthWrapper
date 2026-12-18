# IdP 連携モード（OIDC）の検証記録（Issue #214）

実施日 2026-12-01。ラッパー本体（Release の `dotnet publish`）を Docker で動かし、Keycloak でのログイン → Users への対応付け → 同意 → トークン → `POST /mcp` を、nginx の同一ホスト構成で、**ルート配置とサブパス配置（Issuer が `/wrapper/`）の両方**で通しました。秘密・実在の識別子は書いていません。**SAML は未実装です（#255）。**

## 環境

| 項目 | 内容 |
| --- | --- |
| Pleasanter | Docker イメージ `implem/pleasanter:1.5.10.0`（実スキーマ。`McpServer.json` の `Enabled` は true）、初期化は `implem/pleasanter:codedefiner` |
| 参照ソース | `c6d8974df84ab5ba6029aaf394f9613b3a4211cb`（1.5.10.0、参照日 2026-12-01）。本体の SAML が NameID を `LoginId`（属性の対応があれば `ScimExternalId`）と照合し、`Disabled`・`Lockout` を確認することをソースで確認した（`Libraries/DataSources/Saml.cs`）。動かしての確認はしていない |
| データベース | PostgreSQL 17。SQL Server・MySQL は未実施（ラッパーの Users の読み取りは標準の SQL で、自動試験は SQLite） |
| IdP | Keycloak 26.4.7（`quay.io/keycloak/keycloak:26.4`、`start-dev`、HTTP） |
| リバースプロキシ | nginx（`nginx:stable`）。HTTP の `localhost:18214` |
| ラッパー | `mcr.microsoft.com/dotnet/sdk:10.0` 上で、このブランチの Release の publish 出力（Development 環境、HTTP 許可）。State は SQLite。クライアントシークレットは環境変数 `MCP_GENERAL_Oidc__ClientSecret` |
| ブラウザー | Microsoft Edge（Playwright Core、`channel: msedge`） |

すべて `vv214-` 名の新規コンテナ・ネットワーク（サブネット 10.252.214.0/24、ポートは 127.0.0.1 だけ）で、終了時に削除しました。スクリプトは [tests/idp-mode](tests/idp-mode) です（`up.sh`、`kc-setup.cjs`、`e2e.cjs`。構成の説明は README）。秘密は git 管理外の `temp/` の `secrets.env`（自動生成）に置きました。Keycloak は、ブラウザーとラッパーの両方から同じ URL（`http://localhost:18215/realms/vv214`）で届くよう、ラッパーとネットワークの名前空間を共有させています。

## 結果（実機: Keycloak）

`e2e.cjs flow` は、ルート配置・サブパス配置のどちらも 25 項目すべてが成功しました（PAR の無効化を入れた最終版のラッパーで再実行）。`e2e.cjs rules` は 2 項目すべて成功しました。

| 項目 | 確認した内容 |
| --- | --- |
| F1 正常 | Keycloak でログインし、ラッパーの同意画面に着く（ログイン ID を表示）。IdP への要求が認可コード + PKCE（S256）・`nonce`・`state`・登録どおりの `redirect_uri`（ルート `http://localhost:18214/account/oidc/callback`、サブパス `http://localhost:18214/wrapper/account/oidc/callback`）・`scope=openid profile`。開始時の相関・nonce の Cookie は Path がコールバックのパスに限定され、`HttpOnly`・`SameSite=Lax`。使用後の相関 Cookie は残らない。同意後に戻り先へ `code` と `state` が届き、トークンを発行（IdP のトークン・API キーを含まない）。`POST /mcp`（`initialize`）が 200。不正なトークンは 401 |
| F2 未登録 | Keycloak には存在するが Users にない利用者は、同意に進まず「ログインを確認できませんでした」。Users の件数が変わらない（自動作成なし） |
| F3 API キー未発行 | 発行の案内を出す |
| F4 状態の確認 | Users の `Disabled`・`Lockout`・`UserSettings` の `DisableApi`・`LoginExpirationLimit`（過去）を 1 つずつ設定すると、いずれも同じ案内で拒否。元に戻すと再びログインできる（状態を毎回読み直している） |
| F5 再生 | 使用済みのコールバックを同じブラウザーで再送しても、同意に進めない |
| F6 別のブラウザー | 開始していない別のブラウザー（Cookie なし）へコールバックを渡しても、同意に進めない |
| F7 受け口 | IdP 起点のログアウト通知の受け口は 404。開始していない状態のコールバック（IdP 起点相当）は 400 で、コード交換をしない |
| A1 許可・拒否リスト | 拒否リスト（`ConnectionAccess:Deny:UserIds`）に入れた利用者は、同意の前で止まる（理由を区別しない案内）。ログに地点（consent）・モード（Oidc）・対象・分類・UserId が残る |
| F8 秘密 | ラッパーのログ（Information）と OAuth の状態（SQLite・鍵）に、クライアントシークレット・Keycloak の利用者のパスワード・IdP の ID トークン（RS256 のヘッダー）・メールアドレスが 0 件。ログに「経路（OIDC）・IdP の識別子・数値の UserId・分類」が残る |

`e2e.cjs rotate`（IdP の署名鍵のローテーション。Keycloak の鍵の提供者を、優先度の高い新しい RSA 鍵で追加・廃止）:

| 項目 | 結果 |
| --- | --- |
| R0 | ローテーション前: ログインできる（署名鍵を取得して保持） |
| R1 | 新しい鍵で署名されても、未知の `kid` を見て取り直し、**最初のログインから通る** |
| R2 | 直後にさらに（より優先度の高い）鍵を入れ替えると、最小の間隔（1 分）の間は取り直さず拒否される（偽の `kid` の連打で IdP への取得が増えない） |
| R3 | 1 分以上待つと、取り直して通る |
| R4 | 旧鍵を廃止したあとも、新しい鍵で通る |

サブパス配置で 5 項目すべて成功しました。ルート配置では、最初の実行で R0・R1・R3・R4 を確認しました（R2 は、追加した 2 つ目の鍵の優先度が 1 つ目と同じで Keycloak が旧い鍵で署名し続け、検証が成立しなかったため、スクリプトを優先度が増える形に直した。直したあとはサブパス配置だけで実行）。

発見した事実と、その対応:

- ASP.NET Core 10 の OpenIdConnect ハンドラーは、IdP が PAR（RFC 9126）を公表していると、既定で PAR を使う（Keycloak は公表しており、認可要求が `request_uri` だけの形になった）。IdP のクライアント設定によって失敗が分かれ得るため、`PushedAuthorizationBehavior` を `Disable`（通常の PKCE 付きの認可要求）に固定した
- ハンドラー単独では、鍵のローテーション直後の最初のログインが失敗した（取り直しは背後で行われ、その要求は旧い鍵で検証される）。コード交換の直後・検証の前に、ID トークンの `kid` が手元にないときだけ 1 回取り直して待つ処理（`OnTokenResponseReceived`）を足した（R1）
- 認可の入口の制限（接続元ごとに 1 分 30 回）に、通しのスクリプトが当たった。スクリプトは通しの間隔を空ける

## 自動テスト（試験用の IdP `FakeIdp` を使う）

Release ビルドで 310 件中 298 件が成功（KVS・LDAP 専用の 12 件はスキップ）。OIDC の新しい試験（`BridgeFlowTests.Oidc.cs`）:

- 通し: ログイン → 同意 → トークン → MCP（上流へ渡るキーは Users のもの）。認可要求（S256・nonce・state・登録どおりの戻り先・scope）、ログ・同意の画面・トークン・OAuth の状態に秘密（クレームの値・IdP のトークン・シークレット）が 0 件
- 対応付け: 未登録、無効・ロックアウト・利用期限切れ・API 禁止、API キー未発行、大文字小文字（既定は区別。区別しない指定でも、大文字小文字だけ違う行が複数あれば曖昧として拒否）、`ScimExternalId`、メール（`email_verified` の要求、ドメインの切り落とし）、クレームが配列・欠落
- 許可・拒否リスト: 拒否は同意の前で止まる、許可リストに入っていない利用者を拒否、同意後に無効化された利用者へコードを出さない
- 不正な ID トークン: 署名不正、期限切れ、発行者の不一致、`aud` の不一致、`nonce` の不一致、`aud` が複数で `azp` がない（`azp` が自分なら通る）
- state の不一致、IdP 起点（開始していないブラウザーへの応答）、コールバックの再送・別のブラウザーでの再生、完了の票の使い捨て・偽造
- 鍵のローテーション（新しい鍵での取り直し、短い間隔での連続した取り直しの抑制）
- 設定の誤り（`Authority` の空・HTTP、`ClientId` の空、`MatchClaim`・`Match:Column`・`Scopes` の不正、`TimeoutSeconds`）と、綴りの違う項目・型の合わない値の起動時の拒否
- 配置: ルート配置、サブパス（プロキシが接頭辞を保つ・外す）で、`redirect_uri`・Cookie の Path・同意のフォーム・戻り先・MCP まで
- IdP に接続できないときの案内、メタデータの取得がリダイレクトに従わないこと、ログアウト通知の受け口が 404

## 未検証

- `RequireRecentAuthentication`（#345。`auth_time` の新しさの検証）は自動試験（`FakeIdp`）だけで確認した。Keycloak を含め、実在の IdP が `max_age=0` に応えて `auth_time` を更新して返すかは未確認（実機は触っていない）
- 実際の IdP 固有の挙動（Microsoft Entra ID・Okta・AD FS・Google・Auth0 など）。Keycloak だけ確認した
- IIS のサブアプリ・IIS の URL Rewrite + ARR・Azure App Service の仮想アプリケーション（この環境に IIS がなく、Azure の実機確認もない）。導入手順は第 11 節の一次情報に基づく条件と整合させ、未検証と明記した
- HTTPS 公開での Cookie（`__Secure-` の名前。Docker の確認はすべて HTTP）
- 社内の認証局の IdP（`CaCertificatePath`）。検証の部品は LDAP と共通で、IdP の HTTPS を使った実機確認はしていない
- SQL Server・MySQL でのラッパーの通し、Redis（KVS）モードでの通し（自動試験の KVS 専用の項目は Redis 未接続でスキップ）
- 実際の AI アプリ（Claude など）からの接続
- 多数の同時ログイン・IdP の遅延時の負荷
- 属性（部署・グループ）による許可・拒否（#242）、SAML（#255）

## develop 統合後の再実行（2026-12-01）

Issue #231（信頼プロキシ）・#221（createapikey）・#250（流量制限）・#256 を取り込んだ develop（16835b8）の上で、DB から作り直して再実行しました（Release ビルド警告 0、自動テスト 432 件中 420 件成功・12 件スキップ）。

| 構成 | 結果 |
| --- | --- |
| ルート配置、`TrustedProxyAddresses`（nginx の IP） | `flow` 25/25 |
| サブパス配置、`TrustedProxyNetworks`（CIDR）＋`AllowCreateApiKey: true` | `flow` 25/25、`rotate` 5/5。API キー未発行の利用者（OIDC で入った）には、OIDC の案内だけが出て、createapikey の確認画面は出ない（モード D 専用） |
| ルート配置、`TrustedProxyNetworks`＋`AllowCreateApiKey: true` | `flow` 25/25 |
| ルート配置、拒否リスト | `rules` 2/2 |

OIDC の `redirect_uri` は `Issuer` から組み立てるため、信頼プロキシの転送ヘッダーの設定（アドレス・CIDR）の影響を受けず、どの構成でも登録どおりでした。#250 の流量制限は `user_id` クレーム（OIDC 経由のトークンも同じクレーム）で数えます（コードの確認のみ。OIDC 経由で上限に当てる実機の試験はしていません）。

## 後片付け

試験の終了時に、`vv214-` 名のコンテナ 5 つ（nginx・ラッパー・Keycloak・Pleasanter・PostgreSQL）、ネットワーク 1 つ、PostgreSQL の匿名ボリューム 1 つを削除しました（残りは 0）。統合後の再実行でも同じ数（コンテナ 5・ネットワーク 1・匿名ボリューム 1）を削除し、残りは 0 を確認しました。ほかの名前のコンテナ・ネットワーク・ボリュームには触れていません。イメージは既存のものだけを使い、新しく取得していません。

## Cookie 結び付けと認証の新しさの Docker 確認（Issue #372 段階2、2026-12-18）

Issue #330（完了の票の Cookie 結び付け）・#345（`Oidc:RequireRecentAuthentication`）を、E2E の通し確認（`run.sh idp-mode`）へ加えました。Docker の Keycloak 26.4・Playwright の Chromium・Linux 上のラッパーで、手元の Docker Desktop で通しました（CI の `e2e-idp-mode` ジョブでの結果は、このブランチでは未確認です）。

| 確認 | 結果 |
| --- | --- |
| `bind`（7 項目） | 戻りの応答で `McpBridge.Bind.*` の Cookie が付く（Path は完了の受け口、HttpOnly、SameSite=Lax、2 分以内、値は 64 桁の 16 進）。Cookie なし・値の違う Cookie の別のブラウザーは拒否され、そのあとでも本人は完了できる。完了後に Cookie は消え、使用済みの URL は本人でも拒否される。7/7 成功 |
| `recent-off`（3 項目） | 既定では、Keycloak のセッションがあるブラウザーの 2 回目の認可要求に `max_age`・`prompt` が付かず、資格情報を求められない。3/3 成功 |
| `recent-on`（5 項目） | `ForceReauthentication` と `RequireRecentAuthentication` を有効にすると、要求に `max_age=0`・`prompt=login` が付き、Keycloak が資格情報を再び求め、`auth_time` の検証を通って同意の画面に着く。ログに `oidc_auth_time_` の拒否は残らない。5/5 成功 |
| 全体（`run.sh idp-mode`） | `flow` 25・`rotate` 5・`bind` 7・`recent-off` 3・`recent-on` 5・`rules` 2・サブパス `flow` 25、いずれも全件成功 |

確かめていないこと:

- IdP が再認証を無視して古い `auth_time` を返す場合の拒否（`oidc_auth_time_*`）。Keycloak は `max_age=0` に従うため Docker では作れず、`OidcAuthTimeRules` の単体試験だけです
- Entra ID など、実際の IdP 製品での `max_age`・`auth_time` の扱い
- HTTPS 越しの Cookie の属性（`__Secure-` の接頭辞）。この構成は HTTP の localhost です
