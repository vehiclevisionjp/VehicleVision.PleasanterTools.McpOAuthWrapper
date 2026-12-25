# SAML 連携モードの検証記録（Issue #255）

実施日 2026-12-17。ラッパー本体（Release の `dotnet publish`）を Docker で動かし、Keycloak（SAML）でのログイン → ACS での検証 → Users への対応付け → 同意 → トークン → `POST /mcp` を、nginx の同一ホスト構成で、**ルート配置とサブパス配置（Issuer が `/wrapper/`）**、**IdP のメタデータ取得と静的な証明書**の両方で通しました。**実在の IdP（Microsoft Entra ID・Okta・AD FS など）と、HTTPS 公開での `SameSite=None` の Cookie は未確認です。** 秘密・実在の資格情報は書いていません。

## 環境

| 項目 | 内容 |
| --- | --- |
| Pleasanter | Docker イメージ `implem/pleasanter:1.5.10.0`（実スキーマ。`McpServer.json` の `Enabled` は true）、初期化は `implem/pleasanter:codedefiner` |
| データベース | PostgreSQL 17。SQL Server・MySQL は未実施（ラッパーの Users の読み取りは標準の SQL で、自動試験は SQLite） |
| IdP | Keycloak 26.4（`quay.io/keycloak/keycloak:26.4`、`start-dev`、HTTP）。SAML クライアントは、クライアントの署名なし（AuthnRequest は署名しない）、アサーションとレスポンスの署名あり、RSA_SHA256、NameID は username、POST バインディング固定 |
| ラッパー | このブランチの Release の `dotnet publish`（.NET 10）。Development 環境、HTTP の `http://localhost:18255` |
| ライブラリー | ITfoxtec.Identity.Saml2 4.23.1（BSD-3-Clause。NuGet の .nuspec で確認、参照日 2026-12-17） |
| 運転 | [tests/saml-mode](tests/saml-mode/README.md)（Playwright + Microsoft Edge。構成の説明は同じ場所の README）。コンテナは `vv255-*` だけを起動・削除し、ほかのコンテナ・ネットワークには触れていない |

## 結果

| 区分 | 構成 | 確認した内容 | 結果 |
| --- | --- | --- | --- |
| flow（25 項目） | ルート配置・メタデータ取得 | 下の F1〜F8 | 25/25 成功 |
| flow（25 項目） | ルート配置・静的な証明書（`SigningCertificatePaths`） | 同上 | 25/25 成功 |
| flow（25 項目） | サブパス配置（`/wrapper/`）・メタデータ取得 | 同上。Cookie の Path と ACS の URL が PathBase を含む | 25/25 成功 |
| unsigned（3 項目） | ルート配置・メタデータ取得 | アサーションの署名を外した応答は拒否される（レスポンスだけの署名を黙認しない）。署名を戻すと通る。拒否の分類がログに残る | 3/3 成功 |
| rotate（5 項目） | ルート配置・メタデータ取得（`MinimumRefreshMinutes` を 1 に設定） | IdP の鍵の入れ替え後、署名の失敗から 1 回だけメタデータを取り直して通る。直後の連続した入れ替えは取り直しが抑制され拒否される。間隔後は通る。旧鍵の廃止後も通る | 5/5 成功 |

### flow の内容

- **F1 正常**: Keycloak でログインし、ラッパーの同意画面に着く。開始の Cookie は名前 `McpBridge.Saml`・Path は ACS のパス（PathBase を含む）・HttpOnly・`SameSite=Lax`（HTTP の開発）で、ACS の処理後に残らない。IdP への要求は Redirect バインディングの AuthnRequest（Issuer＝SP の EntityID・ACS の URL・ID・RelayState）。ACS へはブラウザーが SAMLResponse を POST。同意後にコードと state が届き、トークン（IdP の応答・API キーを含まない）で `POST /mcp` の `initialize` が 200。不正なトークンは 401
- **F5 再生**: 取り直した別の開始（別の要求 ID）に、使い終わった SAMLResponse を送っても同意に進めない（InResponseTo の不一致）。**同じ要求 ID の再生の拒否（使い捨ての記録）は、自動試験でだけ確認**
- **F2 未登録**: 同意に進まず、理由を区別しない案内。Users の件数は変わらない（利用者を作らない）
- **F3 API キー未発行**: 発行の案内を出し、`createapikey` の確認画面は出ない
- **F4 無効・ロックアウト・API 禁止・利用期限切れ**: いずれも同意に進めず、同じ案内。元に戻すと再びログインできる
- **F6 開始の Cookie なし**: 別のブラウザー（Cookie なし）へ有効な応答を渡しても拒否（400）。不正な SAMLResponse は 5xx にならず 400。ACS への GET は 405
- **F7 SP メタデータ**: 公開 URL（PathBase を含む）で `application/samlmetadata+xml`。EntityID・ACS の URL・`WantAssertionsSigned="true"`
- **F8 秘密の混入**: Keycloak の利用者のパスワード・SAMLResponse の本文・利用者のメールアドレスが、ラッパーのログと OAuth の状態に 0 件。ログに経路・分類・数値の UserId が残る

## 見つけたこと（試験の整備）

- 鍵のローテーションの試験の最初の版は、直前の取得から最小の間隔が経たないうちに鍵を入れ替えたため、取り直しが抑制されて失敗した。実装の意図どおりの挙動で、試験側に待ちを入れた（R2 で確認する抑制と同じ仕組み）
- 設定でメタデータ URL を使うときも `IdpEntityId` は必須（応答の Issuer と完全一致させる）

## 未確認

- `RequireRecentAuthentication`（#332。`AuthnInstant` の新しさの検証）は自動試験だけで確認した。Keycloak を含め、実在の IdP が `ForceAuthn` で `AuthnInstant` を更新するかは未確認（実機は触っていない）
- **実在の IdP**（Microsoft Entra ID・Okta・AD FS・Google Workspace など）。Keycloak だけで確認した。特に、IdP ごとの NameID の形式、属性名の URI 形式、署名の既定（アサーション署名が既定でない IdP がある）は未確認
- **HTTPS 公開**での `SameSite=None; Secure`（`__Secure-` の名前）の開始の Cookie。IdP からのクロスサイトの POST で Cookie が届くことは、ブラウザーでは HTTP の `Lax` までしか実機で確認していない（Docker の確認は HTTP）
- **IdP 起点のログイン**（IdP のポータルからの開始）は、拒否する設計で、実機では Cookie なしの応答の拒否だけを確認した
- **暗号化アサーション**・**署名付き AuthnRequest**は、2026-12-24 に追加した（#463。既定は無効）。確認は偽の IdP を使う自動試験だけで、Keycloak・実在の IdP では未確認
- **IdP 起点の SLO** は 2026-12-24 に追加した（#464。既定は無効）。確認は偽の IdP を使う自動試験だけで、Keycloak・実在の IdP では未確認。SP 起点の SLO はない
- SQL Server・MySQL との組み合わせ、IIS・Azure App Service 上の配置
- 複数の IdP の同時利用（`Saml` は 1 つ）
- 属性（部署・グループ）による許可・拒否（#242）

## Cookie 結び付けと認証の新しさの Docker 確認（Issue #372 段階2、2026-12-18）

Issue #330（完了の票の Cookie 結び付け）・#332（`Saml:RequireRecentAuthentication`）を、E2E の通し確認（`run.sh saml-mode`）へ加えました。Docker の Keycloak 26.4（SAML）・Playwright の Chromium・Linux 上のラッパーで、手元の Docker Desktop で通しました（CI の `e2e-saml-mode` ジョブでの結果は、このブランチでは未確認です）。

| 確認 | 結果 |
| --- | --- |
| `bind`（7 項目） | ACS の応答で `McpBridge.Bind.*` の Cookie が付く（Path は完了の受け口、HttpOnly、SameSite=Lax、2 分以内、値は 64 桁の 16 進）。Cookie なし・値の違う Cookie の別のブラウザーは拒否され、そのあとでも本人は完了できる。完了後に Cookie は消え、使用済みの URL は本人でも拒否される。7/7 成功 |
| `recent-off`（3 項目） | 既定では、AuthnRequest が `ForceAuthn="true"` にならず（`ForceAuthn="false"`）、Keycloak のセッションがあれば 2 回目に資格情報を求められない。3/3 成功 |
| `recent-on`（5 項目） | 有効にすると AuthnRequest に `ForceAuthn="true"` が付き、Keycloak が資格情報を再び求め、`AuthnInstant` の検証を通って同意の画面に着く。ログに `saml_authn_instant_` の拒否は残らない。5/5 成功 |
| 全体（`run.sh saml-mode`） | `flow` 25・`unsigned` 3・`bind` 7・`recent-off` 3・`recent-on` 5・`rotate` 5・静的な証明書 `flow` 25・サブパス `flow` 25、いずれも全件成功 |

確かめていないこと:

- SAML の Cookie の `SameSite=None`。HTTP の構成では常に Lax になり（None は HTTPS のときだけ付く）、ここでは観測できません。ACS が IdP からのクロスサイトの POST で Cookie を受ける挙動は、HTTPS の実環境が必要です
- IdP が古い `AuthnInstant` を返す場合の拒否（`saml_authn_instant_*`）。Keycloak は `ForceAuthn` に従うため Docker では作れず、単体試験だけです
- 実際の IdP 製品での `ForceAuthn`・`AuthnInstant` の扱い
