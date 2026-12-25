# CodeQL 指摘の確認

このファイルは開発時のセキュリティ確認記録です。利用者向け資料と配布 ZIP には含めません。

確認日：2026-10-06。対象は PR #7 の初回実装に対する4件の指摘。クエリ全体は無効化しない。

## cs/web/missing-token-validation（#1、#2）

対象は `/connect/register` と `/connect/token`。いずれもブラウザーのログイン Cookie による権限を使わないプロトコル用 API である。トークン交換の主体は OpenIddict が検証した認可コードまたはリフレッシュトークンであり、PKCE、クライアント、redirect URI、resource と対応付けられている。ブラウザーのログイン状態を作るエンドポイントではない。通常の画面用 CSRF トークンを要求すると OAuth クライアントからの交換ができない。

登録 API は明示的に有効化した場合のみ公開し、匿名の公開クライアントを管理者の完全一致 redirect URI 許可一覧に限定して登録する。Cookie から利用者の権限を引き継がず、登録自体で利用者のトークンを発行しない。JSON ボディーの API で、レート制限も適用する。

ブラウザー操作である `/account/login` と `/account/consent` には ValidateAntiForgeryToken を適用する。トークンなしのフォーム POST が 400、誤った PKCE とコード再利用が 400、未認証 MCP が 401 になるテストで、経路ごとの対策を確認した。2件は画面用 CSRF 対策の有無だけを見る検出による誤検知として記録する。

登録 API についても、許可外 redirect の 400、許可済み redirect の 201、利用者トークンと Cookie が発行されないこと、登録後も未認証 MCP が 401 になることをテストした。

## cs/user-controlled-bypass（#3、#4）

対象はログイン時の `decision == deny` と入力検証である。キャンセルは署名された認可リクエストを確認した後に access_denied を返し、認可コードを発行しない。不正な操作値や入力長ではエラー画面を返し、認証後の同意チケットを作らない。

許可へ進むにはデータベースのパスワード比較、アカウント状態、選択したキー所有者の検証が必要である。認可コード発行時にも、暗号化チケットとリクエストの対応、データベースの一度だけの nonce 消費、Users の最新状態を再検証する。入力で認証を省略する分岐はない。

deny／approve／unknown をログイン POST の操作値に送っても、誤ったパスワードから同意チケット・認可コードを得られないことを3件の回帰テストで確認した。2件は早期拒否を認証の迂回と解釈した誤検知として記録する。

## 処理状況

初回の個別処理は、明示承認のないセキュリティ記録の恒久的変更として自動承認レビューに拒否された。2026-10-06 に利用者が CodeQL の作業を明示承認したため、アラート #1～#4 を個別に false positive として処理し、各アラートに上記の根拠と承認日を記録した。クエリ・CodeQL ワークフローは無効化していない。

## 一次情報

- [CodeQL の CSRF クエリ](https://codeql.github.com/codeql-query-help/csharp/cs-web-missing-token-validation/)
- [CodeQL の認証迂回クエリ](https://codeql.github.com/codeql-query-help/csharp/cs-user-controlled-bypass/)
- [MCP Authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
- [OpenIddict ASP.NET Core](https://documentation.openiddict.com/integrations/aspnet-core)

## cs/insecure-sql-connection（#5）

SQL Server 接続の暗号化を接続ファクトリーで明示的に必須とする。Encrypt=False／Optional が設定されていても Mandatory に補正し、Strict は維持する。証明書検証は既定で有効とし、TrustServerCertificate の指定は変更しない。隔離した Docker の検証環境だけで自己署名証明書を許可する。

省略・False・Optional・True・Strict の5ケースで実際に作成された接続設定を検査する。指摘を却下せず、修正コミットに対する CodeQL の再解析で解消を確認する。

一次情報：[SqlClient の暗号化設定](https://learn.microsoft.com/en-us/dotnet/api/microsoft.data.sqlclient.sqlconnectionstringbuilder.encrypt?view=sqlclient-dotnet-core-7.0)。参照日：2026-10-06。

## SAML 連携モード（PR #323）の 3 件（#12、#13、#14）

確認日：2026-12-17。ユーザーの明示承認（同日、チャットで「そのとおり」）を得て、誤検知として個別に却下する。クエリ全体は無効化しない。
実装者とは別の担当が、コードと試験を独立に読んで見直した。その結果を各件の根拠とした（試験の実行・実機の再現・ITfoxtec の内部の確認は、見直しの範囲に含まれない）。

### cs/web/missing-token-validation（#13）：`SamlAcs`（POST）

ACS は IdP からの別サイトの POST で、アンチフォージェリのトークンを付けられない。ログイン CSRF（攻撃者の応答を被害者へ送らせる）は次で防ぐ。

- 開始の Cookie（HttpOnly・Path は ACS だけ）が、要求の ID と RelayState（256 ビットの乱数）を保護して持つ。
- 応答の RelayState が Cookie の値と一致すること（`FixedTimeEquals`）。
- `InResponseTo` が Cookie の要求の ID と一致すること。
- 要求の ID は 1 回だけ使える（重複する識別子を状態の保管先が拒否する。印は開始の Cookie の寿命より長く残す）。
- アサーションの署名を IdP の証明書で検証する。

攻撃者は被害者の開始の Cookie を持てず、RelayState も知り得ないので、被害者のブラウザーから自分の応答を通せない。
試験は `IdP起点や別のブラウザーや別の開始の応答は通さない`、`偽の応答を送られても本人の開始のCookieは消えず後の正しい応答で通る`、`再生防止の印は開始のCookieの寿命より長く残る`。

### cs/web/missing-function-level-access-control（#14）：`SamlMetadata`

SP のメタデータは公開が標準で、中身は EntityID・ACS の URL・署名要求の宣言だけで、秘密を含まない。SAML が無効なら 404 を返す。
同じ入口にある開始・ACS・完了は、ログイン前の入口として、保護済みの要求の票、開始の Cookie、保護済みで使い捨ての票をそれぞれ要求する。

### cs/xml/missing-validation（#12）：`SamlRules.CheckStructure`

SAML の防御は XSD の検証ではない。DTD の禁止（`DtdProcessing.Prohibit`）、`XmlResolver = null`、文字数の上限、構造の検査（ルートが Response、アサーションが応答の直下にちょうど 1 つ、暗号化アサーションを拒否）、署名の検証で成り立つ。
構造の検査は署名の検証より前に走る。XSD を足しても署名ラッピングの防御は増えない。試験は `second-assertion`・`encrypted`・`dtd`。

### 見直しで見つかった弱点の扱い

- 再生防止の印が 5 分で消える（開始の Cookie は 15 分）：本 PR で、印の寿命を Cookie の寿命＋時計のずれ＋1 分へ直した。
- 開始の Cookie を検証前に消す：本 PR で、RelayState の一致を確かめた後に消すよう直した。
- 完了の票がブラウザーに結び付いていない、大文字小文字を区別しない対応付けの再確認、`AuthnInstant` の検証：OIDC モードと共通、または任意の強化。別の Issue で扱う。

## SAML の IdP 起点の SLO（PR #469）の 3 件（#22、#23、#24）

確認日：2026-12-25。ユーザーの明示承認（同日、チャットで「却下してマージ」）を得て、誤検知として個別に却下した。クエリ全体は無効化しない。
根拠は実装者がコードを読んで確かめたもので、別の担当による見直しはしていない。実在の IdP での確認もしていない。

### cs/web/missing-token-validation（#22、#23）：`SamlLogoutPost`・`SamlLogoutPostFor`

SLO の受け口は IdP からの別サイトの POST で、アンチフォージェリのトークンを付けられない。ログインの Cookie は使わず、IdP が署名した LogoutRequest だけで動く。
署名・Issuer・Destination・発行時刻・`NotOnOrAfter` を確かめ、同じ要求の再送は拒否する。

### cs/xml/missing-validation（#24）：`SamlRules`

DTD の禁止（`DtdProcessing.Prohibit`）、`XmlResolver = null`、文字数の上限（100,000）を指定して読み、内容は署名を検証してから使う。XSD の検証は防御に含めない（#12 と同じ考え方）。
