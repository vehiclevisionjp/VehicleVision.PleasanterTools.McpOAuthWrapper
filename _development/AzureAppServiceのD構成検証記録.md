# Azure App Service の D 構成の検証記録（#265・#266・#269）

実施日: 2026-12-02。Windows の Azure App Service で、Pleasanter をルート、ラッパーを仮想アプリケーション `/vpmcp` に置いて確認した。ホスト名は `example.com` に置き換えている。検証専用の空のデータベースを使用し、既存のデータベースには接続していない。

配布物 v0.5.0 では起動できなかった。修正版では仮想アプリケーションの起動、HTTPS の認証、MCP の読み取り呼び出し、再起動後の既存トークンの継続を HTTP で確認した。実 AI クライアントは検証環境がなく未実施であり、探索と 429 時のクライアント挙動は机上評価に限定する。

## 環境と範囲

| 項目 | 内容 |
| --- | --- |
| ラッパー配布物 | v0.5.0 portable ZIP。BUILD.txt のコミットは `ba130250a75e62c26992dae8b88082e819991058`。添付の SHA-256 と一致を確認 |
| Pleasanter | 1.5.10.0 の配布 ZIP、.NET 10 |
| ホスト | Windows、x64、Always On 有効。既存の検証 Web App を再利用。スロットなし |
| 配置 | `/` は Pleasanter、`/vpmcp` はラッパーの仮想アプリケーション |
| 公開 URL | Issuer は `https://example.com/vpmcp/`、MCP は `https://example.com/vpmcp/mcp` |
| データベース | Azure SQL Database。既存 Elastic Pool 内の新規・空の検証用 DB。初期化用・本体実行用・ラッパー読み取り用の資格情報を分離 |
| ラッパー設定 | `PleasanterSession` と `ApiKey` を併用、SQLite、状態領域は `%HOME%\data\McpOAuthWrapper\state`。前段プロキシの信頼設定は空 |

初期化用資格情報で CodeDefiner を実行し、99 テーブルを作成した。本体の初回 warmup は `IDENTITY_INSERT` に必要な権限がある初期化用資格情報で別途実行した。通常の実行用資格情報には `db_owner` を与えていない。ラッパーの読み取り用資格情報では、Users の必要9列だけを SELECT でき、Password 列の SELECT と UPDATE は拒否されることを確認した。

## ゴールごとの結果

| ゴール | 結果と範囲 |
| --- | --- |
| 1 仮想アプリケーションの起動 | 修正版で成功。親の継承抑止、親子 `outofprocess` が必要だった |
| 2 health・discovery・探索情報 | 成功。health・サブパスの discovery は200、未認証 MCP は401と正しい `resource_metadata` |
| 3 未ログインから本体ログイン・復帰 | HTTP で成功。実ブラウザーでは匿名認可画面の2ボタンだけ確認 |
| 4 Cookie と本人確認 | HTTPS の通常 Cookie と人工的な分割 Cookie は成功。ブラウザーの自動分割は未実施 |
| 5 実 AI クライアント | 実クライアントがなく未実施。ユーザーの指定で机上評価。HTTP の認可から MCP 読み取りは成功 |
| 6 流量制限 | HTTP で429と正数の `Retry-After` を確認。実クライアントの再試行・表示は未実施の机上評価 |
| 7 回避策の整理 | 親子 `outofprocess` は実測。前段での別アプリへの振り分けは候補として整理し、実機未検証 |

## IIS で実測した結果

時刻は日本時間。起動直後にはタイムアウト・503 もあり、それだけで原因を判定していない。

| 構成・操作 | 実測結果 |
| --- | --- |
| 親子とも配布物の `web.config`、両方 `inprocess` | `/vpmcp/health/live` は IIS RawLog で 500.19（17:49:57） |
| 親を `<location path="." inheritInChildApplications="false">` で囲む。両方 `inprocess` を維持 | `/users/login` の応答本文で 500.35（18:58:18） |
| 子だけ `outofprocess` へ変更 | 子の discovery の応答本文で 500.34（19:00:38） |
| 親子とも `outofprocess` へ変更 | 証明書初期化で別の起動例外を確認。証明書・保存領域の修正後に health・discovery とも200 |

Kudu 上で、変更前の親 `web.config` が配布物と SHA-256 一致することを確認した。親には継承を止める `location` がなく、親子に `aspNetCore` ハンドラーがあった。500.19 の重複ハンドラーの固定メッセージは取得できていないため、継承による競合という判断と、実測したエラー番号は区別する。

親の囲み追加とホスティングモデルの変更、ZIP デプロイ、対象 Web App の再起動を行った。ほかのアプリやプランの設定は変更していない。一時的に有効にした詳細エラー・HTTP ログは元の無効設定へ戻し、認証試験前に本体のリクエストログ保存も無効にした。

500.34 は同じプロセス内のホスティングモデル混在、500.35 は複数のインプロセスアプリに関する ANCM のエラーである。アプリケーションプールを分けるのが Microsoft の対処であり、App Service のこの構成で別のプールを選択できることは確認していない。[Microsoft のエラー説明](https://learn.microsoft.com/en-us/aspnet/core/test/troubleshoot-azure-iis?view=aspnetcore-10.0#50034-ancm-mixed-hosting-models-not-supported)（参照日 2026-12-02）。

## 証明書自動生成の診断

v0.5.0 の起動ログで `CertificateLoader.LoadCore` → `Load` → `BridgeSetup.AddBridge` の `InvalidOperationException` と ANCM `0x8027025b` を確認した。状態領域と `certificates` は存在したが、署名用・暗号化用 PFX は未作成だった。証明書の Path・Base64・Thumbprint・Cloud は未指定で、証明書関連の環境変数による上書きもなかった。

Kudu から .NET 10 の最小診断プログラムを実行した。秘密鍵はメモリ内だけで扱い、型・HRESULT・成否のみを記録した。

| 診断段階 | Kudu での結果 |
| --- | --- |
| 通常のディレクトリー作成 | 成功 |
| 専用 ACL を付けた新規作成、作成済みの診断用ディレクトリーへの同じ Create 呼び出し | 成功 |
| 固定3バイトの保存・`Flush(true)`・同一ディレクトリー内の `Move(overwrite:false)` | 成功 |
| RSA4096、自己署名、PFX のメモリ出力 | 署名用・暗号化用とも成功 |
| `EphemeralKeySet` の PFX 読み込み | 両方とも `CryptographicException`、`0x80070002` |
| `EphemeralKeySet \| UserKeySet` | 同じ失敗 |
| `EphemeralKeySet \| MachineKeySet` | 両方とも読み込み・秘密鍵・署名検証・暗号化／復号が成功 |

Kudu の実行 identity とアプリ本体の identity の一致は未確認であり、PFX 未作成という本体の観測を、この診断だけで完全に説明できたとは扱わない。アプリ本体の identity では、この最小診断プログラムを実行していない。

手動の PFX 生成・転送・パスワード登録による回避は使用していない。#266 で、Windows の PFX 読み込みに `MachineKeySet` と `EphemeralKeySet` を併用する修正を行った（`781c302c65f73fdb9116428c76d5281b41b8357e`）。ACL の制限、秘密を含む内部例外の秘匿、ファイルの上書き防止は維持する。読込フラグ修正版の実機では本体のログイン入口は200になったが、ラッパーの PFX 未作成・起動失敗は残った。

`EphemeralKeySet` は読み込む秘密鍵をメモリ内に置き、OS の鍵ストアへ永続化しない指定である。[.NET API の定義](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509keystorageflags?view=net-10.0)（参照日 2026-12-02）。

## 本体の書込拒否と保存領域の修正

読込フラグだけの修正では本体が起動しなかったため、秘密を含む例外本文や内部例外を公開せず、固定の処理段階 ID・例外型・HRESULT だけを起動エラーへ追加した（`cbf4a187e6deb50a793c36729feec36f5633c613`）。本体で `pfx-write`、`UnauthorizedAccessException`、`0x80070005` を確認した（19:44:07／19:44:25）。ディレクトリー作成・RSA・自己署名・PFX 出力の後、一時ファイルの書き込みで拒否されていた。

`e4c16eda0b728ef17730644690e24af35356865f` では、Windows App Service の専用 `%HOME%\data` 配下で、アプリの実行 ID に固定した ACL を新たに作らず、プラットフォームの管理する分離・継承権限を使うようにした。絶対 HOME・サイト・インスタンスの環境情報がすべて存在し、保存先が data 配下にある場合だけに限定する。似た名前の別ディレクトリー、公開領域、親への脱出、リンク経由を対象にしない。通常 Windows と範囲外の保存先では従来の専用 ACL 保護を維持する。

既存の ACL や保存済みの鍵を上書き・削除・自動移行する変更ではない。検証環境では旧領域を実際に列挙でき、OAuth DB・keys・PFX がないことを確認したため、旧領域を残し、同じ保存ルート内の新しい空の `state` 配下で初回生成した。既存領域のアクセス拒否を、状態が空という判断へ読み替えない。

App Service の HOME はアプリ専用の永続共有として提供される。[Microsoft のファイルアクセスの説明](https://learn.microsoft.com/en-us/azure/app-service/operating-system-functionality#types-of-file-access-granted-to-an-app)（参照日 2026-12-02）。

## 修正版のローカル検証

最新コードの Release ビルドは警告0・エラー0。本体434件・発行ツール63件の計497件が合格、外部環境依存12件はスキップ、失敗0。既存の NuGet キャッシュだけを使い、追加取得なしで実施した。証明書関連48ケースもすべて合格した。

自動生成の同時実行・保存済み証明書の再利用、ファイル／Base64／クラウド入力、旧世代の証明書、Production の再起動後の Data Protection 状態復号、秘密を含む入力や内部例外を出さない動作を検査した。Windows では読み込んだ RSA 鍵が ephemeral であることも検査している。

## 修正版の実機起動と再起動

`e4c16eda0b728ef17730644690e24af35356865f` の実機で、署名用・暗号化用 PFX と OAuth DB が自動作成され、19:58:06／07 に health・discovery が200になった。手動生成した PFX、証明書パス、共通パスワードは配置していない。親子とも `outofprocess`、継承抑止を維持し、ルートの Pleasanter ログイン画面も200だった。

20:07:08 に対象 Web App だけを再起動した。二つの dotnet プロセスの開始時刻が再起動後であること、20:09:40／41 に health・discovery が再度200となることを確認した。PFX 2枚は前後の SHA-256・サイズ・更新時刻が一致した。再起動前に取得してメモリ上に保持したアクセス・リフレッシュトークンで、再起動後も MCP 初期化・ツール一覧20件・`GetSiteTemplates` が200となり、リフレッシュ後のアクセストークンでも同じ読み取りが通った。

## HTTPS の認証と MCP

実ブラウザーの匿名認可画面では、Pleasanter と API キーのボタンを確認した。以下の通し確認は HTTP 検証プログラムによる実機の結果であり、Claude 等の実クライアントによる結果ではない。

- サブパスの認可・保護リソース discovery は200。Issuer・エンドポイント・MCP の URL は同じ HTTPS ホストと `/vpmcp` を保持した。
- 静的ファイル7件は200。未認証の Pleasanter モードは本体ログインへ転送され、ログイン後に戻り、同意・認可コード・トークン・MCP の読み取りが通った。
- API キーモードでも、認可コード・トークン・MCP 初期化・ツール一覧20件・`GetSiteTemplates` が200だった。検証プログラムはキー・Cookie・OAuth コード・トークンをメモリ上で扱い、ログや検証結果ファイルへ保存していない。
- `.AspNetCore.Cookies` による本人確認が通った。Cookie を検証プログラムで `chunks-2` と `C1`／`C2` に分割して送った場合も通った。これは人工的な分割であり、実ブラウザーによる自動分割は未確認である。
- `__Secure-McpBridge.Antiforgery` と承認 Cookie は Path が `/vpmcp`、Secure・HttpOnly が有効だった。
- ルートの `/.well-known/…` とパス挿入形式は302だった。Pleasanter のステータス処理による転送であり、ラッパーの discovery が得られた結果として扱わない。

## 401 の探索情報の修正（#269）

実機の未認証 MCP 応答は401だったが、`WWW-Authenticate` が `Bearer` だけで、`resource_metadata` と scope が欠落していた。ホスト側の `UsePathBase` が下流処理の後に `Request.Path` を復元し、遅延実行される応答開始時の判定が外れる構成をローカルで再現した。

`6cdb202` では、下流を呼ぶ前に MCP 要求かどうかを保持する。ホスト側 `UsePathBase` を挟む2ケースが修正前に失敗、修正後に合格した。最新の全497件の試験にも含めている。20:21:17／18 の実機で health・discovery が200、匿名 MCP POST が401となり、期待する `resource_metadata` URL と `scope="mcp"` を含む Bearer challenge を確認した。

## 親の設定変更を減らすための整理

親の継承とホスティングモデルは別の問題として扱う。

- ハンドラーの継承は、子側で継承した `aspNetCore` ハンドラーを除いてから登録する構成で吸収できる可能性がある。この検証ではまだ実測しておらず、確認済みの対処とはしない。
- 500.34／500.35 は managed アプリのルーティングより前の ANCM の制約であり、Pleasanter のコントローラーや MCP ルートを変更するだけの対処は対象にならない。
- Pleasanter 側へ改善を相談するなら、発行時の `web.config` を .NET SDK の既定と同様に継承抑止で囲むことと、App Service 向けに `OutOfProcess` の発行構成を選べることを、別々の論点にする。通常の配布物全体の既定を変更する提案とは分ける。
- 前段で別アプリへ振り分ける構成は、同じ IIS プロセスに二つ載せる条件を避ける候補になる。この記録で Front Door／Application Gateway の実機確認や本番の構成調査・変更は行っていない。

親の変更を減らす検討は [Issue #268](https://github.com/vehiclevisionjp/VehicleVision.PleasanterTools.McpOAuthWrapper/issues/268) に整理した。本体側の配布・発行設定の見直しは、このラッパーの実装修正と分けて扱う。参照根拠は [Microsoft の web.config の既定例](https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/iis/web-config?view=aspnetcore-10.0) と [IIS のサブアプリの説明](https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/iis/?view=aspnetcore-10.0#sub-applications)（参照日 2026-12-02）。

## 標準ユーザーの発行済み・未発行の比較

本体 API で標準ユーザー2名を作成した。サービス管理者権限は付けていない。API が既定で許可される設定では `AllowApi` 列を明示せず、列の管理権限エラーを避けた。

発行済み役では本人の HTTP セッションから初回の API キー発行を実行した。分割 Cookie による Pleasanter モードと API キーモードの両方で、同意・認可コード・アクセストークン・リフレッシュ、MCP 初期化・ツール一覧20件・`GetSiteTemplates` の読み取りが通った。既存の API キーを再発行する操作はしていない。

未発行役は本人のキー欄が空であることを確認した。ラッパーは200で未発行の案内を表示し、同意や発行オファーへ進めなかった。`AllowCreateApiKey=false` のまま、発行要求は送っていない。案内の検証では HTML 文字参照を復号して文言を比較した。

## HTTP の流量制限

検証対象だけに60秒・利用者ごと6回の制限を一時設定した。認証済みの読み取り要求を少数回送り、HTTP429と数値の `Retry-After: 24` を確認した。実クライアントによる自動再試行の結果ではない。

試験後は一時追加した2設定だけを削除し、元の未設定へ復元した。health・discovery の200と2設定の不在も確認した。既存の設定・証明書・OAuth 状態・DB 接続は維持している。

## 未確認・机上評価

- 実 AI クライアントによる認可から MCP までの接続と、429／`Retry-After` に対する再試行・エラー表示は未実施。利用できる実クライアントがないため、HTTP の実測結果と区別して机上評価とする。
- クライアントが未認証 MCP の `resource_metadata` を辿ればサブパスの discovery に到達する想定だが、ルート・パス挿入形式だけを探索するクライアントは接続できない可能性がある。特定クライアントの互換性を確認済みとはしない。
- 実ブラウザーでの Cookie 自動分割と、ログインから同意までの画面操作の通し確認は未実施。HTTP での転送・復帰、人工分割 Cookie は確認済み。
- Front Door／Application Gateway による別アプリへの振り分けは未検証。本番の構成調査・変更は行っていない。

## 参照ソース

Pleasanter の参照専用ソースは `c6d8974df84ab5ba6029aaf394f9613b3a4211cb`（1.5.10.0）、取得日 2026-12-02。配布物との一致はコミット単位で保証していない。

- [初回 warmup](https://github.com/Implem/Implem.Pleasanter/blob/c6d8974df84ab5ba6029aaf394f9613b3a4211cb/Implem.Pleasanter/Libraries/BackgroundServices/ApplicationWarmupHostedService.cs)
- [TenantInitializer](https://github.com/Implem/Implem.Pleasanter/blob/c6d8974df84ab5ba6029aaf394f9613b3a4211cb/Implem.Pleasanter/Libraries/Initializers/TenantInitializer.cs)
- [Azure App Service の公式導入手順](https://www.pleasanter.org/ja/manual/setup/installation/install-manually/getting-started-pleasanter-azure/)
