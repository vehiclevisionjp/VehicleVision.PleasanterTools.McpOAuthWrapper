# VehicleVision.PleasanterTools.McpOAuthWrapper

Pleasanter の MCP サーバーを、Claude などの AI アプリから OAuth で接続するための認証ラッパーです。

## マニュアル

導入・設定・使い方・バージョンごとの対応は、
[McpOAuthWrapper の公開マニュアル](https://pleasanter.docs.vehiclevision.jp/tools/mcp-oauth-wrapper-overview)をご覧ください。

## インストール

1. Windows または Linux に [ASP.NET Core Runtime 10](https://dotnet.microsoft.com/en-us/download/dotnet/10.0) をインストールします。
2. [Release ページ](https://github.com/vehiclevisionjp/VehicleVision.PleasanterTools.McpOAuthWrapper/releases)で使用するバージョンを選び、Assets の **VehicleVision.PleasanterTools.McpOAuthWrapper-バージョン-portable.zip** をダウンロードして展開します。Source code の ZIP は配布アプリではありません。
3. 展開先で次のコマンドを実行し、`http://127.0.0.1:5180/health/live` に `Healthy` が表示されることを確認します。

   ```text
   dotnet VehicleVision.PleasanterTools.McpOAuthWrapper.dll --urls http://127.0.0.1:5180
   ```

4. 停止して [導入手順](_documents/導入手順.md) に従い、データベースの読み取り専用接続、OAuth クライアント、証明書と公開 HTTPS URL を設定します。設定完了後に `App_Data/Parameters/General.json` の `Enabled` を `true` にして起動し、AI アプリへ公開 URL の `/mcp` を登録します。

事前登録する OAuth クライアントは、既定では公開クライアント（PKCE だけ）です。クライアントシークレットを必須とする AI アプリには、`Clients` の `ClientType` を `confidential` にし、シークレットを環境変数 `MCP_GENERAL_Clients__{番号}__ClientSecret` で渡します（設定ファイルには書きません。[導入手順 第 4 節](_documents/導入手順.md#機密クライアントclienttype-confidential)）。

初期設定は接続を無効にしており、起動確認だけでは MCP を利用できません。API キーは先に Pleasanter で発行しておきます。

OAuth の署名用・暗号化用証明書は、未指定の場合に有効期限10年で自動生成し、再起動後も同じものを使います。自分で用意した PFX のファイル／Base64、Windows 証明書ストア、Azure・AWS・GCP・OCI のシークレット管理からの取得も選べます。設定方法と証明書を削除した場合の影響は [OAuth 証明書の設定](_documents/OAuth証明書の設定.md)を参照してください。

## 使い方

1. AI アプリで管理者が用意したコネクタを選びます。接続先はラッパーの `/mcp` です。
2. ラッパーのログイン画面で、Pleasanter で発行済みの API キーを入力します。
3. 接続する AI アプリと使用するアカウントを確認し、利用を許可します。
4. AI アプリへ戻ると、Pleasanter の MCP 機能を利用できます。

OAuth に対応していないクライアント向けに、`/mcp` へ API キーを直接指定して接続することもできます（`X-API-Key` または `Authorization: Bearer`。既定は無効。[導入手順 第 25 節](_documents/導入手順.md#25-api-キーでの直接接続directapikey428)）。アクセストークンは、既定の不透明な形式のほかに、署名付き JWT も選べます（[導入手順 第 26 節](_documents/導入手順.md#26-アクセストークンの形式accesstokenformat429)）。

API キーは接続時の認証に使い、ラッパーには保存しません。MCP 通信のたびに Pleasanter の Users テーブルから読み取ります。キーが未発行のアカウントはログインできません。先に Pleasanter で発行してください。Windows・ID／パスワード・OIDC・SAML のログインでは、管理者が設定で有効にすると、キーのない利用者にログイン中に自動で発行できます（既定は無効。[導入手順 第 20 節](_documents/導入手順.md#20-ログイン中の-api-キーの自動発行autoissueapikey388)）。多くの利用者へまとめて発行したい管理者は、別プロセスの [API キーの一括発行ツール](_documents/APIキーの一括発行ツール.md)（`apikey-issuer`）を使えます。キーの削除・再発行後は古い OAuth トークンを利用できないため、新しいキーで再接続します。

入力した API キーの持ち主を、本人として識別します。共通のアカウントで接続したい場合は、Pleasanter に共通用のアカウントを作り、その API キーで接続します（識別・操作の主体はそのアカウントになり、利用者個人は識別できません。手順は [導入手順](_documents/導入手順.md)）。

## 管理画面の Pleasanter ログイン

管理画面を有効にした場合、SessionLink が利用者本人の Cookie で `POST /api/users/get` を呼び、本人情報を読み取ります。

この本人確認に利用者本人の API キーは不要です。Pleasanter ですでに API を使える利用者は、個別の「API の利用を許可」を追加する必要もありません。

Pleasanter が API 呼び出しを拒否すると、読み取りでも `403` になり、この方式ではログインできません。

MCP の「Pleasanter ログイン再利用」でも本人確認は Cookie で行います。MCP の中継には、接続で使うアカウントの Pleasanter API キーと、対象サイトで操作に必要な権限が別途必要です。

## API キーの一括発行ツール（管理者向け）

キーが未発行の利用者へ、管理者が許可・拒否リストに沿って一括で発行する CLI です（`src/VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer`）。ラッパーのサービスとは別のプロセスで、ラッパーの動作中は DB を読み取り専用のままにします。既定は予行（対象の件数と利用者 ID を出すだけ）で、実行には `--execute` と件数の確認（`--expect-count`）が要ります。書き込み用の資格情報は、`Users` の `ApiKey` と `UpdatedTime` の更新だけを許す専用のものを、実行のときだけ環境変数または標準入力で渡します。リリース ZIP には含まれず、NuGet などでも公開していません。手順・権限の例・監査ログは [API キーの一括発行ツール](_documents/APIキーの一括発行ツール.md)、ビルドとテストは [開発者向けガイド](_documents/開発ガイド.md) を参照してください。

```text
dotnet build src/VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer -c Release
dotnet src/VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer/bin/Release/net10.0/apikey-issuer.dll --help
```

## 現在の対応範囲

OAuth 認可、API キーの持ち主の識別、MCP の中継、ログインモード（API キー・Pleasanter ログイン再利用・ID／パスワード・IdP 連携の OIDC と SAML・Windows アカウント・Pleasanter に登録したパスキー）、許可・拒否リスト、API キーの一括発行ツール、再利用モードでの API キーの自動発行（既定は無効）、MCP 通信の流量制限（既定は無効。利用者・グループ・組織ごとの個別の上限を含む）、信頼するプロキシの指定、API キーモードと ID／パスワードモードの 2 段階目の TOTP（既定は無効）、複数の IdP の登録、IdP の属性による許可・拒否（SAML・OIDC。LDAP の属性は対象外）、IdP のログインの新しさの検証（OIDC の `auth_time`・SAML の `AuthnInstant`。既定は無効）、管理画面（既定は無効）、MCP ツールセット（既定は未設定）、ブラウザ上の MCP クライアント向けの CORS（既定は無効）、API キーでの直接接続（既定は無効。実機は未検証）、署名付き JWT のアクセストークン（既定は不透明な形式。実機は未検証）を実装しています。Docker 上の Pleasanter 1.5.8.1／PostgreSQL 17 で OAuth 認可と MCP 接続を確認し、ログインモードと許可・拒否リストは Pleasanter 1.5.10.0 の実機で確認しています（IIS・Azure 上の実機、Windows ログインモードの IIS・ドメイン参加環境、実在の IdP、2 段階目の TOTP、複数の IdP、属性による許可・拒否、管理画面、ツールセット、実際のブラウザからの CORS は未確認です。メールの確認コードと独自のパスキーは実装せず、必要なときは Pleasanter ログイン再利用モードを使います）。SQL Server 2025・PostgreSQL 17・MySQL 8.4 は Docker で読み取り専用接続と Users の SELECT を確認済みです。初期設定では接続を無効にしています。導入後は認可から MCP 接続までを確認してください。

既定の API キーモードは、API キーを持っていることを認証根拠とし、Pleasanter のログインパスワードは使いません。LDAP・パスキー・二段階認証を使用する環境でも、Pleasanter で発行済みの API キーを使う方式です。

`LoginModes` で、ほかのモードを有効にできます。同一ドメインに置ける環境では、Pleasanter 自身のログイン画面を使う Pleasanter ログイン再利用モード（パスワードを見ない）を推奨します。別ドメインなどでは、ID／パスワードモード（既定は無効。ローカル・LDAP）や、Pleasanter に登録したパスキーでログインするモード（既定は無効。RP ID を共有できる構成向け。実機は未確認）を使えます。モードごとの接続と運用は [ログインモード別の接続と運用](_documents/ログインモード別の接続と運用.md) を参照してください。各機能の設定は [導入手順](_documents/導入手順.md) の該当の節（2 段階目は第 18 節、複数の IdP と属性による許可・拒否は第 19 節、管理画面とツールセットは第 3 節、ブラウザ上のクライアント向けの CORS は第 21 節）にあります。

組織の IdP が発行したアクセストークンを `/mcp` で直接受ける方式（既定は無効。組み込みの OAuth とは併用できません。実在の IdP では未確認）は、[導入手順 第 24 節](_documents/導入手順.md#24-外部-idp-のアクセストークンを-mcp-で直接受けるbearertoken431)を参照してください。

画面は日本語・英語・中国語・ドイツ語・韓国語・スペイン語・ベトナム語に対応します（管理画面は日本語のみです）。

OAuth の状態は SQLite（既定）または Redis／Valkey 互換 KVS に保存できます。KVS モードの設定とインスタンス間での共有方法は [導入手順](_documents/導入手順.md)を参照してください。API キーそのものはいずれの保存先にも保存しません。

## 資料

- [Claude・ChatGPT の接続手順](_documents/AIアプリ接続手順.md)
- [画面と接続の流れ](_documents/利用ガイド.md)
- [管理者向け導入手順](_documents/導入手順.md)
- [API キーの一括発行ツール](_documents/APIキーの一括発行ツール.md)
- [開発者向けガイド](_documents/開発ガイド.md)
- [Pleasanter](https://github.com/Implem/Implem.Pleasanter)

## ライセンス

**デュアルライセンス**で提供します。詳細は [ライセンスについて](LICENSING.md) を参照してください。

| | ライセンス | 想定する利用 |
| --- | --- | --- |
| A | [GNU AGPL v3 以降](LICENSE) | オープンソースとして利用・改変・再配布する場合 |
| B | [株式会社ピー・エム・シー ITソリューション事業部の商用ライセンス](LICENSE-COMMERCIAL.md) | AGPL の義務を負わずに利用したい場合（個別契約） |

依存の条件は [NOTICE](NOTICE) と [第三者ライセンス](ThirdPartyNotices.txt) を参照してください。

貢献の取り込みには [CLA](CLA.md) への署名が必要です。
手続きは [貢献のしかた](CONTRIBUTING.md)、現在の提供条件は [ライセンスについて](LICENSING.md) を参照してください。
