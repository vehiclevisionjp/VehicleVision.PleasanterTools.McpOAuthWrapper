# API キーモードの TOTP の検証記録（Issue #298）

作成日 2026-12-17。API キーモードの 2 段階目として、Pleasanter に登録済みの TOTP（`Users.SecretKey`・`Users.EnableSecretKey`）を照合する機能の、設計の根拠と確認した範囲を残します。設定と運用は [導入手順](../_documents/導入手順.md) の第 18 節です。秘密・実在の識別子は書いていません。

**実機の Pleasanter・各 DBMS・Redis では確認していません。** 下の「本体の確認」は、参照ソースを読んだ結果で、動作の確認ではありません。

## 本体の確認（参照ソースを読んだだけ。コードは取り込んでいない）

参照元: `Pleasanter_1.5.11.0` の完全な SHA `d54be4e20a404a2fea9a839b7649df2ff1c0f8c0`（コミット日 2026-12-08、参照日 2026-12-17）。`bash scripts/sync-reference.sh` で、上流 `main` の先頭が同じ SHA であることを確認しました。固定リンクは `https://github.com/Implem/Implem.Pleasanter/blob/d54be4e20a404a2fea9a839b7649df2ff1c0f8c0/` の後ろに、下のパスを付けたものです。

| 確認した点 | 結果 | 場所（行は概数） |
| --- | --- | --- |
| 桁数・周期・ハッシュ | 6 桁・30 秒・HMAC-SHA1。Otp.NET の `Totp` を `totpSize: 6` で生成しており、ほかは既定（SHA-1・30 秒） | `Implem.Pleasanter/Models/Users/UserModel.cs` の `VerifyTotp`（5948〜5960 付近）。パッケージは `Implem.Pleasanter/Implem.Pleasanter.csproj` の 82 行目付近（Otp.NET 1.4.1） |
| 許容幅 | `RfcSpecifiedNetworkDelay`（前 1・後 1 の窓）。`CountTolerances`（既定 1）の再帰では、n 回目に現在時刻から 30n 秒ずらして検証する | 同上。既定値は `Implem.Pleasanter/App_Data/Parameters/Security.json` の 84〜95 行付近、型は `Implem.ParameterAccessor/Parts/SecondaryAuthentication.cs` |
| 秘密の符号化 | `Users.SecretKey` は Base32（A〜Z・2〜7）の 32 文字。20 バイトの乱数から作る | `UserModel.cs` の `UpdateSecretKey`（5177 付近）。検証側は Base32 を復号 |
| `EnableSecretKey` | 最初のコードの検証に成功したときに true になる（登録の完了の印） | `UserModel.cs` の `SetEnableSecretKey`（5232 付近）、`SetEnableSecretKeyAndPasswordExpired`（5707 付近）。登録用コードの表示は `OpenTotpRegisterCode`（5366 付近） |
| 有効化の条件 | `Parameters.Security.SecondaryAuthentication` の `Mode`（`None`・`DefaultEnable`・`DefaultDisable`）、テナント単位の設定（`PerTenant`）、`OnUseSecondaryAuthentication` で判定 | `UserModel.cs` の `EnabledSecondaryAuthentication`（5875 付近）、ログインの流れ（4744・4776 付近）、`Implem.Pleasanter/Models/Tenants/TenantUtilities.cs`（3389 付近）、`UsersController.cs`（457 付近）、`Implem.DefinitionAccessor/Initializer.cs`（1251〜1254 付近） |
| 使用済みコードの再利用 | **拒否しない**。検証の呼び出しは、一致した時間窓を `out _` で捨てており、記憶も保存もしない。したがって、同じ窓のコードは何度でも通る | `UserModel.cs` の `VerifyTotp`（5948〜5960 付近）。2 段階目の入口は `SecondaryAuthentication`（5936〜5945 付近） |

Otp.NET 1.4.1（MIT）の既定値と `RfcSpecifiedNetworkDelay` の意味は、公開されている同版のソースでも確認しました（参照日 2026-12-17）。

### ラッパーの判断

- ラッパーは本体のパラメーター（`SecondaryAuthentication` の設定）を読めないため、「その利用者に 2 段階認証が課されているか」は判断できません。**`EnableSecretKey` が true で `SecretKey` が空でない利用者だけを通し**、それ以外は未登録として拒否します
- 許容幅は、本体の実質的な幅（前後 1 窓）に合わせた `DriftSteps`（既定 1、0〜2）を、`CountTolerances` とは独立に持ちます
- 使用済みコードの再利用は、本体が拒否しない点より**厳しく**拒否します。利用者ごとに、最後に通った時間窓の番号だけを OAuth の状態へ持ち（SQLite は既存の `LoginAttempts` の表、Redis は Lua）、同じ窓と、それより前の窓を拒否します。秘密・コードは保存しません。保持は 15 分で、許容幅（前後 90 秒まで）より十分に長いため、窓が戻る再利用は防げます
- TOTP の計算は .NET 標準の `System.Security.Cryptography` の HMAC で実装し、パッケージは足していません

## 1.4 系の列の有無

共有の参照ソースの Git タグ（読み取りだけ）に対して、`Users_SecretKey`・`SecretKey` を `git grep` で調べました（参照日 2026-12-17）。

| タグ | 結果 |
| --- | --- |
| 1.4.1.1-net、1.4.2.0〜1.4.23.1、1.4.9.2、1.5.0.0 | 列の定義がある |
| 1.3.9.1、1.4.0.0、1.4.0.1、1.4.1.0、1.4.1.1（net でない版） | ない（0 件） |

全タグを網羅したとは言えません。また、**1.4 系の実機の DB では確認していません**。列が無い DB では、検証部が `DbException` を捕まえて「読めない」（`Unavailable`）として拒否し、ログに例外の種類と確認の案内だけを残します（起動時の検査は、DB へ余分な問い合わせをしないため設けていません）。

## 自動試験（結果は下の「結果」）

- `TotpTests`: RFC 6238 の Appendix B の試験ベクトル（SHA-1・SHA-256・SHA-512 の 8 桁の値）、Base32、許容幅の境界、形式の不正、再利用の拒否（同じ窓・前の窓）、利用者ごとの試行制限、未登録・無効・利用者なし・列なしの拒否、秘密を `ToString` に出さないこと、`TotpOptions` と生の設定の検査
- `BridgeFlowTests.Totp`: 通しの流れ（ログイン → コード → 同意 → トークン → MCP）で、ログと状態のファイルにコード・秘密・API キーが残らないこと、誤コード・誤キー・再利用・利用者／接続元の上限・未登録／無効／列なし・キャンセル、無効（既定）のとき画面も経路（404）も現れないこと、票の偽造が 400 になること、起動時検査、`TotpConnectionString` による接続の分離
- 試験の `Users` は SQLite の代用で、本体の列を `ALTER TABLE` で足したものです。時刻は実時間です

## 結果

実施日 2026-12-17。

| 項目 | 結果 |
| --- | --- |
| `dotnet build -c Release` | 警告 0・エラー 0 |
| `dotnet test -c Release` | 主要の試験プロジェクト 549 件成功・12 件スキップ・失敗 0（うち TOTP の単体 30 件。スキップは LDAP と Redis の環境依存の試験）、API キー発行ツールの試験 63 件成功 |

## 未確認

- 本体 1.5.x・1.4.x の実機の `Users`（登録の画面を通して作られた `SecretKey`）での照合
- SQL Server・MySQL・PostgreSQL での新しい SELECT（`TotpConnectionString` の列権限を含む）。試験は SQLite だけです
- Redis モードの `TryAdvanceStepAsync`（Lua）。Redis の試験は、この環境ではスキップされます
- ブラウザーでの `Totp.cshtml` の見た目・入力補助（`autocomplete=one-time-code`）
- 認証アプリ（実際の端末）が出すコードとの突き合わせ。RFC の試験ベクトルだけで確認しています
- 本体のパラメーター（テナント・`Mode`）による有効化との整合は、ラッパーが読まないため、運用で合わせる必要があります

## ID／パスワードモードへの追加（Issue #239）

API キーモード（上記）と同じ検証部を、ID／パスワードモードの 2 段階目に使います。**以下の本体の確認は、上の表（1.5.11.0 の確認）とは別の時点の確認です。上の記録は書き換えていません。**

### 本体の確認（参照ソースを読んだだけ。コードは取り込んでいない。実機は未確認）

参照日 2026-12-17。ソースは Pleasanter 本体（`Implem.Pleasanter/Models/Users/UserModel.cs`）の `c6d8974df84ab5ba6029aaf394f9613b3a4211cb`（コミット日 2026-11-17）。行番号はこの版のものです。

| 事項 | 確認した内容（場所） |
| --- | --- |
| パスワードのログインで 2 段階目を求める条件 | `Authenticate(context, returnUrl, ...)`（4730〜4814 行）で、パスワードの認証、有効期限・IP・ロックアウトの確認のあと、`EnabledSecondaryAuthentication`（4776 行）が真なら 2 段階目へ進む |
| 全体の設定・利用者ごとの設定 | `EnabledSecondaryAuthentication`（5769〜5813 行）。`Parameters.Security.SecondaryAuthentication.Mode` が `None` なら求めない。`DefaultEnable` は利用者の `DisableSecondaryAuthentication` が true なら求めず、`DefaultDisable` は利用者の `EnableSecondaryAuthentication` が false なら求めない。`OnUseSecondaryAuthentication` の SQL 条件もある |
| 未登録の利用者 | コードが空で `EnableSecretKey` が false のときは、`OpenTotpRegisterCode`（5362 行）で**その場で登録させる**（4776〜4803 行）。未登録のまま通すことはしない。登録済みならコード入力（`OpenSecondaryAuthentication`、5282 行） |
| LDAP の利用者 | `Authenticate(context)`（4819〜4885 行）の LDAP・LDAP+Local・Local のどの経路も、4776 行以降の同じ 2 段階目に合流する。LDAP の利用者にも同じく掛かる |
| コードの検証 | `SecondaryAuthentication` / `VerifyTotp`（5818〜5841 行）。`RfcSpecifiedNetworkDelay` と `CountTolerances`。使用済みの窓は拒否しない（戻り値を捨てる） |

### ラッパーの判断（ID／パスワードモード）

- 設定は `PasswordLogin:Totp:Enabled`（既定 false）と `AllowUnregistered`（既定 false）。登録済み（`EnableSecretKey` が true で `SecretKey` がある）の利用者には必ず求める
- 本体は未登録なら登録を強制する。ラッパーは登録できず本体の設定も読めないため、未登録は既定で拒否する（本体と同等かそれより厳しい側）。`AllowUnregistered` が true のときだけ、未登録の利用者を通す。登録の有無を読めないときは常に拒否する
- 読み取りは `TotpConnectionString`（未設定なら通常の読み取り接続）を使い、`PasswordConnectionString` とは混ぜない（ハッシュと秘密の読み取り権限を 1 つの資格情報に集めない）
- 票（`TotpChallenge`）にログインモード（`Mode`）を足した。パスワードは票に入れない。旧形式の票は API キーモードとして読む
- 試行制限: パスワードの 3 つの鍵の計数は、コードの失敗で戻さない・リセットしない。コードの失敗は `Totp` の鍵（利用者・接続元）で数え、パスワードをやり直しても戻らない。利用者ごとの鍵と使用済みの窓の記録は API キーモードと共有する
- 同意の確定と認可コードの発行で、2 段階目を通っていない（未登録を許す設定でもない）ログインを拒否する

### 自動試験

`BridgeFlowTests.PasswordTotp`: 通しの流れ（ログとペイロードに秘密が残らないこと）、無効のとき現状と同じで経路が 404、誤コード・再利用・上限・許容幅、誤パスワード、未登録（既定の拒否・許可・無効のとき）、登録済みは許可設定でも必ず求めること、列なしは許可設定でも拒否、偽造した票・飛ばした同意が 400、LDAP と LDAP+Local、キャンセル、起動時検査（`Totp:Required` との関係を含む）、生の設定の検査、登録状況の確認が試行を数えないこと。既存の API キーモードの試験は変更なしで通ります。

実施日 2026-12-17。`dotnet build -c Release` は警告 0・エラー 0。`dotnet test -c Release` は主要の試験プロジェクト 676 件成功・13 件スキップ・失敗 0、API キー発行ツールの試験 63 件成功（最終の件数は最後の検証で再確認する）。

### 未確認（ID／パスワードモード）

- **Pleasanter 本体の実機（パスワードのログイン → 本体の登録の画面を通した `SecretKey` での照合）では確認していません。** LDAP の実サーバーとの組み合わせ、各 DBMS・Redis も同じです
- 本体の `DisableSecondaryAuthentication`・`EnableSecondaryAuthentication` などの利用者ごとのフラグ、`Mode` は読みません。運用で `AllowUnregistered` と合わせる必要があります
- 同意の確定の時点で登録状況を読み直していません（票の短い有効期間に依存します）

## Docker の通し確認への追加（Issue #372 段階2、2026-12-18）

ID／パスワードモードの `Enabled`・`AllowUnregistered` を、実機の Pleasanter（PostgreSQL）の `Users` を使う Docker の通し確認（`run.sh password-mode` の `totp`）に加えました。結果と、確かめていないことは [パスワードモードの検証記録](パスワードモードの検証記録.md) の同日の節にあります。上の「未確認（ID／パスワードモード）」のうち、Pleasanter 本体の登録の画面を通した `SecretKey` での照合は、引き続き未確認です（種を SQL で直接入れています）。

## API キーモードの 2 段階認証の実機確認（#415）

実施日 2026-12-24（Issue #415）。Pleasanter は Docker の `implem/pleasanter:1.5.10.0`（参照ソースの上流の先頭は 1.5.11.1 の `9cac03b72e096d4a15a73ba513e8a8c75ca2063f` で、この版のイメージでは試していません）。ラッパーは Release の publish 出力を Linux のコンテナ（Development 環境）で動かしました。DB は PostgreSQL 17。実行は `_development/tests/password-mode/e2e.cjs <workdir> pg apikeytotp`（8 項目、すべて成功）。

- TOTP の秘密は、Pleasanter の登録画面で本体が発行したもの（`Security.json` の `SecondaryAuthentication` を一時的に `DefaultEnable`・`Totp` にして登録し、`EnableSecretKey` が true になることを確認）
- ラッパーは `TotpConnectionString` に `TenantId`・`UserId`・`SecretKey`・`EnableSecretKey` だけを読める PostgreSQL のロールを使いました
- API キーの確認後にコードの入力画面になる、誤コードと使用済みコードの拒否、正しいコードで同意・トークン・MCP（tools/list 20 件）、未登録の利用者はコードを送ると未登録の案内になる、Trace ログに秘密・コード・API キーが残らない
- 未確認: SQL Server・MySQL、Redis、実際の認証アプリ（コードは試験側で計算）、HTTPS 公開
