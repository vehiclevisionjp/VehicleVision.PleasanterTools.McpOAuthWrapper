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
