# Windows ログインモードの検証記録（Issue #314）

実施日 2026-12-17。ラッパー本体（Release の `dotnet publish`）を、Kestrel + Negotiate で動かし、実際の Windows の資格情報で、認可画面の「Windows アカウントで続行」から同意画面までを通しました。**IIS 配下とドメイン参加環境（Kerberos）は未確認です。** 秘密・実在の資格情報は書いていません。

## 環境

| 項目 | 内容 |
| --- | --- |
| OS | Windows 11 Pro（ドメイン非参加。ローカルの Windows ユーザー） |
| ラッパー | このブランチの Release の `dotnet publish`（.NET 10）。Development 環境、HTTP の `http://localhost:18314`。`LoginModes` は `["Windows"]`、`Windows:Provider` は `Negotiate`（Kestrel 直下） |
| Users | 使い捨ての PostgreSQL 16（Docker。`vv314-pg`、127.0.0.1 のみ。終了時に削除）。ラッパーが読む列だけのテーブルに `COMPUTERNAME\ユーザー名` の行を 1 件（API キーはダミー） |
| 認証の部品 | `Microsoft.AspNetCore.Authentication.Negotiate` 10.0.15（MIT）。ローカルの Windows では SSPI の NTLM になる |
| 参照ソース | Pleasanter `main` の `d54be4e20a404a2fea9a839b7649df2ff1c0f8c0`（2026-12-08）。`Libraries/Requests/Context.cs` 278 行付近で、`LoginId = user.Identity?.Name`（Windows 認証でそのまま使う）を確認（参照日 2026-12-17）。動かしての確認はしていない |
| 運転 | [tests/windows-login/drive.ps1](tests/windows-login/drive.ps1)（HttpClient で、認可画面 → 開始 → `return`。構成の説明は同じ場所の README） |

## 結果（実機: Kestrel + Negotiate）

| 項目 | 確認した内容 | 結果 |
| --- | --- | --- |
| W1 資格情報なし | `return` が 401、`WWW-Authenticate: Negotiate`。同意画面には進まない。拒否の記録は残らない（通常の挑戦） | 成功 |
| W2 現在の Windows ユーザー | `return` が 200 で同意画面に着き、`COMPUTERNAME\ユーザー名` を表示。ログに「Windows ログインを確認しました（UserId …）」。ログイン名・キーは残らない | 成功 |
| W3 資格情報違い | 存在しない ID と誤ったパスワードの NTLM。401 で同意に進まない。**`NegotiateEvents.OnAuthenticationFailed` で、ログに「Windows ログインを拒否しました（分類 資格情報の検証に失敗、AuthenticationFailureException、接続元 …）」が残る**（このイベントがない最初の版では、失敗が記録されないことを、同じ手順で確認して修正した） | 成功 |
| W4 未登録 | Users の `LoginId` を別の値に変えると、同意に進まず案内の画面。ログに「Users に一意に対応する行がない」。ログイン名は残らない。Users の行は増えない | 成功 |

自動試験（偽の認証スキーム）は `BridgeFlowTests.Windows.cs` です（既定無効・ボタン・票の検証・401 の挑戦と資格情報違い・成功から MCP まで・信頼しない認証方式・未登録・大文字小文字・許可ドメイン・`AccountName`・無効状態・API キー未発行・許可拒否・不正な票・Provider の選択と Negotiate の登録有無・設定検査）。

## 未確認

- **IIS 配下**（`Provider` が `Iis`／`Auto`）: `account/windows/return` だけに Windows 認証を掛ける構成、インプロセスでの `Windows` スキーム
- **ドメイン参加環境の Kerberos**: SPN、委任なしの Kerberos、ドメイン参加のクライアントの Edge（イントラネットのゾーン）での自動ログイン、`NetBiosDomainName` と `LoginId` の対応、`AllowedDomains` の実環境
- **Linux の Kerberos**（keytab）
- 実 Pleasanter との通し（今回の Users は使い捨ての DB の読み取りだけで、同意後の認可コード・トークン・`POST /mcp` は、自動試験（偽の認証スキーム）でだけ確認した）
