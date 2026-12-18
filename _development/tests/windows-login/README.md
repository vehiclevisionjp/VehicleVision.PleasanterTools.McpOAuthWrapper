# Windows ログインモードの実機試験（#314）

Kestrel + Negotiate で、ラッパーの Windows ログインモードを、実際の Windows の資格情報で通す手順です。IIS が認証する構成は [../iis/README.md](../iis/README.md) で扱います。ドメイン参加環境の試験は含みません（未確認）。

## 構成

- ラッパー: Release の `dotnet publish` の出力（`temp/` 配下。git 管理外）。Development 環境、HTTP（`AllowDevelopmentHttp`）、`http://localhost:18314`。`LoginModes` は `["Windows"]`、`Windows:Provider` は `Negotiate`
- Users: `vv314-pg` という名前の使い捨ての PostgreSQL（`postgres:16-alpine`、127.0.0.1:15314）。ラッパーが読む列だけの `Users` テーブルに、`<COMPUTERNAME>\<ユーザー名>` の `LoginId` の行を 1 件入れる（API キーはダミー）。パスワードは使い捨てで、`temp/` の `secrets.env` に置く
- 運転役: [drive.ps1](drive.ps1)。ブラウザーの代わりに、認可画面 → 開始（POST）→ `return` を順に叩く

## 見る項目

| 運転の `-Mode` | 資格情報 | 期待 |
| --- | --- | --- |
| `none` | なし | `return` が 401 で `WWW-Authenticate: Negotiate`。同意に進まない |
| `default` | 現在の Windows ユーザー | `return` が 200 で同意画面に着き、ログイン ID が `<COMPUTERNAME>\<ユーザー名>` と表示される |
| `wrong` | 存在しない ID と誤ったパスワード | 401。同意に進まない。ログに「資格情報の検証に失敗」の拒否が残る |
| `default`（Users の `LoginId` を別の値へ変更） | 現在の Windows ユーザー | 同意に進まず、案内の画面。ログに「Users に一意に対応する行がない」 |

実在の資格情報・パスワードはチャットやファイルに残さない（`wrong` は架空の値）。ローカルユーザーの作成には管理者権限が要るため、現在のユーザーで確認できる範囲に絞った。

## CI で確かめる範囲と、実機に残す範囲（#368）

CI の `windows-login-tests`（手動起動の `heavy`）は、[ci.ps1](ci.ps1) で、GitHub ホストの Windows ランナー上のローカル利用者（その場で作り、終了時に削除）を使って、実際の Windows 認証を通します。上の手元の手順（drive.ps1）の自動版です。

| 区分 | 内容 |
| --- | --- |
| CI で確かめる | Negotiate（ローカル利用者は SSPI が NTLM で認証する）での成功、`COMPUTER\user` への解決、誤ったパスワード・存在しない利用者・資格情報なしの 401、Users に行がない利用者の拒否、`Windows:AllowedDomains`、`ConnectionAccess` の許可・拒否の規則、戻りの票・アンチフォージェリのない要求と、認証されない MCP の要求の拒否 |
| 実機に残す | Kerberos（SPN・チケット）、ドメインの識別子（`DOMAIN\user`、UPN）、AD のグループ（グループの許可・拒否）、IIS の Windows 認証、ドメイン参加環境、実際の Pleasanter と DB |
