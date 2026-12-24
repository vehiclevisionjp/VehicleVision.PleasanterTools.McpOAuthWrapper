# IIS の試験（#372 段階 3b、#230）

GitHub ホストの Windows ランナーで IIS を有効にし、ラッパーの IIS 配置を通す手順です。CI の `iis-tests` ジョブ（手動起動の `heavy` のときだけ）が `ci.ps1` を実行します。

**IIS・MSI を実行するため、手元の PC では実行しません。** スクリプトは GitHub ホストのランナー以外では起動を拒否します。**2026-12-18 の手動起動（`heavy`）で、16 件すべてが成功しました。** 2026-12-24 に 2 件（#383）を足し、18 件が成功しました。

## 構成

| ファイル | 内容 |
| --- | --- |
| `ci.ps1` | 試験の本体。`-CleanupOnly` で、ローカル利用者（`vvis-*`）と IIS のサイト・アプリケーションプールを後片付けする |
| `backend.cjs` | ARR の振り分け先の簡易バックエンド（node。`127.0.0.1`）。`/mcp*` は受け取った Host と `X-Forwarded-*` を返し、`/sse` は 1 秒おきに 5 件を送る |

直接の確認でも簡易バックエンドを `PleasanterUrl` にします。直接のサイト（ポート 18080）に、親のアプリケーションプールとは別のプールでサブアプリ `/wrapper` を置き、前面のサイト（ポート 18081。URL Rewrite + ARR）が `/wrapper/*` をラッパーへ、それ以外をバックエンド（18090）へ振り分けます。ラッパーは Development ＋ `AllowDevelopmentHttp`、状態は SQLite、`AllowIssuerSubPath` を有効にします。直接の確認では `Issuer` を `http://localhost:18080/wrapper/`、ARR 経由の確認では前面の `http://localhost:18081/wrapper/`（`TrustedProxyAddresses` は `127.0.0.1`）に切り替えます。Pleasanter は立てず、ランナーの PostgreSQL に Users だけを用意します（読み取り専用の資格情報）。

## 確かめる項目（18 件）

1. ASP.NET Core Module V2 が登録されている
2. サブアプリの health が 200
3. discovery の `issuer` と各エンドポイントがサブパス付き
4. protected-resource の `resource` と、認証のない MCP の 401（`resource_metadata` がサブパス付き）
5. ルートの `/.well-known/` がラッパーへ届かない（404）
6. 資格情報なしの要求が 401（Negotiate の挑戦つき）
7. ローカル利用者で同意画面へ進み、`COMPUTER\user` に解決される
8. 誤った資格情報が 401
9. Users に行がない利用者が拒否される
10. 資格情報のない `/connect/token` に Negotiate の挑戦が掛からない
11. 発行したトークンを付けた `/mcp` が、上流（簡易バックエンド）へ中継される
12. 無効な `Bearer` の `/mcp` が 401 で、先頭の挑戦が `Bearer`
13. ARR 経由で health が 200
14. ARR 経由の discovery の `issuer` が前面の公開 URL
15. ARR 経由で認証のない MCP が 401、`resource_metadata` が前面の URL
16. `/mcp/echo` がバックエンドへ届き、Host が保持され `X-Forwarded-*` が設定される
17. SSE がバックエンドへ直接で 5 件順に届く（対照）
18. SSE が ARR 経由でバッファーされずに届く（最初の 1 件が 2.5 秒未満、最初と最後の差が 3.0 秒以上、5 件）

IIS の Windows 認証は、匿名認証を有効のまま、アプリ（`/wrapper`）の Windows 認証も `applicationHost.config` で有効にします（`appcmd … /commit:apphost`。アプリが `return` で Challenge を返すと IIS が認証します）。パスごとの `location` は使いません。発行した `web.config` が `handlers` を `location path="." inheritInChildApplications="false"` の中に置くため、下位のパスに `location` があると `aspNetCore` のハンドラーが引き継がれず 404.0（Win32=2）になります（`applicationHost.config`・`web.config` のどちらの `location` でも同じ。2026-12-24 に実測。#383）。`Windows:Provider` は `Auto`（IIS 上では IIS のスキームを使い、ラッパー側では Negotiate を登録しない）です。

## 取得物

Microsoft の公式の URL から取得し、SHA-256 を固定して検証してから実行します（不一致なら削除して失敗）。URL・参照日（2026-12-18）・ハッシュは [開発ガイド](../../../_documents/開発ガイド.md)の「IIS の試験」と `ci.ps1` にあります。ハッシュは参照日に取得したファイルから計算した値で、人の目での一次情報との照合は別途です。ランナーに ANCM V2 が無いときだけ Hosting Bundle を取得します。

## CI で確かめられず、実機に残るもの

- ドメイン参加、Kerberos（SPN・チケット）、AD のグループ
- HTTPS（試験は HTTP。`X-Forwarded-Proto` は `http` を設定する）、設定済みの証明書（PFX）、Production での起動
- 実運用の ARR 構成（サーバーファーム、負荷、実際のタイムアウト）、ARR が `X-Forwarded-For` を二重に付けたときのラッパー側のクライアント IP
- 実際の Pleasanter を後ろに置く構成
- Windows 認証を有効にしたときに 401 へ足される `Negotiate`・`NTLM` が、実際の AI アプリへ与える影響

## 秘密の扱い

ローカル利用者の資格情報は乱数で作り、ログにマスクして出し、終了時に利用者ごと削除します。環境変数名 `WINLOGIN_PASSWORD`（`windows-login/drive.ps1` と共通）と接続文字列のキーワード `Password=` は、既存の識別子と Npgsql の仕様上の名前で、値ではありません。
