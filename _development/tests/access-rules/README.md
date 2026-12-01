# 許可・拒否リストの実機試験（#213）

Docker の試験用 DB と Pleasanter 1.5.10.0 の実際のスキーマ（CodeDefiner が作る `Users`・`Depts`・`Groups`・`GroupMembers`・`GroupChildren`）に対して、
ラッパーの許可・拒否リストを、読み取り専用の最小権限ロールで確かめます。結果は [検証記録](../../許可拒否リストの検証記録.md) です。CI では実行しません。

## 前提

- Docker、Node.js、.NET SDK 10 を使えること。イメージは `implem/pleasanter:1.5.10.0`・`implem/pleasanter:codedefiner`・`postgres:17`・`mysql:8.0`・`mcr.microsoft.com/mssql/server:2022-latest`（SQL Server 2025 は、この環境で起動しないため 2022 を使いました）
- 作業ディレクトリーは、Git 管理外の短いパス（例 `D:/tmp213/work`）に置きます。秘密（`secrets.env`・`users.env`）は乱数で作ります
- コンテナ・ネットワークは `vv213-` で始まる名前だけを扱います。ポートは 127.0.0.1 の空きポートです

## 手順

```bash
W=/d/tmp213/work
mkdir -p $W

# 1. 環境の作成。pg・mysql・mssql のそれぞれ
bash _development/tests/access-rules/up.sh $W pg

# 2. Pleasanter の McpServer.json の先頭の Enabled だけ true にして、アプリを再起動する（RateLimit の Enabled は false のまま）。
#    再起動でポートが変わるため、docker port の値を $W/<dbms>/ports.env の APPPORT に写す

# 3. ラッパーを publish（Linux のコンテナで動かす）
dotnet publish src/VehicleVision.PleasanterTools.McpOAuthWrapper -c Release -o $W/wrapper

# 4. 利用者・組織・グループ・最小権限ロールの作成（新しい環境で 1 回）
node _development/tests/access-rules/e2e.cjs $W pg setup

# 5. 判定の確認。API キーモード（A）と ID／パスワードモード（B）、共通アカウント、最小権限、秘密、反映時間
node _development/tests/access-rules/e2e.cjs $W pg run
#    QUICK=1 を付けると、B は入れ子・循環・「拒否が許可に勝つ」だけにする（OAuth の入口の制限で時間がかかるため）

# 6. ログイン再利用モード（D）。Pleasanter でログインした Cookie を、ブラウザーの代わりに直接ラッパーへ渡す
node _development/tests/access-rules/e2e.cjs $W pg rund

# 7. 通信ごとの判定の負荷（保持なし／あり）
node _development/tests/access-rules/e2e.cjs $W pg perf

# 8. 後片付け（vv213- のコンテナとネットワークを削除）
bash _development/tests/access-rules/down.sh
```

## 注意

- 試験用の環境にだけ実行します。利用者の作成・組織・グループの作成を行うため、既存・本番の DB へ向けてはいけません
- 組織・グループは、本体の画面・API ではなく SQL で作ります（`Groups`・`GroupMembers`・`GroupChildren` の列は実スキーマ）。循環は本体の画面では作れないため、SQL で作っています
- SQL Server のコンテナには Full-Text Search が入っておらず、CodeDefiner が全文検索の設定でエラーを 1 件出しますが、この試験には影響しません
- API キーモードのログインの POST は、MVC の Trace ログに `apiKey` の引数が残る問題があります（#238 で別に直します）。そのため、秘密がログに出ないことの確認は、Information のログで行います
- 出力にパスワード・API キーの値は含めません
