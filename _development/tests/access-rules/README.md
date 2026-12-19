# 許可・拒否リストの実機試験（#213）

Docker の試験用 DB と Pleasanter 1.5.10.0 の実際のスキーマ（CodeDefiner が作る `Users`・`Depts`・`Groups`・`GroupMembers`・`GroupChildren`）に対して、
ラッパーの許可・拒否リストを、読み取り専用の最小権限ロールで確かめます。結果は [検証記録](../../許可拒否リストの検証記録.md) です。CI では、E2E の workflow（`.github/workflows/e2e.yml`）が `_development/tests/ci/run.sh access-rules` で通します（手元の手順は下記。CI の仕組みは [開発ガイド](../../../_documents/開発ガイド.md) の「Docker の通し確認」）。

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

# 5. 判定の確認。API キーモード（A）と ID／パスワードモード（B）、共通用に作ったアカウント、最小権限、秘密、反映時間
node _development/tests/access-rules/e2e.cjs $W pg run
#    QUICK=1 を付けると、B は入れ子・循環・「拒否が許可に勝つ」だけにする（OAuth の入口の制限で時間がかかるため）

# 6. ログイン再利用モード（D）。Pleasanter でログインした Cookie を、ブラウザーの代わりに直接ラッパーへ渡す
node _development/tests/access-rules/e2e.cjs $W pg rund

# 7. 通信ごとの判定の負荷（保持なし／あり）
node _development/tests/access-rules/e2e.cjs $W pg perf

# 8. 後片付け（vv213- のコンテナとネットワークを削除）
bash _development/tests/access-rules/down.sh
```

## Redis・複数台・同一ホスト・大規模グループ（#240・#245）

環境変数 `VV_PREFIX`（コンテナ・ネットワークの接頭辞。既定 vv213）と `VV_PORT`（ラッパーの公開ポート。既定 18213）で、名前とポートを変えられます（up.sh・down.sh・各スクリプトで共通。例は `VV_PREFIX=vv240 VV_PORT=18240`）。作業ディレクトリーは、Windows の Node から読める形（`pwd -W`）で渡します。上の 1〜4 の後に実行します。

```bash
export MSYS_NO_PATHCONV=1 VV_PREFIX=vv240 VV_PORT=18240
W=$(pwd -W)/temp/yyyyMMdd_内容/work

# Redis／Valkey の試行制限（鍵・値の全件 grep を含む）、KVS の停止中の挙動、15 分の窓の実時間（window の 15 分以上後に windowcheck）
node _development/tests/access-rules/redis.cjs $W pg limit redis     # valkey も
node _development/tests/access-rules/redis.cjs $W pg stop redis      # valkey も
node _development/tests/access-rules/redis.cjs $W pg window
node _development/tests/access-rules/redis.cjs $W pg windowcheck
# ラッパー 2 インスタンス＋共有 Redis（nginx で振り分け）。試行制限の共有と CacheSeconds の保持
node _development/tests/access-rules/redis.cjs $W pg multi
# ログイン再利用モード（D）を nginx の同一ホスト（ルート／ /wrapper サブパス）に置いた許可・拒否
node _development/tests/access-rules/samehost.cjs $W pg root
node _development/tests/access-rules/samehost.cjs $W pg sub
# 大規模グループ（既定 5000 件）の負荷（PostgreSQL）
node _development/tests/access-rules/big.cjs $W pg
```

Redis・Valkey のイメージは `redis:7-alpine`・`valkey/valkey:8-alpine`、nginx は `nginx:stable` です。KVS・nginx・ラッパーの追加のコンテナも、接頭辞の `down.sh` でまとめて削除できます。

## 注意

- 試験用の環境にだけ実行します。利用者の作成・組織・グループの作成を行うため、既存・本番の DB へ向けてはいけません
- 組織・グループは、本体の画面・API ではなく SQL で作ります（`Groups`・`GroupMembers`・`GroupChildren` の列は実スキーマ）。循環は本体の画面では作れないため、SQL で作っています
- SQL Server のコンテナには Full-Text Search が入っておらず、CodeDefiner が全文検索の設定でエラーを 1 件出しますが、この試験には影響しません
- API キーモードのログインの POST は、MVC の Trace ログに `apiKey` の引数が残る問題があります（#238 で別に直します）。そのため、秘密がログに出ないことの確認は、Information のログで行います
- 出力にパスワード・API キーの値は含めません
