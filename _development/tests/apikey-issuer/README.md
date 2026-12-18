# API キーの一括発行ツールの実機試験（#215）

Docker の試験用 DB と Pleasanter 1.5.10.0 を使い、`apikey-issuer`（`src/VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer`）を 3 つの DBMS で確かめます。
結果は [検証記録](../../一括発行ツールの検証記録.md) です。CI では、E2E の workflow（`.github/workflows/e2e.yml`）が `_development/tests/ci/run.sh apikey-issuer` で通します（手元の手順は下記。CI の仕組みは [開発ガイド](../../../_documents/開発ガイド.md) の「Docker の通し確認」）。

## 前提

- Docker、Node.js、.NET SDK 10 を使えること。イメージは `implem/pleasanter:1.5.10.0`・`implem/pleasanter:codedefiner`・`postgres:17`・`mysql:8.0`・`mcr.microsoft.com/mssql/server:2022-latest`
- 作業ディレクトリーは、Git 管理外の `temp/yyyyMMdd_内容/work` に置きます。秘密（`secrets.env`）は、初回の `up.sh` が乱数で作ります
- コンテナ・ネットワークは `vv215-` で始まる名前だけを扱います。ほかの名前（`vvdealer-*`・`k8s_*` など）には触れません。ポートは 127.0.0.1 の空きポートです

## 手順

```bash
W=temp/20261130_215_apikey-tool/work

# 1. 環境の作成（DB の起動、CodeDefiner によるスキーマ作成、Pleasanter 本体の起動）。pg・mssql・mysql のそれぞれ
bash _development/tests/apikey-issuer/up.sh $W pg

# 2. ビルド
dotnet build -c Release

# 3. 本体の「API キーの作成」と直接 UPDATE の比較（結果は JSON）
node _development/tests/apikey-issuer/behavior.cjs $W pg

# 4. CLI の結合試験（39 項目。新しい環境で 1 回だけ実行できる）
dotnet _development/tests/apikey-issuer/IntegrationTests/bin/Release/net10.0/IntegrationTests.dll $W pg \
  src/VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer/bin/Release/net10.0/apikey-issuer.dll

# 5. ツールで発行したキーを、本体の API と MCP が受け付けるか
node _development/tests/apikey-issuer/cli-key-works.cjs $W pg src/VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer/bin/Release/net10.0/apikey-issuer.dll

# 6. 後片付け（vv215- のコンテナとネットワークを削除）
bash _development/tests/apikey-issuer/down.sh
```

## 注意

- 試験用の環境にだけ実行します。利用者の作成・キーの発行・権限の付与を行うため、既存・本番の DB へ向けてはいけません
- SQL Server のコンテナには Full-Text Search が入っておらず、CodeDefiner が全文検索の設定でエラーを 1 件出しますが、それ以外の設定は完了し、この試験には影響しません
- `behavior.cjs`・`cli-key-works.cjs` は、`Administrator` の初期パスワードで入って最初のパスワード変更を行うため、どちらも新しい環境（`up.sh` の直後）で実行します。同じ環境ではどちらか一方だけです（`IntegrationTests` は管理者に触れないので、どちらとも同じ環境で実行できます）
- 出力・記録にキーの値は含めません（`behavior.cjs` は本文のキーを伏せます）
