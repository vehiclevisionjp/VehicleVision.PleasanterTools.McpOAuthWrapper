# API キーの一括発行ツール（管理者向け CLI）

API キーが未発行の利用者へ、管理者が一括して発行するコマンドラインツール `apikey-issuer` の手順です。**ラッパーのサービスとは別のプロセス**で、管理者が実行するときだけ DB を書き換えます。ラッパーの動作中のプロセスは、これまでどおり DB を読み取り専用のままにします（規約 7 の特例 2(a)。背景と評価は [利用ガイド](利用ガイド.md#api-キーの初回自動発行事実と評価) の方式 ⑦、方針は [アーキテクチャ方針](アーキテクチャ方針.md#規約-7-の特例) を参照）。

実機で確かめた結果は [検証記録](../_development/一括発行ツールの検証記録.md) です。実機は Pleasanter 1.5.10.0 と、SQL Server 2022・PostgreSQL 17・MySQL 8.0（Docker）で、Windows 上のツールから確認しました。Linux・macOS での実行、複数台の Pleasanter、本番の DB は未検証です。

## 何をするか

- 対象の利用者のうち、`Users.ApiKey` が**空（NULL または空文字）の人だけ**に、新しい API キーを書き込みます。すでにキーがある人には触れません（上書きしません）
- 書き込むのは `Users.ApiKey` の 1 列だけです。値は、本体と同じ形式（128 文字の小文字の 16 進）で、暗号用の乱数で作ります。画面・ログ・監査には出しません
- 既定は**予行**（ドライラン）で、DB を読むだけです。対象の件数と利用者 ID を出します。実行には `--execute` と、予行で見た件数の `--expect-count` が要ります
- 自動ではありません。新しい利用者には、管理者がもう一度実行します（ログインのたびに発行する場合は、ラッパーのログイン中の自動発行（特例 2(c)、[導入手順 第 20 節](導入手順.md#20-ログイン中の-api-キーの自動発行autoissueapikey388)）を使います）
- 発行の SQL・キーの生成・監査の書き方は、ラッパーのログイン中の自動発行と同じ部品（`src/VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance`）です（#388）

## 準備

.NET 10 SDK を用意し、リポジトリを取得してビルドします。ラッパーの配布物（ZIP）には含まれず、NuGet などでも公開していません。

```powershell
dotnet build src/VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer -c Release
# 実行ファイル: src/VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer/bin/Release/net10.0/apikey-issuer.dll（dotnet apikey-issuer.dll ...）
```

以下は `apikey-issuer` と書きます（`dotnet <dll のパス>` に読み替えます。または `dotnet run --project src/VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer -c Release -- issue ...`）。

### 1. 設定ファイル

対象を決める許可・拒否リストを、JSON のファイルに書きます。ラッパーの `General.json` と同じ形で、次の項目だけを読みます（ほかの項目は無視するので、同じファイルを指せます）。資格情報は書きません。

```json
{
  "TenantId": 1,
  "DatabaseTimeZoneId": "UTC",
  "ConnectionAccess": {
    "Allow": { "TenantIds": [], "DeptIds": [], "GroupIds": [], "UserIds": [] },
    "Deny":  { "TenantIds": [], "DeptIds": [], "GroupIds": [], "UserIds": [] },
    "MaxGroupDepth": 30,
    "MaxGroupCount": 10000
  }
}
```

| 項目 | 内容 |
| --- | --- |
| `TenantId` | 処理するテナント。`--tenant-id` が優先 |
| `DatabaseTimeZoneId` | DB の日時（利用期限の比較）のタイムゾーン。ラッパーの `General.json` と同じ値にする。既定は `UTC` |
| `ConnectionAccess.Allow` | 許可の一覧。4 つの一覧がすべて空なら全員が対象（未設定は全員を許可）。空でなければ、どれか 1 つに一致した人が対象 |
| `ConnectionAccess.Deny` | 拒否の一覧。1 つでも一致したら対象から外す。**拒否が許可に勝つ**。旧名 `AccessRules` は読まず、残っていると終了コード 2 で止まる（#317） |
| `TenantIds`・`DeptIds`・`GroupIds`・`UserIds` | テナント・組織（`Users.DeptId`）・グループ・利用者の ID。すべて 1 以上の整数（0 は「所属なし」のため一致させない） |
| `MaxGroupDepth`・`MaxGroupCount` | 入れ子のグループをたどる深さ（既定 30。本体の `GroupsDepthMax` の既定に合わせた）と、1 人あたりに展開するグループ数（既定 10000）の上限 |

**グループの扱い**: 子グループの所属者は、親グループの所属者でもあります。たとえば、許可に親グループ G1 を書くと、G1 の子や孫のグループに属する人（直接の所属、または所属する組織経由）も対象です。拒否に子グループを書くと、その子グループの人だけを外し、親グループにだけ属する人は外しません。

- 入れ子は、グループの親子関係の表（`GroupChildren`、`GroupId` が親・`ChildId` が子）と、直接の所属（`GroupMembers` の `ChildGroup = false` の行）から、親へ向けてツール自身が展開します。本体が展開して持つ行（`ChildGroup = true`）は使いません（本体はグループの CSV インポートではこの行を作らないため。[導入手順](導入手順.md) の許可・拒否リストの節）。無効なグループ（`Groups.Disabled`）は所属にも経路にもなりません
- 循環は訪問済みの集合で止めます。深さまたは件数が上限を超えて判定できない人は、安全側で**対象から外します**（予行の内訳の `groupLimitExceeded`）
- グループの規則がないときは、グループの表を読みません（読み取り用に権限も要りません）

**管理者の規則は一括発行では判定できません**: ラッパーの `General.json` の許可・拒否には、テナント管理者（`TenantManagers`）とグループの管理者（`GroupManagerIds`）の規則も書けます。このツールは「テナント管理者か」「管理するグループ」を DB から読まないため、判定に要る値が無く、判定できない利用者は安全側で**対象から外します**。許可・拒否のどちらの一覧に書いても、その規則が 1 つでもあれば、**テナント管理者・グループの管理者・どちらでもない利用者を問わず全員が外れ**（予行の内訳では `ruleDenied`）、対象は 0 人になります（試験で確認済み。実機は未検証）。許可が広がることはなく、発行すべき人が外れる側にだけ倒れます。

- 管理者の規則を書いた共用の設定ファイルを指すと、予行の対象が 0 人になります。このツール専用の設定ファイルを作り、管理者の規則を除いて、`UserIds`・`DeptIds`・`GroupIds`・`TenantIds` で書き直してください
- 管理者へ発行したい、または管理者だけを外したい場合は、該当する利用者の ID を `UserIds` に並べて指定します

### 2. 資格情報（読み取り用と書き込み用）

資格情報は、**コマンドライン引数にも設定ファイルにも書けません**。環境変数か標準入力で、実行のときだけ渡します。ラッパーのサービスの設定（`Rds.json`・`General.json`・サービスの環境変数）には入れません。

| 用途 | 環境変数 | 標準入力で渡すとき | 使うとき |
| --- | --- | --- | --- |
| 読み取り用の接続文字列 | `APIKEY_ISSUER_READ_CONNECTION_STRING` | `--read-connection-stdin`（1 行目） | 予行・実行（対象を決めるために読む） |
| 書き込み用の接続文字列 | `APIKEY_ISSUER_WRITE_CONNECTION_STRING` | `--write-connection-stdin`（1 行目） | **`--execute` のときだけ** |
| フィンガープリントの秘密（任意） | `APIKEY_ISSUER_HMAC_SECRET_HEX` | なし | 予行・実行（値の形は予行でも確かめ、使うのは `--execute` のとき）。指定すると、監査の `issued` に発行したキーの HMAC-SHA256（`keyFingerprint`）を残す。16 進で 32 文字以上。短い・16 進でない値は終了コード 2 で止まる |

- 標準入力で渡せるのは、どちらか一方です（両方は指定できません）
- 読み取り用を省くと、書き込み用を読み取りにも使い、警告を出します（非推奨。書き込み用は `Users` の 3 列の `SELECT` と `ApiKey` の `UPDATE` しか持たないため、通常は対象を読めずに失敗します）
- 接続文字列は、出力・例外・監査に出ません。例外は型名だけを出します
- DBMS は `--dbms SQLServer|PostgreSQL|MySQL`（または `APIKEY_ISSUER_DBMS`）で指定します。接続文字列の形はラッパーの `Rds.json`（`UserConnectionString`）と同じです。PostgreSQL は `Search Path='"Implem.Pleasanter"'` を、SQL Server は暗号化（`Encrypt`）を必須にします（`Strict` は維持。自己署名証明書の検証用環境では `TrustServerCertificate=True`）
- **書き込み用の資格情報は、実行する日のために作り、終わったら削除（または無効化）します。** 下の「権限の例」を参照

標準入力で渡す例です。

```powershell
# PowerShell。接続文字列を履歴に残さないよう、パスワードマネージャーなどから取り出して渡す
$env:APIKEY_ISSUER_READ_CONNECTION_STRING = '<読み取り用の接続文字列>'
$writeConnection | apikey-issuer issue --dbms PostgreSQL --config general.json --execute --expect-count 12 --audit-log audit.log --write-connection-stdin
Remove-Item Env:APIKEY_ISSUER_READ_CONNECTION_STRING
```

```bash
# bash
read -rs APIKEY_ISSUER_READ_CONNECTION_STRING && export APIKEY_ISSUER_READ_CONNECTION_STRING
apikey-issuer issue --dbms PostgreSQL --config general.json
unset APIKEY_ISSUER_READ_CONNECTION_STRING
```

## 実行の手順（予行 → 実行）

### 1. 予行

```text
apikey-issuer issue --dbms PostgreSQL --config general.json --tenant-id 1
```

読み取り用の資格情報だけで動き、何も書きません。出力の例です。

```text
[INFO] Dry run. No key is created and nothing is written to the database.
Tenant: 1 (PostgreSQL)
Users in tenant: 120
Excluded:
  hasApiKey: 95
  disabled: 4
  lockout: 0
  loginExpired: 2
  apiDisabled: 1
  ruleDenied: 6
  groupLimitExceeded: 0
Targets: 12
  user 301
  user 302
  ...
[OK] Dry run finished. To issue keys, run again with --execute --expect-count 12 --audit-log <file>.
```

- 除外の内訳は、判定の順（すでにキーがある → 無効 → ロックアウト → 利用期限切れ → API 禁止 → 許可・拒否リスト → グループの上限）で最初に当てはまったものを数えます
- 無効（`Disabled`）・ロックアウト（`Lockout`）・利用期限切れ（`LoginExpirationLimit`、または `LoginExpirationPeriod` と `LastLoginTime`）の人は、ラッパーが API を使わせない人と同じ判定で、対象から外します
- **API の利用を禁止している人**は、`Users.UserSettings` の JSON の `DisableApi` が true の人を外します（本体の `UserSettings.AllowApi` と同じ列）。読み取れない設定は、安全側で外します。テナント全体・サーバー全体（`User.json`）の API 禁止は読みません。その場合、キーは作られますが使えないだけです
- 対象の利用者 ID を確かめます。意図しない人が入っていれば、設定ファイルの許可・拒否を直して、予行をやり直します

### 2. 実行

書き込み用の資格情報を用意し、予行で見た件数を `--expect-count` に、監査ログのパスを `--audit-log` に指定します。

```text
apikey-issuer issue --dbms PostgreSQL --config general.json --tenant-id 1 --execute --expect-count 12 --audit-log audit.log
```

- 対象が `--expect-count` と違っていたら、何も書かずに終了コード 1 で終わります（予行から実行までの間に、利用者が増減した場合など）。予行からやり直します
- キーが空の行だけを、条件付きの UPDATE（`WHERE ApiKey IS NULL OR ApiKey = ''`）で 1 件ずつ更新します。同じ条件の再実行や、実行中に別の人がキーを作った場合も、その人は「すでにキーがある」として飛ばし、上書きしません。**繰り返しても安全**です
- 出力は、発行した人・飛ばした人・失敗した人の利用者 ID と件数です。**キーの値は出ません**。発行したキーは、利用者が自分で本体の画面（またはラッパーの接続）で使う、DB 上のキーです
- 1 件でも失敗したら、終了コード 1 です。失敗した人の ID と、例外の型名（監査ログ）を確認して、原因（権限・接続）を直し、再実行します（成功した人は飛ばされます）
- Ctrl+C は、実行中の 1 件を終えて止め（終了コード 130）、残りの件数を出します。もう一度押すとすぐ終了します
- 実行が終わったら、**書き込み用の資格情報を削除（または無効化）**し、環境変数・標準入力に使った値を残さないようにします

### 引数・環境変数・終了コード

| 引数 | 内容 |
| --- | --- |
| `--dbms <NAME>` | `SQLServer`・`PostgreSQL`・`MySQL`（環境変数 `APIKEY_ISSUER_DBMS`） |
| `--config <FILE>` | 設定ファイル（環境変数 `APIKEY_ISSUER_CONFIG`） |
| `--tenant-id <N>` | 処理するテナント（設定ファイルの `TenantId` より優先） |
| `--execute` | キーを書き込む。省略時は予行 |
| `--expect-count <N>` | `--execute` と一緒に、予行で見た対象の件数 |
| `--audit-log <FILE>` | 監査ログのファイル（追記）。`--execute` では必須 |
| `--read-connection-stdin`・`--write-connection-stdin` | 接続文字列を標準入力の 1 行目から読む |
| `--json` | 結果を 1 つの JSON（`command`・`ok`・`exitCode`・`errors`・`warnings` と、`mode`・`targetCount`・`targetUserIds`・`issued`・`skipped`・`failed` など）で標準出力へ出す |
| `--help`・`--version` | ヘルプ・バージョン |
| `completion <powershell\|bash\|zsh>` | シェル補完のスクリプトを標準出力へ出す |

引数は `--名前`・`-名前`・`/名前` のどれでも、値は `名前 値`・`名前=値`・`名前:値` のどれでも書けます（大文字と小文字は区別しません）。出力は ASCII だけで、結果は標準出力、進行・警告・エラーは標準エラーです。終了コードは 0（成功）、1（失敗。件数の不一致、1 件でも失敗、読み取りの失敗を含む）、2（使い方の誤り。何も実行していない）、130（中断）です。共通の定義は DesignReference の CLI の章に従います。

## 権限の例（`Users.ApiKey` の更新だけを許す）

次の 2 つの資格情報を、**読み取り用**と**書き込み用**で分けて用意します。いずれも、ラッパーのサービスの読み取り用（`UserConnectionString`）とは別にします。例のスキーマ・データベース名は、本体の既定（`Implem.Pleasanter`）です。実機（上の環境）で、この権限で動くこと、書き込み用が `Password` を読めず `ApiKey` 以外を更新できないことを確認しました。

- **読み取り用**: `Users` の `TenantId`・`UserId`・`DeptId`・`ApiKey`・`Disabled`・`Lockout`・`LoginExpirationLimit`・`LoginExpirationPeriod`・`LastLoginTime`・`UserSettings` の `SELECT`。グループの規則を使うときは、`Groups`（`GroupId`・`TenantId`・`Disabled`）、`GroupChildren`（`GroupId`・`ChildId`）、`GroupMembers`（`GroupId`・`DeptId`・`UserId`・`ChildGroup`）の `SELECT`。`ApiKey` は、空かどうかを SQL で判定するために要ります（値はツールに読み込みません）
- **書き込み用**: `Users` の `ApiKey` の `UPDATE` と、条件付き UPDATE の `WHERE` が読む `TenantId`・`UserId`・`ApiKey` の `SELECT`（`UPDATE` だけでは、3 つの DBMS とも更新に失敗します）。`Users` のほかの列・ほかの表の権限、`INSERT`・`DELETE` は与えません

### SQL Server

```sql
-- 読み取り用
CREATE LOGIN apikey_reader WITH PASSWORD = N'<強いパスワード>';
USE [Implem.Pleasanter];
CREATE USER apikey_reader FOR LOGIN apikey_reader;
GRANT SELECT ([TenantId], [UserId], [DeptId], [ApiKey], [Disabled], [Lockout], [LoginExpirationLimit], [LoginExpirationPeriod], [LastLoginTime], [UserSettings]) ON dbo.Users TO apikey_reader;
GRANT SELECT ([GroupId], [TenantId], [Disabled]) ON dbo.Groups TO apikey_reader;                    -- グループの規則を使うとき
GRANT SELECT ([GroupId], [ChildId]) ON dbo.GroupChildren TO apikey_reader;                          -- 同上
GRANT SELECT ([GroupId], [DeptId], [UserId], [ChildGroup]) ON dbo.GroupMembers TO apikey_reader;    -- 同上

-- 書き込み用（実行する日だけ）
CREATE LOGIN apikey_writer WITH PASSWORD = N'<強いパスワード>';
USE [Implem.Pleasanter];
CREATE USER apikey_writer FOR LOGIN apikey_writer;
GRANT SELECT ([TenantId], [UserId], [ApiKey]) ON dbo.Users TO apikey_writer;
GRANT UPDATE ([ApiKey]) ON dbo.Users TO apikey_writer;

-- 終わったら削除
USE [Implem.Pleasanter];
DROP USER apikey_writer;
DROP LOGIN apikey_writer;
```

### PostgreSQL

```sql
-- 読み取り用
CREATE ROLE apikey_reader LOGIN PASSWORD '<強いパスワード>';
GRANT CONNECT ON DATABASE "Implem.Pleasanter" TO apikey_reader;
GRANT USAGE ON SCHEMA "Implem.Pleasanter" TO apikey_reader;
GRANT SELECT ("TenantId", "UserId", "DeptId", "ApiKey", "Disabled", "Lockout", "LoginExpirationLimit", "LoginExpirationPeriod", "LastLoginTime", "UserSettings") ON "Implem.Pleasanter"."Users" TO apikey_reader;
GRANT SELECT ("GroupId", "TenantId", "Disabled") ON "Implem.Pleasanter"."Groups" TO apikey_reader;
GRANT SELECT ("GroupId", "ChildId") ON "Implem.Pleasanter"."GroupChildren" TO apikey_reader;
GRANT SELECT ("GroupId", "DeptId", "UserId", "ChildGroup") ON "Implem.Pleasanter"."GroupMembers" TO apikey_reader;

-- 書き込み用（実行する日だけ）
CREATE ROLE apikey_writer LOGIN PASSWORD '<強いパスワード>';
GRANT CONNECT ON DATABASE "Implem.Pleasanter" TO apikey_writer;
GRANT USAGE ON SCHEMA "Implem.Pleasanter" TO apikey_writer;
GRANT SELECT ("TenantId", "UserId", "ApiKey"), UPDATE ("ApiKey") ON "Implem.Pleasanter"."Users" TO apikey_writer;

-- 終わったら削除（本体の DB に接続して実行）
DROP OWNED BY apikey_writer;
DROP ROLE apikey_writer;
```

接続文字列には `Search Path='"Implem.Pleasanter"'` を付けます（ラッパーの `Rds.json` と同じ）。

### MySQL

```sql
-- 読み取り用
CREATE USER 'apikey_reader'@'%' IDENTIFIED BY '<強いパスワード>';
GRANT SELECT (TenantId, UserId, DeptId, ApiKey, Disabled, Lockout, LoginExpirationLimit, LoginExpirationPeriod, LastLoginTime, UserSettings) ON `Implem.Pleasanter`.Users TO 'apikey_reader'@'%';
GRANT SELECT (GroupId, TenantId, Disabled) ON `Implem.Pleasanter`.Groups TO 'apikey_reader'@'%';
GRANT SELECT (GroupId, ChildId) ON `Implem.Pleasanter`.GroupChildren TO 'apikey_reader'@'%';
GRANT SELECT (GroupId, DeptId, UserId, ChildGroup) ON `Implem.Pleasanter`.GroupMembers TO 'apikey_reader'@'%';

-- 書き込み用（実行する日だけ）
CREATE USER 'apikey_writer'@'%' IDENTIFIED BY '<強いパスワード>';
GRANT SELECT (TenantId, UserId, ApiKey), UPDATE (ApiKey) ON `Implem.Pleasanter`.Users TO 'apikey_writer'@'%';

-- 終わったら削除
DROP USER 'apikey_writer'@'%';
```

接続元のホスト（`'%'`）は、実行する端末のアドレスに絞ってください。いずれの DBMS も、データベース名・スキーマ名・ホストは自分の環境に置き換えます。マネージド DB（Azure・RDS など）での列権限の扱いは未検証です。

## 削除したキーの再発行と、拒否リストでの除外

- 本体の「API キーの削除」は、`ApiKey` を空にする更新です。**ツールは空のキーを見ると、次の実行で新しいキーを発行します**。利用者がキーを意図して削除した場合も、再実行すれば復活します（自動ではなく、管理者が実行したときだけ）
- 発行したくない人（キーを持たせない方針の人、削除した人）は、設定ファイルの `ConnectionAccess.Deny.UserIds`（または組織・グループ）に入れて、予行で対象から外れることを確認します
- 定期実行（タスクスケジューラ・cron）にすると、書き込み用の資格情報を置き続けることになり、一括発行の利点が減ります。実行する日だけ資格情報を作る運用を勧めます

## なりすましのリスク

`Users.ApiKey` を書き換えられる権限は、**列を `ApiKey` だけに絞っても、任意の利用者のキーを書き換えて、その利用者になりすませる**権限です（値を知っていれば、本体の API・MCP をその利用者として使えます）。そのため、次を前提にします。

- 書き込み用の資格情報は、実行する管理者だけが、実行する日だけ持つ。サービスの設定・常駐の環境変数・設定ファイルには置かない
- 実行する端末は、管理された端末に限る。接続文字列をシェルの履歴・スクリプト・チャットに残さない
- 監査ログを、実行のたびに保管し、意図しない実行がないか見る（次の節）
- ツールは、空のキーにしか書かず、キーの値を読まず、どこにも出しません。ただし、資格情報そのものは同じ権限を持つので、ツールの制約では守れません

## 監査ログの読み方

`--audit-log` のファイルに、1 行 1 件の JSON（ASCII）を**追記**します。標準出力にも、実行者・発行した人などを出します。**キーは記録しません**。ファイルを開けない・書けないときは、DB を更新せずに止まります（実行の前に開き、1 件ごとに書きます）。

共通の項目:

| 項目 | 内容 |
| --- | --- |
| `time` | 日時（UTC、ISO 8601） |
| `event` | 出来事（下の表） |
| `method` | 方式。常に `bulk-issue-tool` |
| `operator` | 実行者（OS のユーザー名。ASCII 以外は `?`） |

| `event` | 追加の項目 | 意味 |
| --- | --- | --- |
| `dry-run` | `dbms`・`tenantId`・`targetCount`・`targetUserIds` | 予行（`--audit-log` を指定したときだけ） |
| `run-start` | 上と `expectCount` | 実行の開始。対象の件数と利用者 ID |
| `issued` | `tenantId`・`userId`（`APIKEY_ISSUER_HMAC_SECRET_HEX` を指定したときは `keyFingerprint` も） | 発行した（成功した）利用者。`keyFingerprint` は発行したキーの HMAC-SHA256（16 進）で、キーそのものではない |
| `skipped` | `tenantId`・`userId`・`reason` | すでにキーがある（または行がない）ため飛ばした |
| `failed` | `tenantId`・`userId`・`errorType` | 失敗した。例外の型名だけ（文言は記録しません） |
| `aborted` | `reason`・`targetCount`・`expectCount` | 件数の不一致で、何も書かずに止めた |
| `run-end` | `issuedCount`・`skippedCount`・`failedCount`・`notProcessed`・`interrupted`・各 ID の一覧 | 実行の終わり |
| `failed-to-read` | `mode`・`tenantId`・`errorType` | DB の読み取りに失敗した |

```text
{"time":"2026-11-30T03:15:00Z","event":"run-start","method":"bulk-issue-tool","operator":"admin01","mode":"execute","dbms":"PostgreSQL","tenantId":1,"targetCount":2,"expectCount":2,"targetUserIds":[301,302]}
{"time":"2026-11-30T03:15:00Z","event":"issued","method":"bulk-issue-tool","operator":"admin01","tenantId":1,"userId":301}
{"time":"2026-11-30T03:15:00Z","event":"issued","method":"bulk-issue-tool","operator":"admin01","tenantId":1,"userId":302}
{"time":"2026-11-30T03:15:00Z","event":"run-end","method":"bulk-issue-tool","operator":"admin01","issuedCount":2,"skippedCount":0,"failedCount":0,"notProcessed":0,"interrupted":false,"issuedUserIds":[301,302],"skippedUserIds":[],"failedUserIds":[]}
```

- 「誰の（`userId`）・いつ（`time`）・誰が（`operator`）・どの方式で（`method`）」を、`issued` と `run-start` で追えます。本体の操作ログには、ツールが書いた記録は残りません
- `run-start` があって `run-end` がない場合は、途中で止まっています（強制終了・監査ファイルの書き込み失敗など）。`issued` の行までは書き込み済みで、残りは再実行で発行されます
- 監査ファイルには利用者 ID と実行者名が入ります。アクセス権を絞って保管します
- 手元のキーがツールの発行したものかは、同じ秘密で HMAC-SHA256 を計算して `keyFingerprint` と比べます。秘密は監査ファイルと別に保管します（ラッパーの自動発行の証左と同じ形式です）

## 本体の更新処理との違い

本体の「API キーの作成」は、`ApiKey` のほかに、更新日時・更新者・`Statuses`（`UsersUpdated`）を更新します。ツールは**規約（`ApiKey` 列だけを更新する資格情報）を優先して、`ApiKey` だけを更新します**。実機の比較（[検証記録](../_development/一括発行ツールの検証記録.md)）の結果は次のとおりです。

| 項目 | 本体の `createapikey` | ツール |
| --- | --- | --- |
| `ApiKey` | 更新 | 更新 |
| `UpdatedTime`・`Updator` | 更新（更新者は本人） | **変わらない** |
| `Ver`・履歴（`Users_history`）・`Comments` | 変わらない | 変わらない |
| `Statuses`（`UsersUpdated`） | 更新 | **変わらない** |

- 本体の画面で見える「更新日時」は、ツールが発行しても変わりません。発行の記録は、監査ログで確認します
- 本体の API・MCP の認証は、毎回 `Users` を `ApiKey` で引くため、書き込んだ直後から使えます。単一のインスタンス・既定の設定では、再起動も待ち時間も不要でした。複数台、`OutputCache.json`・Redis を有効にした構成は未検証です
- `UpdatedTime`・`Updator` も更新したい場合は、書き込み用の `UPDATE` 権限をその 2 列にも広げることになります（規約の「`ApiKey` 列の更新だけ」から外れるため、別途の判断が必要です）

## 今後

NuGet での公開（`dotnet tool`）と Trusted Publishing は、将来の計画です。公開するときは、ライセンス表示・NOTICE・ThirdPartyNotices を整えます。

## 未検証

[検証記録](../_development/一括発行ツールの検証記録.md)の「未検証」を参照してください。
