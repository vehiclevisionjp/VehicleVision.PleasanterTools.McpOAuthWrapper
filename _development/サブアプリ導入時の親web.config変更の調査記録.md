# サブアプリ導入時の親 web.config 変更の調査記録（#268）

ラッパーを IIS のサブアプリ（App Service の仮想アプリケーション）に置くときに、親（Pleasanter）の `web.config` の手直しを減らせるかを調べた記録です。実環境への適用と、Pleasanter 本体への投稿はしていません。

## 確認した環境

- 2026-12-24、GitHub ホストの Windows ランナー（Windows Server 2025）の IIS。ASP.NET Core Module V2、Hosting Bundle 10.0.16。
- 親は、最小の ASP.NET Core（.NET 10）の模擬アプリ。`web.config` は、`location` で囲まずに `handlers` へ `aspNetCore` を定義する形（下の「原因」の配布形）と、囲む形の 2 通りを手で書きました。**Pleasanter 本体は置いていません。**
- 子は、ラッパーの `dotnet publish` の出力（`web.config` は SDK の既定で `<location path="." inheritInChildApplications="false">` の中）を `/wrapper` に配置し、`health/live` で判定しました。
- App Service では、この記録の子側の方法を確認していません。App Service の実測（2026-12-02）は [AzureAppServiceのD構成検証記録.md](AzureAppServiceのD構成検証記録.md) にあります。

## 原因

- Pleasanter の [web.config（参照日 2026-12-24、`9cac03b`）](https://github.com/Implem/Implem.Pleasanter/blob/9cac03b72e096d4a15a73ba513e8a8c75ca2063f/Implem.Pleasanter/web.config)は、`<system.webServer>` を `location` で囲まずに持っています。発行時に .NET SDK は、この中へ `aspNetCore` のハンドラーと要素を足すため、発行物でも囲まれません。
- 親の `handlers` はサブアプリへ継承されるため、子も `aspNetCore` を足すと重複し、子の全要求が `500.19` になります（`Cannot add duplicate collection entry of type 'add' with unique key attribute 'name' set to 'aspNetCore'`）。親は動き続けます。

## `500.34`・`500.35` は別の制約

`500.19` は構成の継承の問題です。解消すると、次の制約が現れます。どちらも ASP.NET Core Module の、**1 つのワーカー プロセス（アプリケーション プール）に載せられるアプリの組み合わせ**の制約で、ラッパーや Pleasanter のコントローラー・ルーティングの実装では変わりません。

| エラー | 条件（同じアプリケーション プール） |
| --- | --- |
| `500.34` | インプロセスとアウトプロセスの混在 |
| `500.35` | インプロセスのアプリが 2 つ |

`500.35` は**後から起動した側**に出ます。サブアプリが先に起動すると、親（Pleasanter）のほうが `500.35` になることを確認しました。

出典: [Troubleshoot ASP.NET Core on Azure App Service and IIS](https://learn.microsoft.com/aspnet/core/test/troubleshoot-azure-iis?view=aspnetcore-10.0#app-startup-errors)（参照日 2026-12-24）。

## 実測

「別プール」は、子を親と別のアプリケーション プールに置いた場合です。

| 親の `handlers` | 親 | 子 | 子の `web.config` の手直し | 同じプール | 別プール |
| --- | --- | --- | --- | --- | --- |
| 囲みなし | in | in | なし | `500.19` | `500.19` |
| 囲みなし | in | in | `<remove name="aspNetCore" />`・`<clear />`・名前を変える・`handlers` を消す | `500.35` | **200** |
| 囲みなし | in | out | 上と同じ | `500.34` | **200** |
| 囲みなし | out | out | `<remove name="aspNetCore" />`・`handlers` を消す | **200** | **200** |
| 囲みなし | out | out | なし | `500.19` | `500.19` |
| 囲みあり | in | in | なし | `500.35` | **200** |
| 囲みあり | in | out | なし | `500.34` | **200** |
| 囲みあり | out | out | なし | **200** | **200** |
| 囲みあり | out | out | `<remove name="aspNetCore" />` | **200** | 未実施 |
| 囲みあり | in | in | `<remove name="aspNetCore" />` | 未実施 | **200** |

`in` はインプロセス、`out` はアウトプロセスです。**子側の手直しで、親の `handlers` を変えずに `500.19` は解消できます。** ただし、同じプールでは、親のホスティング モデルをアウトプロセスにする必要が残ります。

## 対応の選択肢

### 1. 別のアプリケーション プール（IIS で最小）

プールを分けられる IIS では、子側で `500.19` を解消すれば、親は変えずに済みます。子の `web.config` の `<handlers>` を次のようにします（親に `aspNetCore` がなくても動きます）。

```xml
<handlers>
  <remove name="aspNetCore" />
  <add name="aspNetCore" path="*" verb="*" modules="AspNetCoreModuleV2" resourceType="Unspecified" />
</handlers>
```

ラッパーの更新のたびに `web.config` は置き換わるため、配布物へ含めるかは別に検討します（未実施）。

### 2. 親の `web.config` を `location` で囲む（本体の配布の改善）

.NET SDK の既定と同じ形です。Pleasanter のソースの `web.config` の `<system.webServer>` を囲むと、SDK は囲みの中へ `aspNetCore` を足します（.NET SDK 11.0.101 の `dotnet publish` で、.NET 10 の模擬アプリを使って確認）。

```xml
<configuration>
  <location path="." inheritInChildApplications="false">
    <system.webServer>
      <!-- 既存の内容 -->
    </system.webServer>
  </location>
</configuration>
```

**互換性の注意**: この形では、同じアプリの**下位のパスに `location` を置くと、`handlers` が引き継がれず 404.0（Win32=2）になります**（[#383](https://github.com/vehiclevisionjp/VehicleVision.PleasanterTools.McpOAuthWrapper/issues/383) で、ラッパーを使って実測。`applicationHost.config` と `web.config` のどちらでも同じ）。Pleasanter で下位のパスごとの IIS の設定をしている利用者には影響します。

### 3. アウトプロセスの発行（App Service のようにプールを分けられない場合）

`dotnet publish -p:AspNetCoreHostingModel=OutOfProcess`（または発行プロファイルの `<AspNetCoreHostingModel>OutOfProcess</AspNetCoreHostingModel>`）で、`web.config` の `hostingModel` が `OutOfProcess` になります（模擬アプリで確認）。

- 親と子の**両方**をアウトプロセスにします。通常版すべての既定を変えるのではなく、選べる発行プロファイル・配布物にする案です。
- Kestrel への中継が 1 段増え、性能と、IIS のインプロセスに依存する機能（IIS の認証の受け渡しなど）に差が出ます。**Pleasanter への影響は未確認です。** 出典: [ASP.NET Core Module (ANCM) for IIS](https://learn.microsoft.com/aspnet/core/host-and-deploy/aspnet-core-module?view=aspnetcore-10.0)。
- 発行し直さず、`web.config` の `hostingModel` を書き換えても切り替わります。

### 4. 前段で別のアプリへ振り分ける（比較）

URL Rewrite + ARR、Application Gateway などで、`/wrapper/*` を別のサイト・別の App Service へ振り分けます。

| | サブアプリ | 前段で振り分け |
| --- | --- | --- |
| 親の `handlers` の継承（`500.19`） | 対応が要る | **起きない** |
| `500.34`・`500.35` | 同じプールでは対応が要る | **起きない** |
| 親の `web.config` の変更 | 上の 1〜3 | **不要**（前段の設定は要る） |
| ルートの `/.well-known/` | 親のもの | 前段で振り分けられる |
| 追加で要るもの | なし | 前段の構成（プロキシ、信頼するプロキシの指定、SSE のバッファーなし） |

ランナーの IIS では、前段の別サイト（ARR）からの振り分けを `iis-tests` で確認しています。実際の Pleasanter を後ろに置く構成は未確認です。

## 匿名化した最小の再現手順

環境固有の名前は使っていません。

1. Windows の IIS に .NET 10 の Hosting Bundle を入れる。
2. 親: `dotnet new web -o parent` の発行物をサイトのルートに置き、`web.config` を次の形にする。

   ```xml
   <configuration>
     <system.webServer>
       <handlers>
         <add name="aspNetCore" path="*" verb="*" modules="AspNetCoreModuleV2" resourceType="Unspecified" />
       </handlers>
       <aspNetCore processPath="dotnet" arguments=".\parent.dll" hostingModel="inprocess" />
     </system.webServer>
   </configuration>
   ```

3. 子: 別の `dotnet new web` の発行物（`web.config` はそのまま）を、別のアプリケーション プールのサブアプリ `/child` にする。
4. `/` は 200、`/child/` は `500.19` になる。
5. 親を `<location path="." inheritInChildApplications="false">` で囲むと、`/child/` が 200 になる。
6. 子のプールを親と同じにすると、後から起動した側が `500.35` になる。

## Pleasanter 本体への改善依頼案（下書き。未投稿）

> **件名**: IIS・Azure App Service のサブアプリを追加できるように、配布する web.config の継承を止めてほしい
>
> **対象**: Pleasanter 1.5.10.0 の配布物（Windows App Service で確認）。ソースは `9cac03b`（1.5.11.1）の `Implem.Pleasanter/web.config` で同じ形であることを確認。
>
> **現象**: Pleasanter の下に ASP.NET Core のサブアプリ（仮想アプリケーション）を置くと、サブアプリが 500.19（`aspNetCore` ハンドラーの重複）で起動しません。発行された web.config の `<system.webServer>` が `<location path="." inheritInChildApplications="false">` の中にないため、ハンドラーが継承されます。
>
> **再現**: 上の「匿名化した最小の再現手順」。
>
> **期待する配布結果**: ソースの web.config の `<system.webServer>` を `location` で囲む（.NET SDK の既定と同じ）。利用者が更新のたびに親の web.config を書き換えなくて済みます。
>
> **互換性の注意**: 囲むと、Pleasanter の下位のパスに `location` を置いている環境で、ハンドラーが引き継がれなくなる可能性があります（当方の別のアプリで 404.0 を実測）。リリースノートでの案内が必要と考えます。
>
> **あわせての相談**: アプリケーション プールを分けられない App Service では、500.34・500.35 の制約も残ります。アウトプロセスで発行する配布物か発行プロファイルを選べると助かります。通常版の既定を変える依頼ではありません。
>
> **一次情報**: [Sub-application includes a handlers section](https://learn.microsoft.com/aspnet/core/host-and-deploy/azure-iis-errors-reference?view=aspnetcore-10.0#sub-application-includes-a-%3Chandlers%3E-section)、[App startup errors](https://learn.microsoft.com/aspnet/core/test/troubleshoot-azure-iis?view=aspnetcore-10.0#app-startup-errors)

## 未確認

- Azure App Service での子側の手直し、別のアプリケーション プールの可否。
- 実際の Pleasanter を親にした IIS での確認。
- アウトプロセスの性能と、Pleasanter の機能への影響。
