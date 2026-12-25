# IIS への配置（#372 段階3b。#230 のうち、ランナーで通せる範囲）の CI 試験。GitHub がホストする使い捨ての Windows ランナーでだけ動く。
# 通す内容: IIS の有効化 → Hosting Bundle・URL Rewrite・ARR のインストール（Microsoft の公式 URL から取得し、SHA-256 を固定して検証してから実行）
#   → ラッパーを発行して、IIS のサブアプリケーション（/wrapper）へ配置 → health と discovery（Issuer のサブパス）→ IIS の Windows 認証
#   → 別のサイトで URL Rewrite + ARR により、/wrapper/* をラッパー（IIS のサブアプリ）へ、/mcp などを簡易バックエンド（node）へ振り分け
#   → 転送ヘッダーと、SSE が途中でバッファーされないことの確認。Pleasanter は立てない（Users の DB は、ランナーの PostgreSQL に読み取り専用の資格情報で用意する）。
# 使い方: pwsh _development/tests/iis/ci.ps1 [-ResultsFile <path>] [-CleanupOnly]
#   結果は ResultsFile に「PASS|名前」「FAIL|名前」の行で残す（件数の確認は workflow が行う）。
# この PC などの手元では実行しない（IIS の有効化・MSI の実行・ローカル利用者の作成をするため、ランナー以外では起動を拒否する）。
param([string]$ResultsFile = (Join-Path $env:RUNNER_TEMP 'iis-results.txt'), [switch]$CleanupOnly)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or -not $IsWindows) {
    throw 'このスクリプトは GitHub ホストの Windows ランナーでだけ実行できます（IIS の有効化・MSI の実行・ローカル利用者の作成をするため）。'
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$work = Join-Path $env:RUNNER_TEMP 'iis-tests'
$appcmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
$sitePort = 18080
$frontPort = 18081
$backendPort = 18090
$siteName = 'vvsite'
$frontName = 'vvfront'
$parentPool = 'vvparent'
$wrapperPool = 'vvwrapper'
$frontPool = 'vvfront'
$dbName = 'iistest'
$dbPort = 5432
$userPrefix = 'vvis'
$computer = $env:COMPUTERNAME
$backend = $null
$postgresService = $null

# 外部から取得する物。Microsoft の公式の URL（参照日 2026-12-18）と、取得物の SHA-256。
# ハッシュは、その日に取得したファイルから計算した値（人の目での一次情報との照合は別途）。Hosting Bundle は、Microsoft の releases.json の SHA-512 とも一致した。
# 版を上げるときは、URL とハッシュを一緒に更新する（不一致なら失敗する）。
$downloads = @{
    HostingBundle = @{ Url = 'https://builds.dotnet.microsoft.com/dotnet/aspnetcore/Runtime/10.0.16/dotnet-hosting-10.0.16-win.exe'; Sha256 = '8C58EE3191A2772E2BCD56784C02F95C1166E029D483A727A4CE8E76CDC4DBF4' }
    UrlRewrite = @{ Url = 'https://download.microsoft.com/download/1/2/8/128E2E22-C1B9-44A4-BE2A-5859ED1D4592/rewrite_amd64_en-US.msi'; Sha256 = '37342FF2F585F263F34F48E9DE59EB1051D61015A8E967DBDE4075716230A32A' }
    Arr = @{ Url = 'https://download.microsoft.com/download/E/9/8/E9849D6A-020E-47E4-9FD0-A023E99B54EB/requestRouter_amd64.msi'; Sha256 = 'FB61FDB7101795A34D5129CB37EEE43AB675C7ED76BA3A3B23B039D8C90C2A4B' }
}

function New-Phrase { 'Aa1!' + (-join ((48..57) + (65..90) + (97..122) | Get-Random -Count 24 | ForEach-Object { [char]$_ })) }

function Remove-TestUsers {
    Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "$userPrefix-*" } | ForEach-Object {
        Remove-LocalUser -Name $_.Name -ErrorAction Continue
    }
}

function Remove-IisTestObjects {
    if (-not (Test-Path $appcmd)) { return }
    foreach ($name in $siteName, $frontName) { & $appcmd delete site $name 2>&1 | Out-Null }
    foreach ($name in $parentPool, $wrapperPool, $frontPool) { & $appcmd delete apppool $name 2>&1 | Out-Null }
}

if ($CleanupOnly) {
    Remove-TestUsers
    Remove-IisTestObjects
    # 削除対象が無いときの appcmd の終了コードを、ステップの終了コードにしない。
    exit 0
}

New-Item -ItemType Directory -Path $work -Force | Out-Null
Set-Content -LiteralPath $ResultsFile -Value @() -Encoding utf8NoBOM
function Check([string]$name, [bool]$ok, [string]$detail = '') {
    $line = if ($ok) { 'PASS' } else { 'FAIL' }
    Add-Content -LiteralPath $ResultsFile -Value "$line|$name" -Encoding utf8NoBOM
    Write-Host "$line  $name$(if (-not $ok -and $detail) { "  ($detail)" })"
}

# 利用者ごとの資格情報。値はマスクし、変数と環境変数だけに置く。
$suffix = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$accounts = @{}
$roleCode = @{ ok = 'ok'; unregistered = 'un' }
foreach ($role in 'ok', 'unregistered') {
    $phrase = New-Phrase
    Write-Host "::add-mask::$phrase"
    $accounts[$role] = [pscustomobject]@{ Name = "$userPrefix-$($roleCode[$role])-$suffix"; Phrase = $phrase; ApiKey = [Guid]::NewGuid().ToString('N') }
}
$readerPhrase = New-Phrase
Write-Host "::add-mask::$readerPhrase"

function Invoke-Native([string]$exe, [string[]]$arguments, [int[]]$okCodes = @(0)) {
    & $exe @arguments
    if ($okCodes -notcontains $LASTEXITCODE) { throw "$([IO.Path]::GetFileName($exe)) が失敗しました（終了コード $LASTEXITCODE）。" }
}

function Invoke-Appcmd([string[]]$arguments) {
    $output = & $appcmd @arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "appcmd が失敗しました（$($arguments[0]) $($arguments[1])、終了コード $LASTEXITCODE）。$($output | Out-String)" }
}

# 取得して SHA-256 を検証する。不一致なら削除して失敗する（検証前のファイルは実行しない）。
function Save-Verified($item) {
    $path = Join-Path $work ([IO.Path]::GetFileName($item.Url))
    Invoke-WebRequest -Uri $item.Url -OutFile $path -MaximumRedirection 5
    $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    if ($actual -ne $item.Sha256) {
        Remove-Item -LiteralPath $path -Force
        throw "取得物の SHA-256 が固定値と一致しません（$([IO.Path]::GetFileName($item.Url))）。"
    }
    Write-Host "検証済み: $([IO.Path]::GetFileName($item.Url)) SHA-256=$actual"
    $path
}

function Install-Msi($item) {
    $path = Save-Verified $item
    $log = Join-Path $work "$([IO.Path]::GetFileNameWithoutExtension($path)).log"
    # 1618 は別のインストールが実行中（ランナーの初期化と重なることがある）。待って 3 回まで再試行する。
    foreach ($attempt in 1..3) {
        $process = Start-Process msiexec.exe -ArgumentList @('/i', "`"$path`"", '/qn', '/norestart', '/l*v', "`"$log`"") -Wait -PassThru
        if ($process.ExitCode -ne 1618) { break }
        Write-Host "別のインストールが実行中です（$attempt 回目）。30 秒待ちます。"
        Start-Sleep -Seconds 30
    }
    if ($process.ExitCode -notin 0, 1641, 3010) {
        Get-Content -LiteralPath $log -Tail 40 | ForEach-Object { Write-Host $_ }
        throw "MSI のインストールに失敗しました（$([IO.Path]::GetFileName($path))、終了コード $($process.ExitCode)）。"
    }
}

function Test-AncmRegistered {
    ((& $appcmd list config -section:system.webServer/globalModules 2>&1) | Out-String) -match 'AspNetCoreModuleV2'
}

function Wait-Url([string]$url, [int]$seconds = 180) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        try {
            if ((Invoke-WebRequest $url -UseBasicParsing -TimeoutSec 10 -SkipHttpErrorCheck -MaximumRedirection 0).StatusCode -eq 200) { return $true }
        } catch { }
        Start-Sleep -Seconds 2
    }
    $false
}

function Get-Http([string]$url, [string]$method = 'GET', $body = $null) {
    $parameters = @{ Uri = $url; Method = $method; SkipHttpErrorCheck = $true; MaximumRedirection = 0; UseBasicParsing = $true; TimeoutSec = 30 }
    if ($null -ne $body) { $parameters.Body = $body }
    Invoke-WebRequest @parameters
}

function Get-HeaderText($response, [string]$name) {
    if ($response.Headers.ContainsKey($name)) { @($response.Headers[$name]) -join ',' } else { '' }
}

function Invoke-Psql([string]$database, [string]$sql) {
    $env:PGPASSWORD = 'root'
    try {
        $sql | & $script:psql -q -h 127.0.0.1 -p $dbPort -U postgres -d $database -v ON_ERROR_STOP=1 -f - | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'psql が失敗しました。' }
    } finally {
        Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
    }
}

# 設定ファイル（General.json）を書いて、ラッパーのアプリケーション プールをリサイクルする（起動時に設定を読むため）。
function Set-WrapperConfig([string]$issuer, [string[]]$trustedProxies) {
    $general = [ordered]@{
        Enabled = $true; Issuer = $issuer; AllowDevelopmentHttp = $true; AllowIssuerSubPath = $true
        StateStore = 'Sqlite'; StateDirectory = $script:stateDir
        LoginModes = @('Windows'); Windows = @{ Provider = 'Auto' }
        PleasanterUrl = "http://127.0.0.1:$backendPort/"
        Clients = @(@{ ClientId = 'test-client'; DisplayName = 'CI'; RedirectUris = @('http://127.0.0.1:9/cb') })
    }
    if ($trustedProxies.Count -gt 0) { $general.TrustedProxyAddresses = $trustedProxies }
    $general | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $script:appDir 'App_Data/Parameters/General.json') -Encoding utf8NoBOM
}

function Restart-Wrapper([string]$healthUrl) {
    Invoke-Appcmd @('recycle', 'apppool', $wrapperPool)
    if (-not (Wait-Url $healthUrl)) { throw 'ラッパーが IIS 上で起動しませんでした。' }
}

# 失敗の調査のため、IIS・ASP.NET Core モジュールのイベントを出す。資格情報・API キー・接続文字列を含み得る行は、行ごと除く。
function Show-IisDiagnostics {
    $secrets = @($accounts.Values.Phrase) + @($accounts.Values.ApiKey) + @($readerPhrase) | ForEach-Object { [regex]::Escape($_) }
    $secretLine = (@('Password', 'PWD=', 'ApiKey', 'ConnectionString', 'Authorization', 'Cookie') + $secrets) -join '|'
    Write-Host '::group::IIS のイベント（秘密を含み得る行は除外）'
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $script:startedAt } -ErrorAction Stop |
            Where-Object { $_.ProviderName -match 'IIS|ASP\.NET|\.NET Runtime|Application Error|WAS|W3SVC' } | Select-Object -First 15 | ForEach-Object {
                Write-Host "[$($_.ProviderName) $($_.Id)]"
                ($_.Message -split "`r?`n") | Where-Object { $_ -notmatch $secretLine } | Select-Object -First 12 | ForEach-Object { Write-Host "  $_" }
            }
    } catch { Write-Host 'イベントを取得できませんでした。' }
    Write-Host '::endgroup::'
    Write-Host '::group::アプリの標準出力（秘密を含み得る行は除外）'
    try {
        foreach ($file in Get-ChildItem -Path "$($script:stdoutPrefix)*" -ErrorAction Stop) {
            # EF の SQL（info の Microsoft.EntityFrameworkCore）のブロックは除き、それ以外の info・warn・fail を出す。
            $skip = $false
            Get-Content -LiteralPath $file.FullName | ForEach-Object {
                if ($_ -match '^\s*(info|warn|fail|crit|dbug|trce): (\S+)\[') { $skip = $Matches[2] -like 'Microsoft.EntityFrameworkCore*' }
                if (-not $skip -and $_ -notmatch $secretLine) { "  $_" }
            } | Select-Object -Last 80 | ForEach-Object { Write-Host $_ }
        }
    } catch { Write-Host '標準出力を取得できませんでした。' }
    Write-Host '::endgroup::'
    # IIS の要求ログ。404 などの原因（サブステータス・Win32 ステータス）を見る。クエリ文字列（票を含む）・Cookie・利用者名は出さない。
    Write-Host '::group::IIS の要求ログ（メソッド・パス・ステータス・サブステータス・Win32）'
    try {
        # HTTP.sys のログは一定時間ごとにしか書き出されないので、先に書き出させる。
        & netsh.exe http flush logbuffer | Out-Null
        Start-Sleep -Seconds 2
        foreach ($file in Get-ChildItem -Path 'C:\inetpub\logs\LogFiles\W3SVC*\*.log' -ErrorAction Stop) {
            $fields = @()
            foreach ($line in Get-Content -LiteralPath $file.FullName) {
                if ($line -like '#Fields:*') { $fields = $line.Substring(9).Trim() -split ' '; continue }
                if ($line.StartsWith('#') -or $fields.Count -eq 0) { continue }
                $values = $line -split ' '
                $row = @{}
                for ($i = 0; $i -lt [Math]::Min($fields.Count, $values.Count); $i++) { $row[$fields[$i]] = $values[$i] }
                Write-Host "$($row['time']) $($row['s-port']) $($row['cs-method']) $($row['cs-uri-stem']) $($row['sc-status']).$($row['sc-substatus']) win32=$($row['sc-win32-status'])"
            }
        }
    } catch { Write-Host "要求ログを取得できませんでした（$($_.Exception.GetType().Name)）。"; Get-ChildItem -Path 'C:\inetpub\logs' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 10 | ForEach-Object { Write-Host $_.FullName } }
    Write-Host '::endgroup::'
}

# 運転役（windows-login/drive.ps1）で、指定した利用者として Windows ログインを通した結果を得る。
function Invoke-Login([string]$role, [string]$phrase = $null) {
    $env:WINLOGIN_USER = "$computer\$($accounts[$role].Name)"
    $env:WINLOGIN_PASSWORD = if ($phrase) { $phrase } else { $accounts[$role].Phrase }
    try {
        & (Join-Path $repoRoot '_development/tests/windows-login/drive.ps1') -Mode user -Base "http://localhost:$sitePort" -PathBase '/wrapper' -PassThru -Language en
    } finally {
        Remove-Item Env:WINLOGIN_USER, Env:WINLOGIN_PASSWORD -ErrorAction SilentlyContinue
    }
}

# SSE を読み、各チャンクが届いた時刻（秒）とイベント数を返す。
function Measure-Sse([string]$url) {
    $client = [System.Net.Http.HttpClient]::new()
    $client.Timeout = [TimeSpan]::FromSeconds(40)
    try {
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        $response = $client.GetAsync($url, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        $buffer = New-Object byte[] 4096
        $times = [System.Collections.Generic.List[double]]::new()
        $text = ''
        while (($read = $stream.ReadAsync($buffer, 0, $buffer.Length).GetAwaiter().GetResult()) -gt 0) {
            $times.Add($clock.Elapsed.TotalSeconds)
            $text += [Text.Encoding]::UTF8.GetString($buffer, 0, $read)
        }
        [pscustomobject]@{ Status = [int]$response.StatusCode; Times = $times; Events = ([regex]::Matches($text, 'data: event-')).Count }
    } finally {
        $client.Dispose()
    }
}

$script:startedAt = Get-Date
try {
    # --- ローカル利用者（ランナー上の使い捨て）---
    foreach ($account in $accounts.Values) {
        New-LocalUser -Name $account.Name -Password (ConvertTo-SecureString $account.Phrase -AsPlainText -Force) `
            -PasswordNeverExpires -AccountNeverExpires -Description 'CI iis test (temporary)' | Out-Null
        Add-LocalGroupMember -Group 'Users' -Member $account.Name
    }

    # --- IIS の有効化（Windows 認証を含む）---
    Write-Host '== IIS を有効にする =='
    Invoke-Native dism.exe @('/online', '/enable-feature', '/featurename:IIS-WebServerRole', '/featurename:IIS-WebServer', '/featurename:IIS-WindowsAuthentication',
        '/featurename:IIS-ManagementConsole', '/featurename:IIS-HttpLogging', '/all', '/norestart', '/quiet') @(0, 3010)
    Start-Service -Name W3SVC
    if (-not (Test-Path $appcmd)) { throw 'appcmd.exe がありません（IIS が有効になっていません）。' }

    # --- Hosting Bundle（IIS の有効化の後に入れる。ASP.NET Core モジュールが IIS に登録されるため）---
    if (-not (Test-AncmRegistered)) {
        Write-Host '== Hosting Bundle をインストールする =='
        $bundle = Save-Verified $downloads.HostingBundle
        Invoke-Native $bundle @('/install', '/quiet', '/norestart') @(0, 1638, 3010)
        Invoke-Native iisreset.exe @('/restart')
        if (-not (Test-AncmRegistered)) {
            Invoke-Native $bundle @('/repair', '/quiet', '/norestart') @(0, 3010)
            Invoke-Native iisreset.exe @('/restart')
        }
    }
    Check 'ASP.NET Core モジュール（V2）が IIS に登録されている' (Test-AncmRegistered)

    # --- Users の DB（ランナーの PostgreSQL。停止・無効の既定を、この job の間だけ起動する）---
    $postgresService = Get-Service 'postgresql*' | Select-Object -First 1
    if (-not $postgresService) { throw 'ランナーに PostgreSQL がありません。' }
    Set-Service -Name $postgresService.Name -StartupType Manual
    Start-Service -Name $postgresService.Name
    $psqlDir = if ($env:PGBIN) { $env:PGBIN } else { (Get-ChildItem 'C:\Program Files\PostgreSQL\*\bin\psql.exe' | Select-Object -First 1).DirectoryName }
    $script:psql = Join-Path $psqlDir 'psql.exe'
    for ($i = 0; $i -lt 30; $i++) {
        & (Join-Path $psqlDir 'pg_isready.exe') -h 127.0.0.1 -p $dbPort | Out-Null
        if ($LASTEXITCODE -eq 0) { break }
        Start-Sleep -Seconds 1
    }
    Invoke-Psql 'postgres' "DROP DATABASE IF EXISTS $dbName; CREATE DATABASE $dbName; DROP ROLE IF EXISTS mcp_reader; CREATE ROLE mcp_reader LOGIN PASSWORD '$readerPhrase';"
    $columns = '"TenantId","UserId","LoginId","ApiKey","Disabled","Lockout","LoginExpirationLimit","LoginExpirationPeriod","LastLoginTime"'
    $readColumns = "$columns,`"UserSettings`""
    $okAccount = $accounts['ok']
    Invoke-Psql $dbName @"
CREATE SCHEMA "Implem.Pleasanter";
CREATE TABLE "Implem.Pleasanter"."Users" ("TenantId" int NOT NULL, "UserId" int NOT NULL, "LoginId" varchar(256) NOT NULL, "ApiKey" varchar(256) NULL,
  "Disabled" boolean NOT NULL, "Lockout" boolean NOT NULL, "LoginExpirationLimit" timestamp NULL, "LoginExpirationPeriod" int NOT NULL, "LastLoginTime" timestamp NULL,
  "UserSettings" text NULL);
CREATE TABLE "Implem.Pleasanter"."Tenants" ("TenantId" int NOT NULL, "ContractSettings" text NULL);
INSERT INTO "Implem.Pleasanter"."Tenants" VALUES (1, NULL);
GRANT SELECT ("TenantId", "ContractSettings") ON "Implem.Pleasanter"."Tenants" TO mcp_reader;
INSERT INTO "Implem.Pleasanter"."Users" ($columns) VALUES (1, 101, '$computer\$($okAccount.Name)', '$($okAccount.ApiKey)', false, false, NULL, 30, NULL);
GRANT USAGE ON SCHEMA "Implem.Pleasanter" TO mcp_reader;
GRANT SELECT ($readColumns) ON "Implem.Pleasanter"."Users" TO mcp_reader;
"@

    # --- ラッパーの発行と配置（IIS のサブアプリケーション /wrapper）---
    $siteRoot = Join-Path $work 'site'
    $script:appDir = Join-Path $siteRoot 'wrapper'
    $script:stateDir = Join-Path $work 'state'
    $frontDir = Join-Path $work 'front'
    New-Item -ItemType Directory -Path $siteRoot, $script:stateDir, $frontDir -Force | Out-Null
    dotnet publish (Join-Path $repoRoot 'src/VehicleVision.PleasanterTools.McpOAuthWrapper/VehicleVision.PleasanterTools.McpOAuthWrapper.csproj') `
        -c Release -o $script:appDir --no-restore --nologo -v quiet
    if ($LASTEXITCODE -ne 0) { throw 'dotnet publish に失敗しました。' }
    if (-not (Test-Path (Join-Path $script:appDir 'web.config'))) { throw '発行物に web.config がありません。' }
    # 失敗の調査のため、アプリの標準出力をファイルへ残す（失敗時だけ、秘密を含み得る行を除いて出す）。
    $webConfigPath = Join-Path $script:appDir 'web.config'
    $script:stdoutPrefix = (Join-Path $script:stateDir 'stdout') -replace '\\', '/'
    $webConfigText = (Get-Content -LiteralPath $webConfigPath -Raw) -replace 'stdoutLogEnabled="false"', 'stdoutLogEnabled="true"'
    $webConfigText = $webConfigText -replace 'stdoutLogFile="[^"]*"', "stdoutLogFile=`"$($script:stdoutPrefix)`""
    Set-Content -LiteralPath $webConfigPath -Encoding utf8NoBOM -Value $webConfigText
    New-Item -ItemType Directory -Path (Join-Path $script:appDir 'App_Data/Parameters') -Force | Out-Null
    $rds = [ordered]@{
        Dbms = 'PostgreSQL'; Provider = 'Local'; SqlCommandTimeOut = 30
        UserConnectionString = "Host=127.0.0.1;Port=$dbPort;Database=$dbName;Username=mcp_reader;Password=$readerPhrase;Search Path='`"Implem.Pleasanter`"';Timeout=5"
    }
    $rds | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $script:appDir 'App_Data/Parameters/Rds.json') -Encoding utf8NoBOM

    # アプリケーション プール（マネージドコードなし、64 ビット、ワーカー 1、重複リサイクルなし）。親のサイトとラッパーは別のプールにする。
    Invoke-Appcmd @('add', 'apppool', "/name:$parentPool", '/managedRuntimeVersion:')
    Invoke-Appcmd @('add', 'apppool', "/name:$wrapperPool", '/managedRuntimeVersion:', '/enable32BitAppOnWin64:false',
        '/processModel.maxProcesses:1')
    Invoke-Appcmd @('add', 'apppool', "/name:$frontPool", '/managedRuntimeVersion:')
    # ラッパーの環境は Development（HTTP の許可は Development 専用）。設定は General.json と Rds.json に置く。
    Invoke-Appcmd @('set', 'config', '-section:system.applicationHost/applicationPools',
        "/+[name='$wrapperPool'].environmentVariables.[name='ASPNETCORE_ENVIRONMENT',value='Development']", '/commit:apphost')
    Invoke-Appcmd @('add', 'site', "/name:$siteName", "/bindings:http/*:${sitePort}:", "/physicalPath:$siteRoot")
    Invoke-Appcmd @('set', 'app', "$siteName/", "/applicationPool:$parentPool")
    Invoke-Appcmd @('add', 'app', "/site.name:$siteName", '/path:/wrapper', "/physicalPath:$($script:appDir)", "/applicationPool:$wrapperPool")

    # アプリは読み取り、状態領域は変更の権限をアプリケーション プールの ID へ付ける。
    Invoke-Native icacls.exe @($work, '/grant', "IIS AppPool\${wrapperPool}:(OI)(CI)RX", "IIS AppPool\${parentPool}:(OI)(CI)RX", "IIS AppPool\${frontPool}:(OI)(CI)RX", '/T', '/C', '/Q')
    Invoke-Native icacls.exe @($script:stateDir, '/grant', "IIS AppPool\${wrapperPool}:(OI)(CI)M", '/T', '/C', '/Q')

    # 簡易バックエンド（node。リポジトリの依存は使わない）
    $backend = Start-Process node -ArgumentList @((Join-Path $PSScriptRoot 'backend.cjs'), "$backendPort") -PassThru -NoNewWindow
    if (-not (Wait-Url "http://127.0.0.1:$backendPort/health" 30)) { throw '簡易バックエンドが起動しませんでした。' }

    # --- 1. サブアプリへの配置（直接）---
    Write-Host '== IIS のサブアプリ（直接）=='
    $directIssuer = "http://localhost:$sitePort/wrapper/"
    Set-WrapperConfig $directIssuer @()
    # Windows 認証の設定は applicationHost.config に書く（web.config からは既定でロックされている）。
    # 匿名認証は有効のまま、アプリ（/wrapper）で Windows 認証も有効にする。アプリが return で Challenge（401）を返したときに、IIS が Negotiate／NTLM で認証する。
    # パス（return など）ごとの location は使わない。発行した web.config は handlers を location path="." inheritInChildApplications="false" の中に置くため、
    # その下のパスに location を作ると aspNetCore のハンドラーが引き継がれず、IIS の静的ファイルが 404（Win32=2）を返す（#383）。
    $appPath = "$siteName/wrapper"
    Invoke-Appcmd @('set', 'config', $appPath, '-section:system.webServer/security/authentication/windowsAuthentication', '/enabled:true', '/commit:apphost')

    $started = Wait-Url "http://localhost:$sitePort/wrapper/health/live"
    Check 'サブアプリ（/wrapper）の health/live が 200 を返す（IIS 上でラッパーが起動する）' $started
    if (-not $started) { throw 'ラッパーが IIS 上で起動しませんでした。' }

    $response = Get-Http "http://localhost:$sitePort/wrapper/.well-known/oauth-authorization-server"
    $meta = if ($response.StatusCode -eq 200) { $response.Content | ConvertFrom-Json } else { $null }
    Check 'discovery の issuer と各エンドポイントに、サブパスを含む公開 URL が出る（AllowIssuerSubPath）' `
    ($null -ne $meta -and $meta.issuer -eq $directIssuer -and $meta.authorization_endpoint -eq "${directIssuer}connect/authorize" -and $meta.token_endpoint -eq "${directIssuer}connect/token") "status=$($response.StatusCode)"

    $response = Get-Http "http://localhost:$sitePort/wrapper/.well-known/oauth-protected-resource"
    $resource = if ($response.StatusCode -eq 200) { $response.Content | ConvertFrom-Json } else { $null }
    $mcp = Get-Http "http://localhost:$sitePort/wrapper/mcp" 'POST' '{}'
    $challenge = Get-HeaderText $mcp 'WWW-Authenticate'
    Check 'protected-resource の resource がサブパスの MCP の URL で、認証のない MCP は 401 と resource_metadata（サブパス）を返す' `
    ($null -ne $resource -and $resource.resource -eq "${directIssuer}mcp" -and $mcp.StatusCode -eq 401 -and $challenge.Contains("${directIssuer}.well-known/oauth-protected-resource")) "status=$($mcp.StatusCode)"

    $response = Get-Http "http://localhost:$sitePort/.well-known/oauth-authorization-server"
    Check 'ルートの /.well-known/（パス挿入形式の URL）は親のサイトのもので、ラッパーへ届かない' ($response.StatusCode -eq 404) "status=$($response.StatusCode)"

    # --- 2. IIS の Windows 認証（IIS が認証する構成。Windows:Provider は Auto）---
    Write-Host '== IIS の Windows 認証 =='
    $none = & (Join-Path $repoRoot '_development/tests/windows-login/drive.ps1') -Mode none -Base "http://localhost:$sitePort" -PathBase '/wrapper' -PassThru -Language en
    Check '資格情報がない要求は IIS が 401 と Negotiate の挑戦で返し、同意に進まない' ($none.ReturnStatus -eq 401 -and $none.WwwAuthenticate -match 'Negotiate' -and -not $none.ConsentReached) "status=$($none.ReturnStatus) auth=$($none.WwwAuthenticate)"

    $r = Invoke-Login 'ok'
    Check 'IIS の Windows 認証で、登録済みの利用者が同意画面に着き、ログイン名が COMPUTER\user に解決される' `
    ($r.ReturnStatus -eq 200 -and $r.ConsentReached -and $r.UserShown -eq "$computer\$($accounts['ok'].Name)") "status=$($r.ReturnStatus) shown=$($r.UserShown) $(if ($r.ReturnStatus -ne 200) { "body=" + $r.BodyHead })"

    $r = Invoke-Login 'ok' (New-Phrase)
    Check '誤った資格情報は 401 で、同意に進まない' ($r.ReturnStatus -eq 401 -and -not $r.ConsentReached) "status=$($r.ReturnStatus)"

    $r = Invoke-Login 'unregistered'
    Check 'Users に行がない Windows 利用者は同意に進まず案内が出る' ($r.ReturnStatus -eq 200 -and -not $r.ConsentReached -and $r.Alert -like 'Unable to confirm your Windows sign-in*') "status=$($r.ReturnStatus) alert=$($r.Alert) $(if ($r.ReturnStatus -ne 200) { "body=" + $r.BodyHead })"

    $token = Get-Http "http://localhost:$sitePort/wrapper/connect/token" 'POST' @{ grant_type = 'authorization_code'; code = 'x'; client_id = 'test-client'; redirect_uri = 'http://127.0.0.1:9/cb'; code_verifier = ('a' * 64) }
    Check '資格情報のない /connect/token には IIS の Negotiate の挑戦が掛からない' `
    ($token.StatusCode -lt 500 -and (Get-HeaderText $token 'WWW-Authenticate') -notmatch 'Negotiate|NTLM') "status=$($token.StatusCode)"

    # アプリ全体で Windows 認証を有効にしても、Bearer の MCP は影響を受けないことを、実際に発行したトークンで確かめる（#383）。
    $env:WINLOGIN_USER = "$computer\$($accounts['ok'].Name)"
    $env:WINLOGIN_PASSWORD = $accounts['ok'].Phrase
    try {
        $r = & (Join-Path $repoRoot '_development/tests/windows-login/drive.ps1') -Mode user -Base "http://localhost:$sitePort" -PathBase '/wrapper' -PassThru -Approve -Language en
    } finally {
        Remove-Item Env:WINLOGIN_USER, Env:WINLOGIN_PASSWORD -ErrorAction SilentlyContinue
    }
    if ($r.AccessToken) { Write-Host "::add-mask::$($r.AccessToken)" }
    $mcpHeaders = @{ Authorization = "Bearer $($r.AccessToken)"; Accept = 'application/json, text/event-stream' }
    $response = Invoke-WebRequest "http://localhost:$sitePort/wrapper/mcp" -Method POST -Headers $mcpHeaders -ContentType 'application/json' `
        -Body '{"jsonrpc":"2.0","id":1,"method":"ping"}' -SkipHttpErrorCheck -TimeoutSec 30
    Check '匿名と Windows 認証が有効でも、Bearer 付きの /mcp は上流（簡易バックエンド）へ中継される' `
    ($r.AccessToken -and $response.StatusCode -eq 200 -and "$($response.Content)".Contains('"backend":true')) "token=$([bool]$r.AccessToken) status=$($response.StatusCode)"

    $response = Invoke-WebRequest "http://localhost:$sitePort/wrapper/mcp" -Method POST -Headers @{ Authorization = 'Bearer invalid' } -ContentType 'application/json' `
        -Body '{}' -SkipHttpErrorCheck -TimeoutSec 30
    Check '無効な Bearer の /mcp は 401 で、先頭の挑戦は Bearer（resource_metadata 付き）' `
    ($response.StatusCode -eq 401 -and (Get-HeaderText $response 'WWW-Authenticate') -match '^Bearer .*resource_metadata=') "status=$($response.StatusCode) auth=$(Get-HeaderText $response 'WWW-Authenticate')"

    # --- 3. URL Rewrite + ARR（別のサイトで、/wrapper/* をラッパーへ、/mcp などをバックエンドへ）---
    Write-Host '== URL Rewrite + ARR =='
    Install-Msi $downloads.UrlRewrite
    Install-Msi $downloads.Arr
    Invoke-Native iisreset.exe @('/restart')

    # ARR の設定（導入手順の例のとおり。Enable proxy、Host の保持、Location のホストを書き換えない、タイムアウト、バッファーしきい値 0）
    Invoke-Appcmd @('set', 'config', '-section:system.webServer/proxy', '/enabled:True', '/preserveHostHeader:True', '/reverseRewriteHostInResponseHeaders:False',
        '/timeout:00:02:00', '/responseBufferLimit:0', '/commit:apphost')
    foreach ($variable in 'HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED_PROTO', 'HTTP_X_FORWARDED_HOST') {
        Invoke-Appcmd @('set', 'config', '-section:system.webServer/rewrite/allowedServerVariables', "/+[name='$variable']", '/commit:apphost')
    }
    $forwardedRule = @'
          <serverVariables>
            <set name="HTTP_X_FORWARDED_FOR" value="{REMOTE_ADDR}" />
            <set name="HTTP_X_FORWARDED_PROTO" value="http" />
            <set name="HTTP_X_FORWARDED_HOST" value="{HTTP_HOST}" />
          </serverVariables>
'@
    Set-Content -LiteralPath (Join-Path $frontDir 'web.config') -Encoding utf8NoBOM -Value @"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.webServer>
    <rewrite>
      <rules>
        <rule name="Wrapper" stopProcessing="true">
          <match url="^wrapper(/.*)?`$" />
$forwardedRule
          <action type="Rewrite" url="http://127.0.0.1:$sitePort/{R:0}" appendQueryString="true" />
        </rule>
        <rule name="Backend" stopProcessing="true">
          <match url=".*" />
$forwardedRule
          <action type="Rewrite" url="http://127.0.0.1:$backendPort/{R:0}" appendQueryString="true" />
        </rule>
      </rules>
    </rewrite>
  </system.webServer>
</configuration>
"@
    Invoke-Appcmd @('add', 'site', "/name:$frontName", "/bindings:http/*:${frontPort}:", "/physicalPath:$frontDir")
    Invoke-Appcmd @('set', 'app', "$frontName/", "/applicationPool:$frontPool")

    # 前面の公開 URL（フロント）を Issuer にし、ARR（127.0.0.1）を信頼するプロキシにする。
    $frontIssuer = "http://localhost:$frontPort/wrapper/"
    Set-WrapperConfig $frontIssuer @('127.0.0.1')
    Restart-Wrapper "http://localhost:$sitePort/wrapper/health/live"

    $response = Get-Http "http://localhost:$frontPort/wrapper/health/live"
    Check 'ARR 経由で /wrapper/* がラッパー（IIS のサブアプリ）へ届く（health/live が 200）' ($response.StatusCode -eq 200) "status=$($response.StatusCode)"

    $response = Get-Http "http://localhost:$frontPort/wrapper/.well-known/oauth-authorization-server"
    $meta = if ($response.StatusCode -eq 200) { $response.Content | ConvertFrom-Json } else { $null }
    Check 'ARR 経由の discovery の issuer が、前面の公開 URL（サブパス付き）になる' ($null -ne $meta -and $meta.issuer -eq $frontIssuer -and $meta.authorization_endpoint -eq "${frontIssuer}connect/authorize") "status=$($response.StatusCode)"

    $mcp = Get-Http "http://localhost:$frontPort/wrapper/mcp" 'POST' '{}'
    Check 'ARR 経由の認証のない MCP は 401 と、前面の URL の resource_metadata を返す' `
    ($mcp.StatusCode -eq 401 -and (Get-HeaderText $mcp 'WWW-Authenticate').Contains("${frontIssuer}.well-known/oauth-protected-resource")) "status=$($mcp.StatusCode)"

    $response = Get-Http "http://localhost:$frontPort/mcp/echo" 'GET'
    $echo = if ($response.StatusCode -eq 200 -and $response.Content -like '{*') { $response.Content | ConvertFrom-Json } else { $null }
    Check '/mcp は簡易バックエンドへ届き、Host の保持と X-Forwarded-For／Proto／Host が付く' `
    ($null -ne $echo -and $echo.backend -and $echo.path -eq '/mcp/echo' -and $echo.host -eq "localhost:$frontPort" -and $echo.xForwardedProto -eq 'http' `
        -and $echo.xForwardedHost -eq "localhost:$frontPort" -and $echo.xForwardedFor -match '127\.0\.0\.1|::1') "status=$($response.StatusCode) body=$($response.Content)"

    # --- 4. SSE が途中でバッファーされずに流れること（バックエンドは 1 秒おきに 5 件を送る）---
    Write-Host '== SSE =='
    $direct = Measure-Sse "http://127.0.0.1:$backendPort/sse"
    Check 'SSE の対照（バックエンドへ直接）: 5 件が時間をかけて届く' `
    ($direct.Status -eq 200 -and $direct.Events -eq 5 -and $direct.Times[0] -lt 2.5 -and ($direct.Times[$direct.Times.Count - 1] - $direct.Times[0]) -ge 3.0) "events=$($direct.Events) first=$($direct.Times[0])"
    $viaArr = Measure-Sse "http://localhost:$frontPort/sse"
    Check 'ARR 経由の SSE が、最初のイベントから最後まで、バッファーされずに順に届く（responseBufferLimit=0）' `
    ($viaArr.Status -eq 200 -and $viaArr.Events -eq 5 -and $viaArr.Times[0] -lt 2.5 -and ($viaArr.Times[$viaArr.Times.Count - 1] - $viaArr.Times[0]) -ge 3.0) `
        "events=$($viaArr.Events) first=$($viaArr.Times[0]) chunks=$($viaArr.Times.Count) last=$($viaArr.Times[$viaArr.Times.Count - 1])"
} catch {
    # 例外の本文は出さず、理由の種類と場所だけを残す（資格情報を含み得る値を出さない）。
    Check "試験の実行中に例外（$($_.Exception.GetType().Name)）" $false "$($_.InvocationInfo.ScriptLineNumber) 行目"
    Write-Host "::error::試験の実行中に例外が発生しました（$($_.Exception.GetType().Name)、$($_.InvocationInfo.ScriptLineNumber) 行目）。"
    throw
} finally {
    if ($backend -and -not $backend.HasExited) { Stop-Process -Id $backend.Id }
    if (@(Get-Content -LiteralPath $ResultsFile -ErrorAction SilentlyContinue | Where-Object { $_ -like 'FAIL|*' }).Count -gt 0) {
        Show-IisDiagnostics
    }
    Remove-IisTestObjects
    Remove-TestUsers
    if ($postgresService) {
        Stop-Service -Name $postgresService.Name -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
