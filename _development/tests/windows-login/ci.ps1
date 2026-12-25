# Windows ログインモード（#314）の CI 試験（#368）。GitHub がホストする使い捨ての Windows ランナーでだけ動く。
# ランナー上に試験用のローカル利用者をその場で作り（パスワードは乱数でログに出さない）、ラッパーを実際の Windows 認証
# （Kestrel の Negotiate／NTLM）で起動して、利用者の資格情報でログインを通す。利用者は終了時に必ず削除する。
# Users の DB は、ランナーに入っている PostgreSQL（既定で停止）を起動して使う（読み取り専用の資格情報で読む）。
# 使い方: pwsh _development/tests/windows-login/ci.ps1 [-ResultsFile <path>] [-CleanupOnly]
#   結果は ResultsFile に「PASS|名前」「FAIL|名前」の行で残す（件数の確認は workflow が行う）。
# この PC などの手元では実行しない（ローカル利用者を作るため、ランナー以外では起動を拒否する）。
param([string]$ResultsFile = (Join-Path $env:RUNNER_TEMP 'windows-login-results.txt'), [switch]$CleanupOnly)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or -not $IsWindows) {
    throw 'このスクリプトは GitHub ホストの Windows ランナーでだけ実行できます（ローカル利用者を作るため）。'
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$work = Join-Path $env:RUNNER_TEMP 'windows-login'
$port = 18368
$base = "http://localhost:$port"
$dbName = 'winlogin'
$dbPort = 5432
$userPrefix = 'vvwl'
$computer = $env:COMPUTERNAME
$wrapper = $null
$postgresService = $null

function New-Secret { 'Aa1!' + (-join ((48..57) + (65..90) + (97..122) | Get-Random -Count 24 | ForEach-Object { [char]$_ })) }

function Remove-TestUsers {
    Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "$userPrefix-*" } | ForEach-Object {
        Remove-LocalUser -Name $_.Name -ErrorAction Continue
    }
}

if ($CleanupOnly) {
    Remove-TestUsers
    return
}

New-Item -ItemType Directory -Path $work -Force | Out-Null
Set-Content -LiteralPath $ResultsFile -Value @() -Encoding utf8NoBOM
function Check([string]$name, [bool]$ok, [string]$detail = '') {
    $line = if ($ok) { 'PASS' } else { 'FAIL' }
    Add-Content -LiteralPath $ResultsFile -Value "$line|$name" -Encoding utf8NoBOM
    Write-Host "$line  $name$(if (-not $ok -and $detail) { "  ($detail)" })"
}

# 利用者ごとの資格情報。パスワードはマスクし、環境変数と変数だけに置く。
$suffix = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$accounts = @{}
# Windows のローカル利用者名は 20 文字まで（vvwl- + 2 文字 + - + 8 文字 = 16）。役割は短い記号で表す
$roleCode = @{ ok = 'ok'; deny = 'dn'; unregistered = 'un' }
foreach ($role in 'ok', 'deny', 'unregistered') {
    $password = New-Secret
    Write-Host "::add-mask::$password"
    $accounts[$role] = [pscustomobject]@{ Name = "$userPrefix-$($roleCode[$role])-$suffix"; Password = $password; ApiKey = [Guid]::NewGuid().ToString('N') }
}
$readerPassword = New-Secret
Write-Host "::add-mask::$readerPassword"
$certPassword = New-Secret
Write-Host "::add-mask::$certPassword"

function New-Pfx([string]$subject) {
    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$subject", $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $request.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]'DigitalSignature,KeyEncipherment', $true))
    $certificate = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(2))
    [Convert]::ToBase64String($certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $certPassword))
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

function Start-Wrapper([hashtable]$settings) {
    $env:ASPNETCORE_ENVIRONMENT = 'Development'
    $env:ASPNETCORE_URLS = $base
    $env:MCP_RDS_UserConnectionString = "Host=127.0.0.1;Port=$dbPort;Database=$dbName;Username=mcp_reader;Password=$readerPassword;Search Path='`"Implem.Pleasanter`"';Timeout=5"
    $env:MCP_GENERAL_CertificatePassword = $certPassword
    $env:MCP_GENERAL_SigningCertificateBase64 = $script:signingPfx
    $env:MCP_GENERAL_EncryptionCertificateBase64 = $script:encryptionPfx
    $general = @{
        'Enabled' = 'true'; 'Issuer' = "$base/"; 'AllowDevelopmentHttp' = 'true'; 'StateStore' = 'Sqlite'
        'LoginModes__0' = 'Windows'; 'Windows__Provider' = 'Negotiate'
        'Clients__0__ClientId' = 'test-client'; 'Clients__0__DisplayName' = 'CI'; 'Clients__0__RedirectUris__0' = 'http://127.0.0.1:9/cb'
    } + $settings
    foreach ($key in $general.Keys) { Set-Item -Path "Env:MCP_GENERAL_$key" -Value $general[$key] }
    $script:wrapperRun++
    $log = Join-Path $work "wrapper-$($script:wrapperRun).log"
    $process = Start-Process dotnet -ArgumentList @((Join-Path $work 'publish/VehicleVision.PleasanterTools.McpOAuthWrapper.dll')) `
        -WorkingDirectory (Join-Path $work 'publish') -PassThru -NoNewWindow `
        -RedirectStandardOutput $log -RedirectStandardError (Join-Path $work "wrapper-$($script:wrapperRun).err")
    foreach ($key in $general.Keys) { Remove-Item -Path "Env:MCP_GENERAL_$key" -ErrorAction SilentlyContinue }
    for ($i = 0; $i -lt 60; $i++) {
        if ($process.HasExited) { break }
        try { if ((Invoke-WebRequest "$base/health/live" -UseBasicParsing -TimeoutSec 2).StatusCode -eq 200) { return $process } } catch { Start-Sleep -Seconds 1 }
    }
    if (-not $process.HasExited) { Stop-Process -Id $process.Id; $process.WaitForExit(10000) | Out-Null }
    Show-WrapperLogs
    throw 'ラッパーが起動しませんでした。'
}

# 失敗の調査のため、ラッパーの標準出力・標準エラーを出す。パスワード・API キー・接続文字列の資格情報を含み得る行は、行ごと除く
# （ラッパーは通常これらを出さないが、例外の文面などに紛れても出ないように。値は ::add-mask:: でも伏せている）。
function Show-WrapperLogs {
    $secrets = @($accounts.Values.Password) + @($accounts.Values.ApiKey) + @($readerPassword, $certPassword) | ForEach-Object { [regex]::Escape($_) }
    $secretLine = (@('Password', 'PWD=', 'ApiKey', 'ConnectionString', 'Authorization', 'Cookie') + $secrets) -join '|'
    Get-ChildItem $work -Filter 'wrapper-*' -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object {
        Write-Host "::group::$($_.Name)（秘密を含み得る行は除外）"
        Get-Content -LiteralPath $_.FullName -Tail 120 | Where-Object { $_ -notmatch $secretLine } | ForEach-Object { Write-Host $_ }
        Write-Host '::endgroup::'
    }
}

function Stop-Wrapper {
    if ($script:wrapper -and -not $script:wrapper.HasExited) {
        Stop-Process -Id $script:wrapper.Id
        $script:wrapper.WaitForExit(10000) | Out-Null
    }
    $script:wrapper = $null
}

# 運転役（drive.ps1）で、指定した利用者として Windows ログインを通した結果を得る。
function Invoke-Login([string]$role, [string]$scheme = 'Negotiate', [string]$password = $null) {
    $env:WINLOGIN_USER = "$computer\$($accounts[$role].Name)"
    $env:WINLOGIN_PASSWORD = if ($password) { $password } else { $accounts[$role].Password }
    try {
        & (Join-Path $PSScriptRoot 'drive.ps1') -Mode user -Base $base -Scheme $scheme -PassThru -Language en
    } finally {
        Remove-Item Env:WINLOGIN_USER, Env:WINLOGIN_PASSWORD -ErrorAction SilentlyContinue
    }
}

try {
    # --- ローカル利用者（ランナー上の使い捨て）---
    foreach ($account in $accounts.Values) {
        New-LocalUser -Name $account.Name -Password (ConvertTo-SecureString $account.Password -AsPlainText -Force) `
            -PasswordNeverExpires -AccountNeverExpires -Description 'CI windows-login test (temporary)' | Out-Null
        Add-LocalGroupMember -Group 'Users' -Member $account.Name
    }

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
    Invoke-Psql 'postgres' "DROP DATABASE IF EXISTS $dbName; CREATE DATABASE $dbName; DROP ROLE IF EXISTS mcp_reader; CREATE ROLE mcp_reader LOGIN PASSWORD '$readerPassword';"
    $columns = '"TenantId","UserId","LoginId","ApiKey","Disabled","Lockout","LoginExpirationLimit","LoginExpirationPeriod","LastLoginTime"'
    # IdP 連携の照会（PleasanterIdentityStore）が UserSettings も読むため、表と権限に含める（Windows ログインはこの照会を使う）。
    $readColumns = "$columns,`"UserSettings`""
    $rows = @(
        @{ Id = 101; Role = 'ok' }
        @{ Id = 102; Role = 'deny' }
    ) | ForEach-Object {
        $a = $accounts[$_.Role]
        "(1, $($_.Id), '$computer\$($a.Name)', '$($a.ApiKey)', false, false, NULL, 30, NULL)"
    }
    Invoke-Psql $dbName @"
CREATE SCHEMA "Implem.Pleasanter";
CREATE TABLE "Implem.Pleasanter"."Users" ("TenantId" int NOT NULL, "UserId" int NOT NULL, "LoginId" varchar(256) NOT NULL, "ApiKey" varchar(256) NULL,
  "Disabled" boolean NOT NULL, "Lockout" boolean NOT NULL, "LoginExpirationLimit" timestamp NULL, "LoginExpirationPeriod" int NOT NULL, "LastLoginTime" timestamp NULL,
  "UserSettings" text NULL);
CREATE TABLE "Implem.Pleasanter"."Tenants" ("TenantId" int NOT NULL, "ContractSettings" text NULL);
INSERT INTO "Implem.Pleasanter"."Tenants" VALUES (1, NULL);
GRANT SELECT ("TenantId", "ContractSettings") ON "Implem.Pleasanter"."Tenants" TO mcp_reader;
INSERT INTO "Implem.Pleasanter"."Users" ($columns) VALUES $($rows -join ', ');
GRANT USAGE ON SCHEMA "Implem.Pleasanter" TO mcp_reader;
GRANT SELECT ($readColumns) ON "Implem.Pleasanter"."Users" TO mcp_reader;
"@

    # --- ラッパーの発行（Release）と、署名・暗号化の証明書（この場で生成）---
    dotnet publish (Join-Path $repoRoot 'src/VehicleVision.PleasanterTools.McpOAuthWrapper/VehicleVision.PleasanterTools.McpOAuthWrapper.csproj') `
        -c Release -o (Join-Path $work 'publish') --no-restore --nologo -v quiet
    if ($LASTEXITCODE -ne 0) { throw 'dotnet publish に失敗しました。' }
    New-Item -ItemType Directory -Path (Join-Path $work 'publish/App_Data/Parameters') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $work 'publish/App_Data/Parameters/Rds.json') -Encoding utf8NoBOM `
        -Value '{ "Dbms": "PostgreSQL", "Provider": "Local", "SqlCommandTimeOut": 30 }'
    $script:signingPfx = New-Pfx 'ci-signing'
    $script:encryptionPfx = New-Pfx 'ci-encryption'

    # --- 1. 既定の規則（Negotiate）---
    Write-Host '== 規則なし =='
    $wrapper = Start-Wrapper @{}
    $expectedLoginId = "$computer\$($accounts['ok'].Name)"

    $r = Invoke-Login 'ok'
    Check 'Negotiate: 登録済みの利用者が同意画面に着く' ($r.ReturnStatus -eq 200 -and $r.ConsentReached) "status=$($r.ReturnStatus)"
    Check 'Negotiate: ログイン名が COMPUTER\user に解決される' ($r.UserShown -eq $expectedLoginId) "shown=$($r.UserShown)"

    # ローカル利用者の Negotiate は、SSPI が NTLM に落ちて認証する（Kestrel の Negotiate は Negotiate だけを提示するため、
    # クライアントを NTLM のみにすると応答できず 401 になる。NTLM のみの指定は使わない）。
    $r = Invoke-Login 'ok' 'Negotiate' (New-Secret)
    Check '誤ったパスワードは 401 で、同意に進まない' ($r.ReturnStatus -eq 401 -and -not $r.ConsentReached) "status=$($r.ReturnStatus)"

    $r = Invoke-Login 'unregistered'
    Check 'Users に行がない Windows 利用者は同意に進まず案内が出る' ($r.ReturnStatus -eq 200 -and -not $r.ConsentReached -and $r.Alert -like 'Unable to confirm your Windows sign-in*') "status=$($r.ReturnStatus) alert=$($r.Alert)"

    $env:WINLOGIN_USER = "$computer\$userPrefix-nosuchuser-$suffix"
    $env:WINLOGIN_PASSWORD = New-Secret
    $r = & (Join-Path $PSScriptRoot 'drive.ps1') -Mode user -Base $base -PassThru -Language en
    Remove-Item Env:WINLOGIN_USER, Env:WINLOGIN_PASSWORD
    Check '存在しない利用者は 401 で、同意に進まない' ($r.ReturnStatus -eq 401 -and -not $r.ConsentReached) "status=$($r.ReturnStatus)"

    $r = & (Join-Path $PSScriptRoot 'drive.ps1') -Mode none -Base $base -PassThru -Language en
    Check '資格情報がない要求は 401 と Negotiate の挑戦で、同意に進まない' ($r.ReturnStatus -eq 401 -and $r.WwwAuthenticate -match 'Negotiate' -and -not $r.ConsentReached) "status=$($r.ReturnStatus) auth=$($r.WwwAuthenticate)"

    $response = Invoke-WebRequest "$base/account/windows/return" -SkipHttpErrorCheck -MaximumRedirection 0 -UseBasicParsing
    Check '戻りの票がない return は 400 で、挑戦も同意も返さない' ($response.StatusCode -eq 400 -and -not $response.Headers.ContainsKey('WWW-Authenticate')) "status=$($response.StatusCode)"

    $response = Invoke-WebRequest "$base/account/windows/start" -Method Post -Body @{ requestTicket = 'x' } -SkipHttpErrorCheck -MaximumRedirection 0 -UseBasicParsing
    Check 'アンチフォージェリのない start は 400 で拒否される' ($response.StatusCode -eq 400) "status=$($response.StatusCode)"

    $response = Invoke-WebRequest "$base/mcp" -Method Post -Body '{}' -ContentType 'application/json' -SkipHttpErrorCheck -MaximumRedirection 0 -UseBasicParsing
    Check '認証されていない MCP の要求は 401 で拒否される' ($response.StatusCode -eq 401) "status=$($response.StatusCode)"
    Stop-Wrapper

    # --- 2. 許可ドメイン ---
    Write-Host '== Windows:AllowedDomains =='
    $wrapper = Start-Wrapper @{ 'Windows__AllowedDomains__0' = $computer }
    $r = Invoke-Login 'ok'
    Check '許可ドメイン（COMPUTER）の利用者は同意に進む' ($r.ReturnStatus -eq 200 -and $r.ConsentReached) "status=$($r.ReturnStatus)"
    Stop-Wrapper
    $wrapper = Start-Wrapper @{ 'Windows__AllowedDomains__0' = 'NOSUCHDOMAIN' }
    $r = Invoke-Login 'ok'
    Check '許可外のドメインの利用者は同意に進まない' ($r.ReturnStatus -eq 200 -and -not $r.ConsentReached -and $r.Alert -like 'Unable to confirm your Windows sign-in*') "status=$($r.ReturnStatus) alert=$($r.Alert)"
    Stop-Wrapper

    # --- 3. 許可リスト（ConnectionAccess。UserId 101 だけを許可）---
    Write-Host '== ConnectionAccess.Allow =='
    $wrapper = Start-Wrapper @{ 'ConnectionAccess__Allow__UserIds__0' = '101' }
    $r = Invoke-Login 'ok'
    Check '許可リストにある利用者は同意に進む' ($r.ReturnStatus -eq 200 -and $r.ConsentReached) "status=$($r.ReturnStatus)"
    $r = Invoke-Login 'deny'
    Check '許可リストにない利用者は同意に進まず拒否される' ($r.ReturnStatus -eq 200 -and -not $r.ConsentReached -and $r.Alert -like 'This account is not allowed*') "status=$($r.ReturnStatus) alert=$($r.Alert)"
    Stop-Wrapper

    # --- 4. 拒否リスト（UserId 101 を拒否）---
    Write-Host '== ConnectionAccess.Deny =='
    $wrapper = Start-Wrapper @{ 'ConnectionAccess__Deny__UserIds__0' = '101' }
    $r = Invoke-Login 'ok'
    Check '拒否リストにある利用者は同意に進まず拒否される' ($r.ReturnStatus -eq 200 -and -not $r.ConsentReached -and $r.Alert -like 'This account is not allowed*') "status=$($r.ReturnStatus) alert=$($r.Alert)"
    $r = Invoke-Login 'deny'
    Check '拒否リストにない利用者は同意に進む' ($r.ReturnStatus -eq 200 -and $r.ConsentReached) "status=$($r.ReturnStatus)"
    Stop-Wrapper
} catch {
    # 例外の本文は出さず、理由の種類と場所だけを残す（資格情報を含み得る値を出さない）。
    Check "試験の実行中に例外（$($_.Exception.GetType().Name)）" $false "$($_.InvocationInfo.ScriptLineNumber) 行目"
    Write-Host "::error::試験の実行中に例外が発生しました（$($_.Exception.GetType().Name)、$($_.InvocationInfo.ScriptLineNumber) 行目）。"
    throw
} finally {
    Stop-Wrapper
    # 失敗があれば、ラッパーのログを出す（削除の前に）。
    if (@(Get-Content -LiteralPath $ResultsFile -ErrorAction SilentlyContinue | Where-Object { $_ -like 'FAIL|*' }).Count -gt 0) {
        Show-WrapperLogs
    }
    Remove-TestUsers
    if ($postgresService) {
        Stop-Service -Name $postgresService.Name -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
