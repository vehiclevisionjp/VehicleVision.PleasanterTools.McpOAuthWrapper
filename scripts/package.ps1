param([string]$Version = '')
# Windows と Linux 共通の .NET 10 ランタイム依存配布物を生成する。
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
$packageRoot = Join-Path $repoRoot ('artifacts/package-' + [Guid]::NewGuid().ToString('N'))
$appDirectory = Join-Path $packageRoot 'app'
$project = Join-Path $repoRoot 'src/VehicleVision.PleasanterTools.McpOAuthWrapper/VehicleVision.PleasanterTools.McpOAuthWrapper.csproj'
$versionArguments = @()
[xml]$props = Get-Content -LiteralPath (Join-Path $repoRoot 'Directory.Build.props') -Raw
$zipVersion = if ($Version) { $Version } else { [string]$props.Project.PropertyGroup.VersionPrefix }
$zipName = "VehicleVision.PleasanterTools.McpOAuthWrapper-$zipVersion-portable.zip"
if ($Version) { $versionArguments = @("-p:Version=$Version") }
dotnet publish $project -c Release --no-restore --no-self-contained -p:UseAppHost=false -p:DebugType=None -p:DebugSymbols=false -o $appDirectory @versionArguments
if ($LASTEXITCODE -ne 0) { throw '配布物の生成に失敗しました。' }
foreach ($file in @('LICENSE', 'LICENSING.md', 'LICENSE-COMMERCIAL.md', 'NOTICE', 'ThirdPartyNotices.txt', 'README.md')) {
    Copy-Item -LiteralPath (Join-Path $repoRoot $file) -Destination $appDirectory
}
Copy-Item -LiteralPath (Join-Path $repoRoot '_documents') -Destination $appDirectory -Recurse
$forbidden = Get-ChildItem -LiteralPath $appDirectory -Recurse -File -Force | Where-Object {
    $_.Name -in @('General.json', 'Rds.json', 'Authentication.json', 'Security.json', 'appsettings.Local.json', 'oauth.db', '.env', '.gitmodules', '.git') -or
    $_.Extension -in @('.pfx', '.pem', '.key', '.pdb') -or $_.FullName -match '[/\\](_reference|\.git)[/\\]|[/\\]App_Data[/\\]Wrapper[/\\]'
}
if ($forbidden) { throw '配布対象外の設定・秘密・参照ソース・Git メタデータ・pdb が検出されました。' }
# 配布物に必須のファイルが揃い、管理者向けの一括発行ツールが入っていないことを確認する（ツールは別プロセスで、サービスの ZIP に含めない）
$required = @('VehicleVision.PleasanterTools.McpOAuthWrapper.dll', 'VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules.dll', 'VehicleVision.PleasanterTools.SessionLink.dll', 'VehicleVision.PleasanterTools.Core.Security.dll', 'VehicleVision.PleasanterTools.Core.Ldap.dll', 'VehicleVision.PleasanterTools.Core.Passkey.dll', 'VehicleVision.PleasanterTools.McpOAuthWrapper.deps.json', 'VehicleVision.PleasanterTools.McpOAuthWrapper.runtimeconfig.json', 'LICENSE', 'LICENSING.md', 'LICENSE-COMMERCIAL.md', 'NOTICE', 'ThirdPartyNotices.txt', 'README.md', '_documents/導入手順.md', '_documents/APIキーの一括発行ツール.md')
foreach ($file in $required) {
    if (!(Test-Path -LiteralPath (Join-Path $appDirectory $file))) { throw "配布物に必須のファイルがありません: $file" }
}
if (Get-ChildItem -LiteralPath $appDirectory -Recurse -File -Force | Where-Object { $_.Name -like 'apikey-issuer*' -or $_.Name -like '*.ApiKeyIssuer*' }) { throw '一括発行ツール（apikey-issuer）が配布物に含まれています。' }
$commit = git -C $repoRoot rev-parse HEAD
if ($LASTEXITCODE -ne 0) { throw 'ソースのコミットを確認できません。' }
Set-Content -LiteralPath (Join-Path $appDirectory 'BUILD.txt') -Value @(
    "Commit: $commit", "Source: https://github.com/vehiclevisionjp/VehicleVision.PleasanterTools.McpOAuthWrapper/tree/$commit"
) -Encoding utf8
$zipPath = Join-Path $packageRoot $zipName
[System.IO.Compression.ZipFile]::CreateFromDirectory($appDirectory, $zipPath)
$checksumPath = "$zipPath.sha256"
$checksum = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath $checksumPath -Value "$checksum  $zipName" -Encoding utf8NoBOM
if ($env:GITHUB_OUTPUT) { Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value @("directory=$appDirectory", "zip=$zipPath", "checksum=$checksumPath") -Encoding utf8 }
Write-Output "配布 ZIP: $zipPath"
