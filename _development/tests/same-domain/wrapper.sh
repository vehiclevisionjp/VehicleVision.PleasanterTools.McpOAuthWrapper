#!/usr/bin/env bash
# 項目 6: リポジトリのラッパー本体（src 配下）を Docker で動かす検証。vv211-wrapper だけを扱う。
# 使い方: bash wrapper.sh <workdir> <repo-root> <issuer> <pleasanter-url>
# ラッパーは vv211-pleasanter とネットワークを共有し（PLEASANTER_PUBLISH=127.0.0.1:18260:8081 で公開）、8081 で待ち受ける。
# 本体の URL に http://localhost:8080/ を使えるか（loopback の HTTP だけ許可される）を確かめるため。
# 秘密（DB の接続文字列）は workdir の secrets.env から読み、workdir の中の設定ファイルにだけ書く。
set -euo pipefail
export MSYS_NO_PATHCONV=1
WORK="$(cd "$1" && pwd -W 2>/dev/null || pwd)"; REPO="$(cd "$2" && pwd)"; ISSUER="$3"; PURL="$4"
. "$1/secrets.env"
SRC="$WORK/wrapper-src"
rm -rf "$SRC" && mkdir -p "$SRC"
(cd "$REPO/src/VehicleVision.PleasanterTools.McpOAuthWrapper" && tar --exclude=bin --exclude=obj -cf - .) | tar -xf - -C "$SRC"
mkdir -p "$SRC/App_Data/Parameters"
cat > "$SRC/App_Data/Parameters/General.json" <<JSON
{ "Enabled": true, "Issuer": "$ISSUER", "PleasanterUrl": "$PURL", "TenantId": 1, "AllowDevelopmentHttp": true,
  "AllowDynamicClientRegistration": true, "AllowedRedirectUris": ["http://localhost:18299/callback"], "StateDirectory": "App_Data/Wrapper" }
JSON
cat > "$SRC/App_Data/Parameters/Rds.json" <<JSON
{ "Dbms": "PostgreSQL", "Provider": "Local", "UserConnectionString": "Server=vv211-pg;Database=Implem.Pleasanter;UID=Implem.Pleasanter_User;PWD=$USER_PASSWORD;Search Path='\"Implem.Pleasanter\"'", "SqlCommandTimeOut": 30 }
JSON
docker rm -f vv211-wrapper >/dev/null 2>&1 || true
docker run -d --name vv211-wrapper --network container:vv211-pleasanter -v "$SRC:/src" -w /src \
  -e ASPNETCORE_ENVIRONMENT=Development -e ASPNETCORE_URLS=http://0.0.0.0:8081 -e DOTNET_CLI_TELEMETRY_OPTOUT=1 \
  mcr.microsoft.com/dotnet/sdk:10.0 dotnet run -c Release --no-launch-profile >/dev/null
echo started
