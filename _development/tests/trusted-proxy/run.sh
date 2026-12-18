#!/usr/bin/env bash
# #231 の実機確認。nginx を 1 段・2 段・3 段に重ねて Front Door／Application Gateway の転送ヘッダーの連鎖を再現し、
# ラッパー（Linux のコンテナ）が見る実 IP を、(a) ログイン再利用モードが Pleasanter へ渡す X-Forwarded-For、(b) OAuth の入口の
# 接続元ごとの上限（1 分 30 回）で確かめる。実際の Front Door・Application Gateway・App Service は使わない（未検証）。
# 使い方: bash run.sh <workdir>   （workdir は git 管理外の短いパス。中に wrapper/ として dotnet publish の出力を置く）
# 扱うコンテナ・ネットワークは vv231- で始まる名前だけ。終了時（成功・失敗とも）に自分の資源を削除し、数を表示する。
set -uo pipefail
export MSYS_NO_PATHCONV=1
WORK="$(cd "$1" && pwd -W 2>/dev/null || pwd)"
VV=vv231
NET=${VV}-net
PORT=18231
HOSTHDR="localhost:$PORT"
WIP=10.253.231.5
declare -A IP=([echo]=10.253.231.4 [a1]=10.253.231.11 [b1]=10.253.231.21 [b2]=10.253.231.22 [c1]=10.253.231.31 [c2]=10.253.231.32 [c3]=10.253.231.33 [cl1]=10.253.231.200 [cl2]=10.253.231.201)
PASS=0; FAIL=0
ok() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); echo "OK   $1 (= $2)"; else FAIL=$((FAIL+1)); echo "NG   $1 (期待 $3、実際 $2)"; fi; }

cleanup() {
  local n; n=$(docker ps -aq --filter "name=^${VV}-" | wc -l)
  docker ps -aq --filter "name=^${VV}-" | xargs -r docker rm -f >/dev/null 2>&1
  docker network rm $NET >/dev/null 2>&1
  echo "後片付け: vv231- のコンテナ ${n} 個を削除、残り $(docker ps -aq --filter "name=^${VV}-" | wc -l) 個、ネットワーク残り $(docker network ls -q --filter "name=^${NET}$" | wc -l) 個"
}
trap cleanup EXIT

docker network create --subnet 10.253.231.0/24 $NET >/dev/null || exit 1

# 上流（Pleasanter の代わり）: 受けた X-Forwarded-For を記録して 401 を返す。
cat > "$WORK/echo.conf" <<'EOF'
log_format x 'XFF=[$http_x_forwarded_for] URI=$request_uri';
server { listen 8080; access_log /dev/stdout x; location / { return 401; } }
EOF
docker run -d --name ${VV}-echo --network $NET --ip ${IP[echo]} -v "$WORK/echo.conf:/etc/nginx/conf.d/default.conf:ro" nginx:1.30 >/dev/null

# 外側のプロキシ（Front Door 相当）: 接続元を末尾へ追記し、Proto と Host は上書きする。
tier_edge() { # name ip upstream
  cat > "$WORK/$1.conf" <<EOF
server { listen 80; location / { proxy_pass http://$3; proxy_http_version 1.1;
  proxy_set_header Host \$http_host;
  proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
  proxy_set_header X-Forwarded-Proto \$scheme;
  proxy_set_header X-Forwarded-Host \$http_host; } }
EOF
}
# 内側のプロキシ（Application Gateway 相当）: 直前の接続元を IP:ポート 形式で末尾へ追記する。Proto と Host はそのまま渡す。
tier_inner() {
  cat > "$WORK/$1.conf" <<EOF
server { listen 80; location / { proxy_pass http://$3; proxy_http_version 1.1;
  proxy_set_header Host \$http_host;
  proxy_set_header X-Forwarded-For "\$http_x_forwarded_for, \$remote_addr:\$remote_port";
  proxy_set_header X-Forwarded-Proto \$http_x_forwarded_proto;
  proxy_set_header X-Forwarded-Host \$http_x_forwarded_host; } }
EOF
}
tier_edge a1 "" $WIP:8080
tier_edge b1 "" ${IP[b2]}:80;  tier_inner b2 "" $WIP:8080
tier_edge c1 "" ${IP[c2]}:80;  tier_inner c2 "" ${IP[c3]}:80; tier_inner c3 "" $WIP:8080
for t in a1 b1 b2 c1 c2 c3; do
  docker run -d --name ${VV}-$t --network $NET --ip ${IP[$t]} -v "$WORK/$t.conf:/etc/nginx/conf.d/default.conf:ro" nginx:1.30 >/dev/null
done
for c in cl1 cl2; do docker run -d --name ${VV}-$c --network $NET --ip ${IP[$c]} nginx:1.30 sleep 3600 >/dev/null; done

mkdir -p "$WORK/wrapper/App_Data/Parameters"
echo '{"Dbms":"PostgreSQL","Provider":"Local","UserConnectionString":"Server=vv231-none;Database=x;UID=x;PWD=x","SqlCommandTimeOut":30}' > "$WORK/wrapper/App_Data/Parameters/Rds.json"

# start_wrapper '<General.json に足す JSON の断片>' [URLS]
start_wrapper() {
  docker rm -f ${VV}-wrapper >/dev/null 2>&1
  rm -rf "$WORK/wrapper/App_Data/Wrapper"
  cat > "$WORK/wrapper/App_Data/Parameters/General.json" <<EOF
{"Enabled":true,"Issuer":"http://localhost:$PORT/","PleasanterUrl":"http://${VV}-echo:8080/","TenantId":1,"AllowDevelopmentHttp":true,
 "LoginModes":["PleasanterSession"],"PleasanterSession":{"AllowInternalHttp":true},
 "Clients":[{"ClientId":"vv231","DisplayName":"rig","RedirectUris":["http://localhost:18299/cb"]}]$1}
EOF
  docker run -d ${E2E_WRAPPER_USER:+--user $E2E_WRAPPER_USER -e HOME=/tmp} --name ${VV}-wrapper --network $NET --ip $WIP -v "$WORK/wrapper:/app" -w /app \
    -e ASPNETCORE_ENVIRONMENT=Development -e ASPNETCORE_URLS="${2:-http://0.0.0.0:8080}" -e DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    mcr.microsoft.com/dotnet/sdk:10.0 dotnet VehicleVision.PleasanterTools.McpOAuthWrapper.dll >/dev/null
  for i in $(seq 1 40); do
    [ "$(docker inspect -f '{{.State.Running}}' ${VV}-wrapper 2>/dev/null)" != true ] && return 1
    docker exec ${VV}-cl1 curl -s -o /dev/null -w '%{http_code}' -H "Host: $HOSTHDR" http://$WIP:8080/health/live 2>/dev/null | grep -q 200 && return 0
    sleep 1
  done
  return 1
}

AUTH="/connect/authorize?client_id=vv231&response_type=code&scope=mcp&redirect_uri=http%3A%2F%2Flocalhost%3A18299%2Fcb&state=s&resource=http%3A%2F%2Flocalhost%3A$PORT%2Fmcp&code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
# via <client> <entry ip> [追加ヘッダー...] : 認可要求 → 本人確認（Cookie を付けて /account/pleasanter）まで通し、上流が受けた XFF を返す。
via() {
  local client=$1 entry=$2; shift 2
  local hdr=(); for h in "$@"; do hdr+=(-H "$h"); done
  local loc
  loc=$(docker exec ${VV}-$client curl -s -o /dev/null -D - -H "Host: $HOSTHDR" "${hdr[@]}" "http://$entry$AUTH" | tr -d '\r' | awk 'tolower($1)=="location:"{print $2}')
  case "$loc" in /account/pleasanter*) ;; *) echo "BAD-LOCATION:$loc"; return ;; esac
  docker exec ${VV}-$client curl -s -o /dev/null -H "Host: $HOSTHDR" "${hdr[@]}" -H "Cookie: .AspNetCore.Cookies=x; Pleasanter_SessionGuid=y" "http://$entry$loc"
  sleep 0.3
  docker logs ${VV}-echo 2>&1 | grep 'URI=/api/users/get' | tail -1 | sed -E 's/^XFF=\[([^]]*)\].*/\1/'
}
status() { local client=$1 entry=$2; shift 2; local hdr=(); for h in "$@"; do hdr+=(-H "$h"); done
  docker exec ${VV}-$client curl -s -o /dev/null -w '%{http_code}' -H "Host: $HOSTHDR" "${hdr[@]}" "http://$entry$AUTH"; }
# burst <client> <entry> <回数> : 認可要求を連続で送り 429 の数を返す。
burst() { local n=0; for i in $(seq 1 $3); do [ "$(status $1 $2)" = 429 ] && n=$((n+1)); done; echo $n; }

NETS='"TrustedProxyNetworks":["10.253.231.0/25"]'
echo "=== 0. 既定（未設定）の挙動: 転送ヘッダーは信頼されず、ラッパーに見える IP は直近の接続元 ==="
start_wrapper '' || { echo "ラッパーが起動しない"; docker logs ${VV}-wrapper 2>&1 | tail -20; exit 1; }
ok "未設定: 直接接続 → 上流へ渡す XFF は付かない（従来どおり渡さない。上流のログでは -）" "$(via cl1 $WIP:8080 'X-Forwarded-For: 203.0.113.9')" "-"
echo "--- 警告ログ（転送ヘッダーを受けたが信頼していない。直近の接続元が出る）"
docker logs ${VV}-wrapper 2>&1 | grep -i "転送ヘッダーを受信" | head -1

echo "=== 1. 従来の設定（TrustedProxyAddresses だけ・段数 1）は変わらない ==="
start_wrapper ',"TrustedProxyAddresses":["'${IP[a1]}'","'${IP[b2]}'","'${IP[c3]}'"]' || exit 1
ok "1 段（IP 一覧）: 実 IP = クライアント" "$(via cl1 ${IP[a1]}:80)" "${IP[cl1]}"
ok "2 段（IP 一覧・段数 1）: 実 IP = 1 段目のプロキシ（利用者に届かない）" "$(via cl1 ${IP[b1]}:80)" "${IP[b1]}"
ok "3 段（IP 一覧・段数 1）: 実 IP = 2 段目のプロキシ" "$(via cl1 ${IP[c1]}:80)" "${IP[c2]}"

echo "=== 2. CIDR + 段数 ==="
for limit in 1 2 3; do
  start_wrapper ",$NETS,\"ForwardLimit\":$limit" || { echo "起動失敗 limit=$limit"; docker logs ${VV}-wrapper 2>&1 | tail -5; exit 1; }
  ok "CIDR 段数$limit: 1 段" "$(via cl1 ${IP[a1]}:80)" "${IP[cl1]}"
  e2=${IP[cl1]}; [ $limit -lt 2 ] && e2=${IP[b1]}
  ok "CIDR 段数$limit: 2 段" "$(via cl1 ${IP[b1]}:80)" "$e2"
  e3=${IP[cl1]}; [ $limit -eq 1 ] && e3=${IP[c2]}; [ $limit -eq 2 ] && e3=${IP[c1]}
  ok "CIDR 段数$limit: 3 段" "$(via cl1 ${IP[c1]}:80)" "$e3"
done

echo "=== 3. 偽装（段数 3、CIDR）==="
ok "信頼するネットワーク内の偽の XFF を付けても、実 IP はクライアント（3 段）" "$(via cl1 ${IP[c1]}:80 'X-Forwarded-For: 10.253.231.77')" "${IP[cl1]}"
ok "偽の X-Forwarded-Proto: https / Host を付けても外側が上書き。認可要求が通る" "$(via cl1 ${IP[c1]}:80 'X-Forwarded-Proto: https' 'X-Forwarded-Host: evil.example')" "${IP[cl1]}"
ok "信頼外（クライアント）から直接ラッパーへ偽の XFF: 渡る IP はクライアント自身" "$(via cl1 $WIP:8080 'X-Forwarded-For: 203.0.113.9' 'X-Forwarded-Proto: https' 'X-Forwarded-Host: evil.example')" "${IP[cl1]}"
ok "信頼外から直接、信頼ネットワークの IP を名乗る XFF: 渡る IP はクライアント自身" "$(via cl1 $WIP:8080 'X-Forwarded-For: 10.253.231.11')" "${IP[cl1]}"

echo "=== 4. 一部だけ信頼（c1 の .31 を除く /29 = .32-.39）: 辿りは信頼外で止まる ==="
start_wrapper ',"TrustedProxyNetworks":["10.253.231.32/29"],"ForwardLimit":5' || exit 1
ok "3 段: 外側 c1 (.31) は信頼外なので c1 の IP で止まる" "$(via cl1 ${IP[c1]}:80)" "${IP[c1]}"

echo "=== 5. 試行制限（OAuth の入口 30 回/分）が実 IP ごとに効く ==="
start_wrapper ",$NETS,\"ForwardLimit\":1" || exit 1
b=$(burst cl1 ${IP[b1]}:80 35); ok "2 段・段数 1: cl1 が 35 回 → 429 が出る" "$([ "$b" -ge 4 ] && echo yes || echo no)" yes
ok "2 段・段数 1: 別のクライアント cl2 も同じ実 IP（b1）として巻き込まれる" "$(status cl2 ${IP[b1]}:80)" 429
start_wrapper ",$NETS,\"ForwardLimit\":2" || exit 1
b=$(burst cl1 ${IP[b1]}:80 35); ok "2 段・段数 2: cl1 が 35 回 → 429 が出る" "$([ "$b" -ge 4 ] && echo yes || echo no)" yes
ok "2 段・段数 2: 別のクライアント cl2 は影響を受けない" "$(status cl2 ${IP[b1]}:80)" 302
ok "2 段・段数 2: 偽の XFF でクライアントを装っても cl1 の上限を逃れられない（cl1 のまま）" "$(status cl1 ${IP[b1]}:80 'X-Forwarded-For: 203.0.113.99')" 429

echo "=== 6. デュアルスタック（IPv4 射影アドレスの接続元）でも CIDR が効く ==="
start_wrapper ",$NETS,\"ForwardLimit\":2" 'http://[::]:8080' || { echo "dual 起動失敗"; docker logs ${VV}-wrapper 2>&1 | tail -5; exit 1; }
ok "dual: 2 段・段数 2" "$(via cl1 ${IP[b1]}:80)" "${IP[cl1]}"
ok "dual: 信頼外から直接の偽装" "$(via cl1 $WIP:8080 'X-Forwarded-For: 10.253.231.11')" "${IP[cl1]}"

echo "=== 7. 起動時の拒否 ==="
for extra in ',"TrustedProxyNetworks":["0.0.0.0/0"]' ',"TrustedProxyNetworks":["::/0"]' ',"TrustedProxyNetworks":["10.0.0.0"]' ',"TrustedProxyNetworks":["10.0.0.0/8"],"ForwardLimit":0' ',"TrustedProxyNetworks":["10.0.0.0/8"],"ForwardLimit":11' ',"ForwardLimit":3' ',"TrustedProxyNetworks":"10.0.0.0/8"'; do
  if start_wrapper "$extra"; then r=起動した; else r=起動しない; fi
  ok "拒否: $extra" "$r" "起動しない"
  docker logs ${VV}-wrapper 2>&1 | grep -E "InvalidOperationException" | head -1 | cut -c1-200
done
echo "=== 結果: 合格 $PASS、不合格 $FAIL ==="
[ $FAIL -eq 0 ]
