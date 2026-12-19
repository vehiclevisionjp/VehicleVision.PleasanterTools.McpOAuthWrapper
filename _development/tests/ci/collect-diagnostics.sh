#!/usr/bin/env bash
# 通し確認が失敗したときの診断を、成果物として残すために集める。秘密が出ないように、scrub.cjs で伏せる。
# 使い方: bash collect-diagnostics.sh <mode> <workdir> <outdir>
#   <outdir> に、コンテナの一覧（containers.txt）と、各コンテナのログの末尾（<コンテナ名>.log）を置く。
#   対象は、そのモードの接頭辞で始まるコンテナだけ。ログは、秘密を連想させる語を含む行を捨て、乱数で作った秘密の値と長い文字列を伏せる。
#   ブラウザーのスクリーンショット・トレースは採らない（画面に入力した値や API キーが写り得るため）。通し確認の出力（e2e.log）は、呼び出し側が scrub.cjs を通して残す。
set -uo pipefail
export MSYS_NO_PATHCONV=1
HERE="$(cd "$(dirname "$0")" && pwd -W 2>/dev/null || pwd)"
MODE="${1:?mode を指定してください}"
W="$(cd "${2:?workdir を指定してください}" && pwd -W 2>/dev/null || pwd)"
OUT="${3:?outdir を指定してください}"
case "$MODE" in
  idp-mode) PFX=vv214 ;;
  saml-mode) PFX=vv255 ;;
  password-mode) PFX=vv216 ;;
  auto-issue) PFX=vv216 ;;
  access-rules) PFX=vv213 ;;
  rate-limit) PFX=vv250 ;;
  apikey-issuer) PFX=vv215 ;;
  login-reuse) PFX=vv212 ;;
  *) echo "unknown mode: $MODE" >&2; exit 2 ;;
esac
mkdir -p "$OUT"
docker ps -a --filter "name=^${PFX}-" --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}' > "$OUT/containers.txt" 2>&1
for c in $(docker ps -a --filter "name=^${PFX}-" --format '{{.Names}}'); do
  docker logs --tail 300 "$c" 2>&1 | node "$HERE/scrub.cjs" "$W" --logs > "$OUT/$c.log" || true
done
ls -l "$OUT"
