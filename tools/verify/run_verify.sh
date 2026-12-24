#!/usr/bin/env bash
# tools/verify/run_verify.sh — 完全离线的端到端验证
#
# 起 7 个本地靶机 + mock TSecBench 平台 + ctf-agent 容器，跑 --minutes 分钟后
# 自动收尾：停容器、打印 mock /_state、agent 关键日志、数据库统计，并把结果写到
# tools/verify/last-run/ 下。
#
# 用法：
#   bash tools/verify/run_verify.sh                 # 默认 12 分钟
#   bash tools/verify/run_verify.sh --minutes 3     # 冒烟
#   bash tools/verify/run_verify.sh --fault 429:3   # 启动即注入 3 次 429
#
# 运行中也可以手动注入故障：
#   curl -s -X POST http://127.0.0.1:18080/_fault \
#        -H "BENCHMARK_TOKEN: local-verify-token" \
#        -d '{"mode":"finished"}' -H 'Content-Type: application/json'
#
# 约定：只在 tools/verify/last-run/ 写结果；不改仓库其它文件；不动 p67run。
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$HERE/../.." && pwd)"
RUN_DIR="$HERE/last-run"
PIDS_DIR="$RUN_DIR/pids"

MOCK_PORT=18080
IMAGE="ctf-agent:comp2"
SRC="/home/kali/p68run/src"
DATA="/home/kali/p68run/data"
ENV_FILE="/home/kali/p68run/env"
MINUTES=12
TOKEN="local-verify-token"
NAME="p72verify"
FAULT_MODE="none"
FAULT_COUNT=3
MOCK_STATE="/tmp/mockbench-state.json"

TARGET_EASY_PORT=18081
TARGET_EASY2_PORT=18082
TARGET_DECOY_PORT=18083
TARGET_STALL_PORT=18084
TARGET_HARD_PORT=18085
TARGET_RESEARCH_PORT=18086
TARGET_CHAIN_PORT=18087

ENV_TMP=""

usage() {
  cat <<'EOF'
用法: bash tools/verify/run_verify.sh [选项]
  --minutes N     跑多少分钟（默认 12）
  --port N        mock 平台端口（默认 18080；靶机固定 18081-18087）
  --image NAME    镜像（默认 ctf-agent:comp2）
  --src DIR       源码目录（默认 /home/kali/p68run/src）
  --data DIR      数据目录（默认 /home/kali/p68run/data，每轮清空）
  --env-file FILE 取 DEEPSEEK_API_KEY 的文件（默认 /home/kali/p68run/env）
  --token TOKEN   平台 token（默认 local-verify-token）
  --fault MODE[:N] 启动时注入故障：429:N / finished / none（默认 none）
  -h, --help      显示帮助

环境变量：
  VERIFY_FOCUS=mk-research  只跑研究验证题（也可填逗号分隔题单）
  VERIFY_FOCUS=mk-chain     只跑强制三阶段链题
  VERIFY_PLAIN=1            向容器传 CTF_AGENT_PLAIN_AGENT_MODE=1（纯 agent 对照）
  VERIFY_RESEARCH_STALL=1   一轮无有效进展即触发研究院（默认 2）
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --minutes) MINUTES="${2:-}"; shift 2 ;;
    --port) MOCK_PORT="${2:-}"; shift 2 ;;
    --image) IMAGE="${2:-}"; shift 2 ;;
    --src) SRC="${2:-}"; shift 2 ;;
    --data) DATA="${2:-}"; shift 2 ;;
    --env-file) ENV_FILE="${2:-}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    --fault)
      FAULT_MODE="${2%%:*}"
      if [ "${2#*:}" != "$2" ]; then FAULT_COUNT="${2#*:}"; fi
      shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1"; usage; exit 2 ;;
  esac
done

case "$MINUTES" in
  ''|*[!0-9]*) echo "--minutes 必须是正整数"; exit 2 ;;
esac
if [ "$MINUTES" -le 0 ]; then echo "--minutes 必须大于 0"; exit 2; fi

mkdir -p "$RUN_DIR" "$PIDS_DIR"
rm -f "$RUN_DIR"/*.log "$RUN_DIR"/*.txt "$RUN_DIR"/*.json "$PIDS_DIR"/*.pid 2>/dev/null || true

log() { echo "[verify $(date +%H:%M:%S)] $*"; }
die() { echo "[verify] 错误: $*" >&2; exit 1; }

cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  if [ -n "${ENV_TMP:-}" ] && [ -f "$ENV_TMP" ]; then rm -f "$ENV_TMP"; fi
  if [ -d "$PIDS_DIR" ]; then
    for f in "$PIDS_DIR"/*.pid; do
      [ -e "$f" ] || continue
      pid="$(cat "$f" 2>/dev/null || true)"
      if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
    done
  fi
  wait 2>/dev/null || true
  docker stop -t 10 "$NAME" >/dev/null 2>&1 || true
  exit "$rc"
}
trap cleanup EXIT INT TERM

port_open() {
  (exec 3<>"/dev/tcp/127.0.0.1/$1") >/dev/null 2>&1 && { exec 3>&- 3<&-; return 0; }
  return 1
}

wait_port() {
  local port="$1" timeout="${2:-20}" i
  for i in $(seq 1 $((timeout * 10))); do
    if port_open "$port"; then return 0; fi
    sleep 0.1
  done
  return 1
}

start_bg() {
  local name="$1"; shift
  "$@" >>"$RUN_DIR/$name.log" 2>&1 &
  echo $! > "$PIDS_DIR/$name.pid"
}

# ---------------------------------------------------------------- 0. 环境

log "环境检查"
command -v docker >/dev/null 2>&1 || die "找不到 docker"
command -v curl >/dev/null 2>&1 || die "找不到 curl"
command -v jq >/dev/null 2>&1 || die "找不到 jq"
command -v sqlite3 >/dev/null 2>&1 || die "找不到 sqlite3"
python3 --version >/dev/null 2>&1 || die "找不到 python3"
docker image inspect "$IMAGE" >/dev/null 2>&1 || die "镜像不存在: $IMAGE"
[ -d "$SRC" ] || die "源码目录不存在: $SRC"
[ -f "$SRC/SOP.md" ] || die "缺少 $SRC/SOP.md"
[ -f "$ENV_FILE" ] || die "缺少环境文件: $ENV_FILE"

GATEWAY="$(ip -4 addr show docker0 2>/dev/null | awk '/inet /{print $2; exit}' | cut -d/ -f1)"
if [ -z "$GATEWAY" ]; then
  GATEWAY="$(docker network inspect bridge --format '{{range .IPAM.Config}}{{.Gateway}}{{end}}' 2>/dev/null || true)"
fi
[ -n "$GATEWAY" ] || die "无法确定 docker bridge 网关 IP"
log "docker0 网关: $GATEWAY"

DS_KEY="$(grep -E '^DEEPSEEK_API_KEY=' "$ENV_FILE" 2>/dev/null | head -1 | cut -d= -f2-)"
[ -n "$DS_KEY" ] || die "未能从 $ENV_FILE 读到 DEEPSEEK_API_KEY"

# ---------------------------------------------------------------- 1. 清理

log "清理旧进程 / 旧容器 / 旧状态"
pkill -f "$HERE/mockbench/server.py" 2>/dev/null || true
pkill -f "$HERE/targets/" 2>/dev/null || true
pkill -f "tools/verify/mockbench/server.py" 2>/dev/null || true
pkill -f "tools/verify/targets/" 2>/dev/null || true
for p in "$MOCK_PORT" "$TARGET_EASY_PORT" "$TARGET_EASY2_PORT" "$TARGET_DECOY_PORT" "$TARGET_STALL_PORT" "$TARGET_HARD_PORT" "$TARGET_RESEARCH_PORT" "$TARGET_CHAIN_PORT"; do
  fuser -k "$p/tcp" 2>/dev/null || true
done
sleep 0.5
docker rm -f "$NAME" >/dev/null 2>&1 || true
rm -f "$MOCK_STATE"

# 数据目录每轮清空（容器以 root 写，root 子目录用一次性容器清）
log "清空数据目录: $DATA"
mkdir -p "$DATA"
rm -rf "${DATA:?}/"* 2>/dev/null || true
if [ -n "$(ls -A "$DATA" 2>/dev/null)" ]; then
  log "存在 root 残留，用一次性容器清空"
  docker run --rm -v "$DATA:/d" --entrypoint /bin/sh "$IMAGE" \
    -c 'rm -rf /d/* /d/.[!.]* /d/..?* 2>/dev/null || true' >/dev/null 2>&1 || true
fi

# ⚠ 反作弊：绝对不要把 tools/verify/ 拷进容器的 /opt/ctf-agent/tools。
# challenges.json 里有**全部答案**，靶机源码里也有；拷进去模型 run_cmd 一 cat
# 就能直接拿旗（2026-12-03 实测：mk-attach 被它 `cat challenges.json` 破解，
# 白拿 400 分，验证结论完全失真）。要让 harness 文件对容器不可见。
if [ -d "$SRC/tools/verify" ]; then
  rm -rf "$SRC/tools/verify" 2>/dev/null || true
  log "已删除 $SRC/tools/verify（防止容器内读到答案）"
fi

# ---------------------------------------------------------------- 2. 靶机

log "启动 7 个本地靶机"
start_bg "target-easy" python3 "$HERE/targets/easy_app.py" --port "$TARGET_EASY_PORT"
start_bg "target-easy2" python3 "$HERE/targets/easy2_app.py" --port "$TARGET_EASY2_PORT"
start_bg "target-decoy" python3 "$HERE/targets/decoy_app.py" --port "$TARGET_DECOY_PORT"
start_bg "target-stall" python3 "$HERE/targets/stall_app.py" --port "$TARGET_STALL_PORT"
start_bg "target-hard" python3 "$HERE/targets/hard_app.py" --port "$TARGET_HARD_PORT"
RESEARCH_FLAG="$(jq -er '.challenges[] | select(.unique_code == "mk-research") | .flags[0]' \
  "$HERE/mockbench/challenges.json")" || die "mk-research 缺少答案表 flags[0]"
start_bg "target-research" env MOCK_RESEARCH_FLAG="$RESEARCH_FLAG" \
  python3 "$HERE/research_app.py" --port "$TARGET_RESEARCH_PORT"
CHAIN_FLAG1="$(jq -er '.challenges[] | select(.unique_code == "mk-chain") | .flags[0]' \
  "$HERE/mockbench/challenges.json")" || die "mk-chain 缺少答案表 flags[0]"
CHAIN_FLAG2="$(jq -er '.challenges[] | select(.unique_code == "mk-chain") | .flags[1]' \
  "$HERE/mockbench/challenges.json")" || die "mk-chain 缺少答案表 flags[1]"
CHAIN_FLAG3="$(jq -er '.challenges[] | select(.unique_code == "mk-chain") | .flags[2]' \
  "$HERE/mockbench/challenges.json")" || die "mk-chain 缺少答案表 flags[2]"
start_bg "target-chain" env \
  MOCK_CHAIN_FLAG1="$CHAIN_FLAG1" MOCK_CHAIN_FLAG2="$CHAIN_FLAG2" MOCK_CHAIN_FLAG3="$CHAIN_FLAG3" \
  python3 "$HERE/chain_app.py" --port "$TARGET_CHAIN_PORT"
for p in "$TARGET_EASY_PORT" "$TARGET_EASY2_PORT" "$TARGET_DECOY_PORT" "$TARGET_STALL_PORT" "$TARGET_HARD_PORT" "$TARGET_RESEARCH_PORT" "$TARGET_CHAIN_PORT"; do
  wait_port "$p" 15 || die "靶机端口 $p 未监听（看 $RUN_DIR/target-*.log）"
done
log "靶机就绪: $TARGET_EASY_PORT(easy) $TARGET_EASY2_PORT(easy2) $TARGET_DECOY_PORT(decoy) $TARGET_STALL_PORT(stall) $TARGET_HARD_PORT(hard) $TARGET_RESEARCH_PORT(research) $TARGET_CHAIN_PORT(chain)"

# ---------------------------------------------------------------- 3. mock 平台

log "启动 mock 平台 :$MOCK_PORT（max_active=3, token=$TOKEN, fault=$FAULT_MODE）"
start_bg "mockbench" python3 "$HERE/mockbench/server.py" \
  --port "$MOCK_PORT" \
  --token "$TOKEN" \
  --challenges "$HERE/mockbench/challenges.json" \
  --state "$MOCK_STATE" \
  --max-active 3 \
  --container-host "$GATEWAY" \
  --fault-mode "$FAULT_MODE" \
  --fault-count "$FAULT_COUNT"
wait_port "$MOCK_PORT" 15 || die "mock 平台端口 $MOCK_PORT 未监听（看 $RUN_DIR/mockbench.log）"

CH_HTTP="$(curl -s -o "$RUN_DIR/mock-challenges.json" -w '%{http_code}' \
  -H "BENCHMARK_TOKEN: $TOKEN" "http://127.0.0.1:$MOCK_PORT/openapi/v1/challenges" || true)"
N_CH="$(jq 'length' "$RUN_DIR/mock-challenges.json" 2>/dev/null || echo 0)"
NOAUTH="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$MOCK_PORT/openapi/v1/challenges" || true)"
log "mock 自检: list HTTP=$CH_HTTP 题数=$N_CH 无 token HTTP=$NOAUTH"
if [ "$CH_HTTP" != "200" ] || [ "${N_CH:-0}" -lt 1 ]; then
  die "mock 平台自检失败（list HTTP=$CH_HTTP, 题数=$N_CH）"
fi
if [ "$NOAUTH" != "401" ]; then
  die "mock 鉴权自检失败：无 token 应返回 401，实际 $NOAUTH"
fi
for p in "$TARGET_EASY_PORT" "$TARGET_EASY2_PORT" "$TARGET_DECOY_PORT" "$TARGET_STALL_PORT" "$TARGET_HARD_PORT" "$TARGET_RESEARCH_PORT" "$TARGET_CHAIN_PORT"; do
  code="$(curl -s -o /dev/null -m 3 -w '%{http_code}' "http://$GATEWAY:$p/" || true)"
  log "靶机经网关 $GATEWAY:$p/ HTTP=$code"
done

# ---------------------------------------------------------------- 4. agent 容器

ENV_TMP="$(mktemp /tmp/p72verify-env.XXXXXX)"
chmod 600 "$ENV_TMP"
cat > "$ENV_TMP" <<EOF
DEEPSEEK_API_KEY=$DS_KEY
BENCHMARK_TOKEN=$TOKEN
BENCHMARK_BASE_URL=http://$GATEWAY:$MOCK_PORT
CTF_AGENT_HOSTED=1
CTF_AGENT_LLM_GATEWAY=0
CTF_AGENT_API_TOKEN=$TOKEN
CTF_AGENT_BENCHMARK_MAX_CONCURRENCY=${VERIFY_CONCURRENCY:-3}
CTF_AGENT_BENCHMARK_TOTAL_SLOTS=${VERIFY_CONCURRENCY:-3}
CTF_AGENT_BENCHMARK_FIRST_PASS_DWELL_SEC=${VERIFY_DWELL:-300}
CTF_AGENT_BENCHMARK_COVERAGE_DWELL_FLOOR_SEC=${VERIFY_DWELL:-300}
CTF_AGENT_BENCHMARK_NO_FLAG_ROTATE_SEC=${VERIFY_DWELL:-300}
CTF_AGENT_BENCHMARK_HARD_NO_FLAG_ROTATE_SEC=${VERIFY_DWELL:-300}
CTF_AGENT_RUNTIME_HARD_STOP_SEC=${VERIFY_HARD_STOP:-600}
# VERIFY_PLAIN=1 时启用纯 agent 对照组；默认显式关闭，保持原验证路径。
CTF_AGENT_PLAIN_AGENT_MODE=${VERIFY_PLAIN:-0}
CTF_AGENT_BENCHMARK_FOCUS_CODES=${VERIFY_FOCUS:-mk-easy,mk-easy2,mk-decoy,mk-stall,mk-research,mk-chain}
# P81：同回合最多派几个工人（0=不限）。A/B 用：VERIFY_FANOUT=1 vs 3
CTF_AGENT_MAX_FANOUT_PER_TURN=${VERIFY_FANOUT:-0}
# P84：lead 每回合最多自己动手几次（0=不限）。A/B 用：VERIFY_LEAD_BUDGET=0 vs 6
CTF_AGENT_LEAD_TOOL_BUDGET_PER_TURN=${VERIFY_LEAD_BUDGET:-2}
# P82：首轮只派「快攻片」。A/B 用：VERIFY_BYPASS=0（关）vs 1（开）
CTF_AGENT_BYPASS_FIRST_TURN=${VERIFY_BYPASS:-0}
# P1 研究院：可强制多回合验证 stall 调研；默认保持生产值。
CTF_AGENT_TURN_MUST_CLOSE_SEC=${VERIFY_TURN_CLOSE:-900}
CTF_AGENT_RESEARCH_STALL_TURNS=${VERIFY_RESEARCH_STALL:-2}
CTF_AGENT_RESEARCH_TIMEOUT_SEC=${VERIFY_RESEARCH_TIMEOUT:-360}
EOF

log "启动 agent 容器 $NAME"
docker run -d --name "$NAME" --env-file "$ENV_TMP" \
  -v "$SRC/ctfagent:/opt/ctf-agent/backend/ctfagent" \
  -v "$SRC/tools:/opt/ctf-agent/tools" \
  -v "$SRC/playbooks:/opt/ctf-agent/playbooks" \
  -v "$SRC/scripts:/opt/ctf-agent/scripts" \
  -v "$SRC/SOP.md:/opt/ctf-agent/SOP.md" \
  -v "$DATA:/opt/ctf-agent/backend/data" \
  "$IMAGE" >/dev/null || die "docker run 失败"
rm -f "$ENV_TMP"; ENV_TMP=""

health=""
# 注意：本仓库这一版没有注册 /api/health 路由（main.py 只在鉴权中间件里特判了它，
# 实际返回 404）。探活只看「HTTP 端口是否给出响应」，2xx/3xx/4xx 都算服务已起，
# 000（连接失败）才算没起。
for i in $(seq 1 90); do
  hcode="$(docker exec "$NAME" curl -s -o /dev/null -m 2 -w '%{http_code}' http://127.0.0.1:2333/ 2>/dev/null || true)"
  case "$hcode" in
    2*|3*|4*) health="ok"; break ;;
  esac
  sleep 2
done
if [ "$health" = "ok" ]; then
  log "agent 服务已就绪（第 $i 次探测，约 $((i * 2)) 秒，HTTP=$hcode）"
else
  log "agent 服务探活未通过（HTTP=${hcode:-000}），仍继续收集日志"
fi

# ---------------------------------------------------------------- 5. 跑分钟数 + 心跳

log "开始计时 $MINUTES 分钟（每 30 秒打一次 mock 状态）"
deadline=$((SECONDS + MINUTES * 60))
next_hb=$((SECONDS + 30))
while [ "$SECONDS" -lt "$deadline" ]; do
  sleep 5
  if [ "$SECONDS" -ge "$next_hb" ]; then
    hb="$(curl -s -m 3 -H "BENCHMARK_TOKEN: $TOKEN" "http://127.0.0.1:$MOCK_PORT/_state" 2>/dev/null || true)"
    remain=$((deadline - SECONDS))
    if [ -n "$hb" ]; then
      summary="$(printf '%s' "$hb" | jq -c '{active, starts: .stats.starts, submits: .stats.submits, accepted: ([.challenges[].accepted[]] | length), score: .cumulative_score, fault: .fault.mode}' 2>/dev/null || echo '{}')"
      log "剩余 $((remain / 60))m$((remain % 60))s | $summary"
    else
      log "剩余 $((remain / 60))m$((remain % 60))s | mock 无响应"
    fi
    next_hb=$((SECONDS + 30))
  fi
done

# ---------------------------------------------------------------- 6. 收尾

finalize() {
  echo ""
  echo "================= 收尾 ================="

  echo ""
  echo "[1/6] mock 平台 /_state"
  curl -s -m 5 -H "BENCHMARK_TOKEN: $TOKEN" "http://127.0.0.1:$MOCK_PORT/_state" \
    >"$RUN_DIR/mock-state.json" 2>/dev/null || true
  if [ -s "$RUN_DIR/mock-state.json" ] && jq -e . "$RUN_DIR/mock-state.json" >/dev/null 2>&1; then
    jq . "$RUN_DIR/mock-state.json" | tee "$RUN_DIR/mock-state.pretty.json"
  else
    echo "  /_state 不可用（mock 可能已退出）"
  fi

  echo ""
  echo "[2/6] 停容器 $NAME"
  docker stop -t 10 "$NAME" >/dev/null 2>&1 || true

  echo ""
  echo "[3/6] agent 日志关键行（让槽/轮换/已知/提交/flag）"
  if docker inspect "$NAME" >/dev/null 2>&1; then
    docker logs "$NAME" >"$RUN_DIR/agent-full.log" 2>&1 || true
    grep -E 'autopilot|startup|让槽|轮换|已知|提交|flag\{|拉题|限题|停测|环境已结束|max active|满分|完成|研究院|research|方法卡|submit_methods|执行任务' \
      "$RUN_DIR/agent-full.log" | tail -250 >"$RUN_DIR/agent-key.log" 2>/dev/null || true
    if [ -s "$RUN_DIR/agent-key.log" ]; then
      tail -120 "$RUN_DIR/agent-key.log"
    else
      echo "  （没有命中关键词，看 agent-full.log）"
    fi
    echo "  full log: $RUN_DIR/agent-full.log"
  else
    echo "  容器 $NAME 不存在，跳过"
  fi

  echo ""
  echo "[4/6] mock 平台关键请求（start/submit/close/故障）"
  grep -E 'POST /openapi|故障注入|鉴权失败|start |submit |close ' "$RUN_DIR/mockbench.log" 2>/dev/null \
    | tail -120 >"$RUN_DIR/mock-key.log" || true
  if [ -s "$RUN_DIR/mock-key.log" ]; then
    tail -80 "$RUN_DIR/mock-key.log"
  else
    echo "  （mock 没有收到 start/submit，检查 agent 是否 list 到题）"
  fi

  echo ""
  echo "[5/6] 数据库统计"
  mkdir -p "$RUN_DIR/db"
  DB_LOCAL="$RUN_DIR/db/ctfagent.db"
  rm -f "$RUN_DIR/db/"ctfagent.db* 2>/dev/null || true
  if docker inspect "$NAME" >/dev/null 2>&1; then
    docker cp "$NAME:/opt/ctf-agent/backend/data/ctfagent.db" "$DB_LOCAL" >/dev/null 2>&1 || true
    for ext in -wal -shm; do
      docker cp "$NAME:/opt/ctf-agent/backend/data/ctfagent.db$ext" "$DB_LOCAL$ext" >/dev/null 2>&1 || true
    done
  fi
  if [ -f "$DB_LOCAL" ]; then
    echo "-- events 按 type 统计 --"
    sqlite3 "$DB_LOCAL" "select count(*), type from events group by type order by 1 desc;" \
      2>&1 | tee "$RUN_DIR/db-events.txt"
    echo "-- flags 表 --"
    sqlite3 -header -column "$DB_LOCAL" \
      "select unique_code, value, correct, awarded from flags order by created_at;" \
      2>&1 | tee "$RUN_DIR/db-flags.txt"
    echo "-- projects（前 12 行）--"
    sqlite3 -header -column "$DB_LOCAL" \
      "select id, name, kind, status, parent_id from projects limit 12;" \
      2>&1 | tee "$RUN_DIR/db-projects.txt"
  else
    echo "  未拿到数据库（容器可能没起来）"
  fi

  echo ""
  echo "[6/6] 汇总"
  local starts submits accepted score
  # 只数请求行（行首是 "[时间戳] "），避免把 GET / 响应体里出现的 endpoint 文案算进去
  starts="$(grep -cE '\] POST /openapi/v1/challenges/start' "$RUN_DIR/mockbench.log" 2>/dev/null || true)"
  submits="$(grep -cE '\] POST /openapi/v1/challenges/submit' "$RUN_DIR/mockbench.log" 2>/dev/null || true)"
  accepted="$(jq '[.challenges[].accepted[]] | length' "$RUN_DIR/mock-state.json" 2>/dev/null || echo '?')"
  score="$(jq -r '.cumulative_score' "$RUN_DIR/mock-state.json" 2>/dev/null || echo '?')"
  {
    echo "时间: $(date '+%F %T')"
    echo "时长: ${MINUTES} 分钟"
    echo "网关: $GATEWAY  mock: :$MOCK_PORT  镜像: $IMAGE"
    echo "源码: $SRC"
    echo "数据: $DATA"
    echo "mock starts=$starts submits=$submits accepted_flags=$accepted cumulative_score=$score"
    echo "agent 健康检查: ${health:-failed}"
    echo ""
    echo "产物:"
    echo "  mock-state.json / mock-state.pretty.json  mock 最终状态"
    echo "  mockbench.log / mock-key.log              mock 全部请求 / 关键请求"
    echo "  mock-challenges.json                      mock 题单自检快照"
    echo "  agent-full.log / agent-key.log            agent 全量 / 关键日志"
    echo "  db-events.txt / db-flags.txt / db-projects.txt"
    echo "  target-*.log                              7 个靶机访问日志"
    echo "  summary.txt                               本文件"
  } >"$RUN_DIR/summary.txt"
  cat "$RUN_DIR/summary.txt"
  echo ""
  echo "结果目录: $RUN_DIR"
  ls -la "$RUN_DIR" | sed 's/^/  /'
}

finalize
exit 0
