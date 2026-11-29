#!/usr/bin/env bash
# ctf-agent 后端解释器选择：优先仓库 .venv（依赖齐全），否则回退系统 python3。
#
# 为什么需要它：systemd unit 里写死 /usr/bin/python3 时，系统解释器不一定
# 装了 pydantic_settings/httpx 等依赖（本机实测就缺 pydantic_settings，
# 服务每 3 秒崩一次触发 systemd start-limit-hit）。而仓库 .venv 是
# requirements.txt 的权威环境。这里做一次有日志的选择，避免"服务起不来但
# 看不出原因"。
set -u
REPO="$(cd "$(dirname "$0")/.." && pwd)"
VENV_PY="$REPO/.venv/bin/python"
SYS_PY="/usr/bin/python3"

pick() {
  if [ -x "$VENV_PY" ] && "$VENV_PY" -c 'import pydantic_settings, fastapi, httpx' 2>/dev/null; then
    echo "$VENV_PY"
    return 0
  fi
  if "$SYS_PY" -c 'import pydantic_settings, fastapi, httpx' 2>/dev/null; then
    echo "$SYS_PY"
    return 0
  fi
  echo ""
  return 1
}

PY="$(pick)" || {
  echo "[run-backend] 找不到可用的 Python 解释器（venv 与系统都缺依赖）" >&2
  echo "[run-backend] 修复: cd $REPO && python3 -m venv .venv && .venv/bin/pip install -r backend/requirements.txt" >&2
  exit 78
}

echo "[run-backend] 解释器: $PY ($($PY -V 2>&1))"
exec "$PY" -m ctfagent.main