#!/usr/bin/env bash
# 托管镜像入口：容器一启动就跑 Agent，自行拉题开打。
# 密钥只从运行时环境变量读取，镜像内不内置。
set -euo pipefail

export CTF_AGENT_HOSTED="${CTF_AGENT_HOSTED:-1}"
export CTF_AGENT_HOST="${CTF_AGENT_HOST:-0.0.0.0}"
export PYTHONUNBUFFERED="${PYTHONUNBUFFERED:-1}"
export HOME="${HOME:-/root}"
export PATH="/opt/ctf-agent/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH}"
export PI_TELEMETRY="${PI_TELEMETRY:-0}"
export PI_SKIP_VERSION_CHECK="${PI_SKIP_VERSION_CHECK:-1}"
export PI_OFFLINE="${PI_OFFLINE:-1}"
export CTF_AGENT_PI_BIN="${CTF_AGENT_PI_BIN:-pi}"
export CTF_AGENT_PI_PROVIDER="${CTF_AGENT_PI_PROVIDER:-deepseek}"
export CTF_AGENT_PI_MODEL="${CTF_AGENT_PI_MODEL:-deepseek-flash}"
# 平台托管资源：8C16G；Pi 进程有界，避免多容器任务超额启动。
export CTF_AGENT_BENCHMARK_MAX_CONCURRENCY="${CTF_AGENT_BENCHMARK_MAX_CONCURRENCY:-3}"
export CTF_AGENT_MAX_CTF_CONCURRENCY="${CTF_AGENT_MAX_CTF_CONCURRENCY:-3}"
export CTF_AGENT_BENCHMARK_TOTAL_SLOTS="${CTF_AGENT_BENCHMARK_TOTAL_SLOTS:-3}"
export CTF_AGENT_CLAUDE_SPAWN_MAX_CONCURRENT="${CTF_AGENT_CLAUDE_SPAWN_MAX_CONCURRENT:-32}"

cd /opt/ctf-agent/backend

# 知识种子库落位：镜像里带的是「只含 memory」的种子库，容器首次启动时拷过去。
# 已有 data/ctfagent.db（比如挂载了持久卷）则不动，避免覆盖现场沉淀。
mkdir -p /opt/ctf-agent/backend/data/workspaces \
         /opt/ctf-agent/backend/data/loot \
         /opt/ctf-agent/backend/data/reports \
         /opt/ctf-agent/backend/data/logs
if [[ ! -f /opt/ctf-agent/backend/data/ctfagent.db && -f /opt/ctf-agent/seed/ctfagent.db ]]; then
  # 旧库残留的 -wal/-shm 必须一起清掉，否则新库配旧 shm 会 "database disk image is malformed"
  rm -f /opt/ctf-agent/backend/data/ctfagent.db-wal /opt/ctf-agent/backend/data/ctfagent.db-shm
  cp /opt/ctf-agent/seed/ctfagent.db /opt/ctf-agent/backend/data/ctfagent.db
  echo "[entrypoint] 已载入知识种子库（跨场 lesson/episode，无历史战况）"
fi

if [[ -z "${DEEPSEEK_API_KEY:-}" && -n "${ANTHROPIC_AUTH_TOKEN:-}" ]]; then
  export DEEPSEEK_API_KEY="${ANTHROPIC_AUTH_TOKEN}"
fi
if [[ -z "${ANTHROPIC_AUTH_TOKEN:-}" && -n "${DEEPSEEK_API_KEY:-}" ]]; then
  export ANTHROPIC_AUTH_TOKEN="${DEEPSEEK_API_KEY}"
fi

if [[ -z "${DEEPSEEK_API_KEY:-}" ]]; then
  echo "[entrypoint] 警告: 未设置 DEEPSEEK_API_KEY（或 ANTHROPIC_AUTH_TOKEN）。请在平台「运行时环境变量」中填写大模型 Key。" >&2
fi

# 托管沙箱不允许公网直连：不探测公网，固定使用平台白名单 DeepSeek 网关。
export CTF_AGENT_PI_BASE_URL="${CTF_AGENT_PI_BASE_URL:-http://api.deepseek.com.tsecbench.gw/v1}"
export CTF_AGENT_LLM_GATEWAY=1
echo "[entrypoint] 模型出口固定为平台白名单 http://api.deepseek.com.tsecbench.gw/v1（不探测公网）"
if [[ -z "${BENCHMARK_TOKEN:-}" || -z "${BENCHMARK_BASE_URL:-}" ]]; then
  echo "[entrypoint] 提示: 等待平台注入 BENCHMARK_TOKEN / BENCHMARK_BASE_URL。" >&2
fi

/opt/ctf-agent/venv/bin/python - <<'PY'
from ctfagent.agents.pi_runtime import ensure_pi_agent_dir
p = ensure_pi_agent_dir(hosted=True)
print(f"[entrypoint] Pi 配置已写入 {p}")
PY

echo "[entrypoint] ctf-agent 托管启动"
exec /opt/ctf-agent/venv/bin/python -m ctfagent.main
