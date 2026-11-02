#!/usr/bin/env bash
# 托管镜像入口：容器一启动就跑 Agent，自行拉题开打。
# 密钥只从运行时环境变量读取，镜像内不内置。
set -euo pipefail

export CTF_AGENT_HOSTED="${CTF_AGENT_HOSTED:-1}"
export CTF_AGENT_LLM_GATEWAY="${CTF_AGENT_LLM_GATEWAY:-1}"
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

cd /opt/ctf-agent/backend

if [[ -z "${DEEPSEEK_API_KEY:-}" && -n "${ANTHROPIC_AUTH_TOKEN:-}" ]]; then
  export DEEPSEEK_API_KEY="${ANTHROPIC_AUTH_TOKEN}"
fi
if [[ -z "${ANTHROPIC_AUTH_TOKEN:-}" && -n "${DEEPSEEK_API_KEY:-}" ]]; then
  export ANTHROPIC_AUTH_TOKEN="${DEEPSEEK_API_KEY}"
fi

if [[ -z "${DEEPSEEK_API_KEY:-}" ]]; then
  echo "[entrypoint] 警告: 未设置 DEEPSEEK_API_KEY（或 ANTHROPIC_AUTH_TOKEN）。请在平台「运行时环境变量」中填写大模型 Key。" >&2
fi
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
