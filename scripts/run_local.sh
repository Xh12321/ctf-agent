#!/usr/bin/env bash
# 本地起 ctf-agent 后端（venv + DNS 覆盖）。
#
# 两个环境要点（都是排障踩出来的）：
# 1. 用仓库 .venv 的 Python：系统 3.14 缺 pydantic_core 等依赖。
# 2. httpx/httpcore 在 Python 3.14 上有兼容 bug（httpcore 1.0.7 的
#    `setattr(typing.Union, "__module__", ...)` 会抛 AttributeError），
#    症状是所有 http_request 返回 status=0，看着像"没网"。
#    已在 ctfagent/__init__.py 里用 pyhhtpfix 打补丁，无需换 Python 版本。
# 3. 系统 /etc/resolv.conf 为空时，用 LD_PRELOAD 的 DNS 回退（Node/Python 都生效）。
set -u
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PY="$REPO/.venv/bin/python"
[ -x "$PY" ] || PY=/usr/bin/python3

if [ -f /tmp/dnsfix.so ]; then
  export LD_PRELOAD=/tmp/dnsfix.so
  export CTF_DNS_SERVERS="${CTF_DNS_SERVERS:-223.5.5.5,192.168.177.2}"
fi
export CTF_AGENT_DNS_OVERRIDE="${CTF_AGENT_DNS_OVERRIDE:-223.5.5.5}"

mkdir -p "$REPO/backend/data/logs"
cd "$REPO/backend" || exit 1
exec "$PY" -m ctfagent.main