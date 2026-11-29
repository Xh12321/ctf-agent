#!/usr/bin/env bash
# 一键把 ctf-agent 后端+前端交给 systemd（崩溃自动拉起，不依赖 Cursor shell）。
# 用法: scripts/ctfagent-up.sh
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
"$REPO/scripts/ctfagent-backend.sh" install
"$REPO/scripts/ctfagent-frontend.sh" install
echo
echo "[*] 浏览器地址用：scripts/ctfagent-panel.sh 或 cd backend && python3 -m ctfagent.panel"
echo "[*] 之后不要在 Cursor shell 里再跑 python -m ctfagent.main / npm run dev"
