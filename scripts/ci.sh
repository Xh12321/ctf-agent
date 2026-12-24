#!/usr/bin/env bash
# 本地版 CI（与 .github/workflows/ci.yml 同一套检查，2026-12-12）。
# 用法：bash scripts/ci.sh [--fast]
#   --fast 只跑 ruff + 注入预算（15 秒），提交前用
set -uo pipefail
cd "$(dirname "$0")/.."
PY=".venv/bin/python"
[ -x "$PY" ] || PY="python3"
rc=0

echo "== ruff（F821 / F811 / E9） =="
$PY -m ruff check --select F821,F811,E9 backend/ctfagent scripts || rc=1

echo "== 注入块字数上限 =="
PYTHONPATH="$PWD" $PY -m pytest backend/ctfagent/test_injection_budget.py -q || rc=1

if [ "${1:-}" != "--fast" ]; then
  echo "== 后端全量测试 =="
  # 后台跑（nohup）时 test_process_reaper 会误判，这里正常前台跑。
  PYTHONPATH="$PWD" $PY -m pytest backend/ctfagent -q \
    --deselect backend/ctfagent/agents/test_capability_discovery.py::TestSmokeCheck::test_real_repo_smoke_has_no_fail \
    || rc=1
fi

[ $rc -eq 0 ] && echo "== CI 通过 ==" || echo "== CI 失败 =="
exit $rc
