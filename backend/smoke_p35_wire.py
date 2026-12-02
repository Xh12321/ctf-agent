"""P35-1 真实接线冒烟：走 run_shell（不是直接调 shim）验证 curl 被观测到。"""
import asyncio
import os
import sys

sys.path.insert(0, ".")
from ctfagent.exec.runner import run_shell
from ctfagent.http_trace import read_new, trace_path


class _Decision:
    allow = True
    reason = ""
    category = ""


class _Guard:
    objective = None
    allowed_secrets: set = set()

    def check_command(self, command):
        return _Decision()


async def main():
    pid = "p_wire_smoke"
    tr = trace_path(pid)
    os.makedirs(os.path.dirname(str(tr)), exist_ok=True)
    if tr.exists():
        tr.unlink()
    ws = os.path.dirname(str(tr))
    res = await run_shell(
        "curl -s -o /dev/null -w 'HTTP %{http_code}\\n' http://127.0.0.1:2333/EZRbyFAf/login",
        cwd=ws, guard=_Guard(), project_id=pid,
    )
    print("exit:", res.exit_code, "| stdout:", (res.stdout or "").strip()[:80])
    print("stderr:", (res.stderr or "").strip()[:200])
    recs = read_new(tr, 0)
    print("trace 记录条数:", len(recs))
    for r in recs:
        print("  ", r)
    import shutil
    shutil.rmtree(ws, ignore_errors=True)


asyncio.run(main())
