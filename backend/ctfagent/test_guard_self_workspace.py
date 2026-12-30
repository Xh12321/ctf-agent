"""守卫误伤收敛：自己的工作区可读、本地 sqlite 复刻不算"对目标的破坏"。

依据（2026-12 那一轮，92 次拦截里 61 次纯误伤）：
- 53 次"疑似读取本机敏感数据"—— 触发命令是 `ls -la /opt/ctf-agent/backend/data/workspaces/p_xxx`，
  也就是 **agent 列自己的工作区**；工作区本来就长在 `backend/data/` 下面。
- 8 次"破坏性操作（INSERT INTO）"—— 触发命令是离线 sqlite 复刻数据，代码里还有目标 IP 时才算打目标。
"""
from __future__ import annotations

from pathlib import Path

from ctfagent.exec.guard import (
    _local_sqlite_work,
    sensitive_local_read_reason,
    target_destructive_reason,
)

REPO = Path(__file__).resolve().parents[2]
WS = "/opt/ctf-agent/backend/data/workspaces/p_demo"


def test_own_workspace_is_readable():
    assert sensitive_local_read_reason(f"ls -la {WS}", workspace_dir=WS) == ""
    assert sensitive_local_read_reason(f"cat {WS}/FINDINGS.md", workspace_dir=WS) == ""
    assert sensitive_local_read_reason(f"grep -n flag {WS}/raw/*.txt", workspace_dir=WS) == ""


def test_own_workspace_relative_form_is_readable():
    assert sensitive_local_read_reason(
        "cat workspaces/p_demo/handoff.md", workspace_dir=WS
    ) == ""


def test_without_workspace_hint_it_still_blocks_fail_closed():
    assert sensitive_local_read_reason(f"cat {WS}/FINDINGS.md")


def test_other_project_workspace_stays_blocked():
    other = "/opt/ctf-agent/backend/data/workspaces/p_other"
    assert sensitive_local_read_reason(f"ls -la {other}", workspace_dir=WS)


def test_own_db_and_env_stay_blocked_even_with_workspace_hint():
    assert sensitive_local_read_reason(
        "cat /opt/ctf-agent/backend/data/ctfagent.db", workspace_dir=WS
    )
    assert sensitive_local_read_reason("cat /opt/ctf-agent/.env", workspace_dir=WS)
    # 同一个命令里既读自己、又读平台库：剥掉自己的路径后仍然命中
    assert sensitive_local_read_reason(
        f"cat {WS}/FINDINGS.md /opt/ctf-agent/backend/data/ctfagent.db", workspace_dir=WS
    )


def test_env_and_proc_environ_stay_blocked():
    assert sensitive_local_read_reason("env", workspace_dir=WS)
    assert sensitive_local_read_reason("cat /proc/self/environ", workspace_dir=WS)


def test_local_sqlite_rehearsal_is_not_destructive():
    cmd = (
        "python3 - <<'PY'\nimport sqlite3\n"
        "con = sqlite3.connect('sim.db')\n"
        "con.execute('CREATE TABLE flagparts(seg TEXT)')\n"
        "con.execute(\"INSERT INTO flagparts VALUES('f')\")\nPY"
    )
    assert _local_sqlite_work(cmd) is True
    assert target_destructive_reason(cmd) is None


def test_sql_write_with_a_network_target_is_still_blocked():
    cmd = "curl 'http://10.0.0.5/search?q=x%27;INSERT INTO t VALUES(1)--'"
    assert _local_sqlite_work(cmd) is False
    assert target_destructive_reason(cmd)


def test_other_destructive_families_are_untouched_by_the_sqlite_exemption():
    # 非 sql 族的规则不受影响
    assert target_destructive_reason("curl 'http://10.0.0.5/?action=delete'")
    assert target_destructive_reason("redis-cli -h 10.0.0.5 FLUSHALL")


def test_check_command_passes_the_workspace_hint():
    src = (REPO / "backend/ctfagent/exec/guard.py").read_text(encoding="utf-8")
    i = src.index("def check_command")
    block = src[i:i + 1200]
    assert "sensitive_local_read_reason(cmd, workspace_dir=" in block
