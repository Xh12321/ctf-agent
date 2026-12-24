"""T5 回归：按 CTF_AGENT_CHALLENGE 标记回收孤儿后台进程。

钉死的安全性质：

1. **按标记精确匹配**：不同题的标记互不干扰（find_marked 只看本题）；
2. **kill 只杀目标题**：kill_challenge_procs(code) 不碰其他题的进程，第二次调用返回 0；
3. **自身/祖先永不误杀**：从带标记的父进程里跑 kill_challenge_procs(本题)，父子都活着；
4. **fork/reap 等待**：`bash -c 'sleep &'` 留下的孤儿（父进程已退出、被 init 收养）仍能被
   找到并杀掉，且调用会等到进程真正消失（含 fork→exec 竞态的复扫）。

这些进程都由测试自己 spawn（start_new_session=True），不会碰测试进程本身。
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.process_reaper import (  # noqa: E402
    find_marked,
    kill_challenge_procs,
    mark_env,
    protected_pids,
)

_SLEEP = "import time; time.sleep(60)"


def _spawn_marked(code: str, script: str = _SLEEP) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-c", script],
        env=mark_env(code),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def _wait_marked(code: str, pid: int, timeout: float = 5.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pid in find_marked(code):
            return True
        time.sleep(0.02)
    return False


def _stop(proc: subprocess.Popen) -> None:
    try:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
    except Exception:  # noqa: BLE001
        pass


def _gone(pid: int, timeout: float = 6.0) -> bool:
    """进程是否真的消失；zombie 也算消失（environ 已空，find_marked 不会再返回它）。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            raw = Path(f"/proc/{pid}/stat").read_bytes()
        except OSError:
            return True
        end = raw.rfind(b")")
        fields = raw[end + 2:].split() if end >= 0 else []
        if fields and fields[0] == b"Z":
            return True
        try:
            os.kill(pid, 0)
        except (ProcessLookupError, PermissionError):
            return True
        time.sleep(0.02)
    return False


_PARENT_SCRIPT = """\
import os, subprocess, sys
child, repo, code = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, repo)
r = subprocess.run(
    [sys.executable, child, repo, code],
    capture_output=True, text=True, timeout=300, env=os.environ,
)
sys.stdout.write(r.stdout)
sys.stderr.write(r.stderr)
sys.exit(r.returncode)
"""

_CHILD_SCRIPT = """\
import os, sys
repo, code = sys.argv[1], sys.argv[2]
sys.path.insert(0, repo)
from backend.ctfagent.process_reaper import find_marked, kill_challenge_procs
found = sorted(find_marked(code))
print("FOUND=%s" % (found,))
print("KILLED=%d" % kill_challenge_procs(code))
print("ALIVE=%d" % os.getpid())
if os.getpid() in found:
    sys.exit(3)
"""


def test_marked_isolation_between_projects():
    """两个题的标记互相看不见；全量视图里两者都在。"""
    a = _spawn_marked("t5-iso-a")
    b = _spawn_marked("t5-iso-b")
    try:
        assert _wait_marked("t5-iso-a", a.pid), "A 进程未被标记"
        assert _wait_marked("t5-iso-b", b.pid), "B 进程未被标记"
        assert find_marked("t5-iso-a") == [a.pid]
        assert find_marked("t5-iso-b") == [b.pid]
        assert a.pid not in find_marked("t5-iso-b")
        assert b.pid not in find_marked("t5-iso-a")
        every = find_marked(None)
        assert a.pid in every and b.pid in every
    finally:
        _stop(a)
        _stop(b)


def test_kill_only_reaps_target_project_and_is_idempotent():
    """kill 只杀目标题；别的题毫发无伤；再调用一次返回 0。"""
    victim = _spawn_marked("t5-kill-victim")
    bystander = _spawn_marked("t5-kill-bystander")
    try:
        assert _wait_marked("t5-kill-victim", victim.pid)
        assert _wait_marked("t5-kill-bystander", bystander.pid)

        assert kill_challenge_procs("t5-kill-victim") == 1
        assert victim.wait(timeout=5) == -9, "目标题进程应被 SIGKILL"
        assert victim.pid not in find_marked("t5-kill-victim")
        assert bystander.poll() is None, "其他题进程不能被误杀"
        assert find_marked("t5-kill-bystander") == [bystander.pid]

        # 已经清干净：同一道题再杀一次返回 0，不能把 returncode 计数当“杀掉了”。
        assert kill_challenge_procs("t5-kill-victim") == 0
    finally:
        _stop(victim)
        _stop(bystander)
        kill_challenge_procs("t5-kill-victim")


def test_dry_run_counts_without_killing():
    """dry_run 只点数、不发信号。"""
    proc = _spawn_marked("t5-dry-run")
    try:
        assert _wait_marked("t5-dry-run", proc.pid)
        assert kill_challenge_procs("t5-dry-run", dry_run=True) == 1
        assert proc.poll() is None
        assert find_marked("t5-dry-run") == [proc.pid]
        assert kill_challenge_procs("t5-dry-run") == 1
        assert proc.wait(timeout=5) == -9
    finally:
        _stop(proc)
        kill_challenge_procs("t5-dry-run")


def test_self_and_ancestors_are_never_marked_or_killed(tmp_path):
    """从带标记的父进程里杀本题：父进程与执行者自己都必须被保护。"""
    code = "t5-self-ancestor"
    child = tmp_path / "child.py"
    parent = tmp_path / "parent.py"
    child.write_text(_CHILD_SCRIPT, encoding="utf-8")
    parent.write_text(_PARENT_SCRIPT, encoding="utf-8")

    protected = protected_pids()
    assert os.getpid() in protected
    assert os.getppid() in protected

    r = subprocess.run(
        [sys.executable, str(parent), str(child), str(REPO), code],
        env=mark_env(code), capture_output=True, text=True, timeout=120,
    )
    try:
        assert r.returncode == 0, f"子进程被误杀或报错: rc={r.returncode} {r.stderr}"
        assert "FOUND=[]" in r.stdout, f"自身/父进程被 find_marked 命中: {r.stdout!r}"
        assert "KILLED=0" in r.stdout, f"自身/父进程被 kill 命中: {r.stdout!r}"
        assert "ALIVE=" in r.stdout and "ALIVE=0" not in r.stdout
    finally:
        kill_challenge_procs(code)


def test_kill_waits_for_forked_orphan():
    """父 shell 退出后遗留的 `sleep` 孤儿仍带标记，kill 会找到、杀掉并等它消失。"""
    code = "t5-orphan"
    proc = subprocess.Popen(
        ["bash", "-c", "sleep 60 & echo $!"],
        env=mark_env(code),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    try:
        line = proc.stdout.readline().strip()
        assert line.isdigit(), f"没拿到孤儿子进程 pid: {line!r}"
        orphan = int(line)
        proc.wait(timeout=5)

        deadline = time.time() + 5
        while time.time() < deadline and find_marked(code) != [orphan]:
            time.sleep(0.02)
        assert find_marked(code) == [orphan], "孤儿进程没有被标记"

        started = time.time()
        assert kill_challenge_procs(code) == 1
        elapsed = time.time() - started
        assert find_marked(code) == [], "kill 返回后仍有带标记进程残留"
        assert _gone(orphan), "kill 返回时孤儿进程还没消失"
        assert elapsed < 6.0, "kill 等待超出了 settle 上限"
    finally:
        _stop(proc)
        kill_challenge_procs(code)


def test_empty_marker_is_a_marker_not_absent():
    """mark_env(None) 写空串：它是可被兜底清理识别的标记，不等于没有标记。"""
    assert mark_env(None)["CTF_AGENT_CHALLENGE"] == ""
    proc = _spawn_marked("")
    try:
        deadline = time.time() + 5
        while time.time() < deadline and proc.pid not in find_marked(""):
            time.sleep(0.02)
        assert find_marked("") == [proc.pid]
        assert proc.pid in find_marked(None)
        assert kill_challenge_procs("") == 1
        assert proc.wait(timeout=5) == -9
    finally:
        _stop(proc)
        kill_challenge_procs("")
