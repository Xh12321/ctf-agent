"""run_shell 两类超时边界：无活动软超时与总墙钟硬上限。

覆盖：
1. 默认预算拆分：普通 90s 无活动 / 600s 总墙钟；长任务 1800s / 1800s；
   显式 timeout 直接作为总上限，显式 0 全程不限；
2. 持续输出只续期软超时，不能延长总墙钟（「输出 100s」用短配置等比模拟）；
3. 静默命令到无活动软超时就杀（「静默 90s」用短配置复现）；
4. CPU 心跳只认增长（组内 tick 下降不续期）；
5. CPU 死循环持续续期软超时，但总墙钟到顶必须 TERM→KILL 整组；
6. 显式 30s 的语义：总预算就是 30s，心跳不能往后延（短配置等比复现）；
7. 扫描/爆破器按长任务预算识别；
8. 超时保留部分 stdout/stderr 与失败语义。
"""
from __future__ import annotations

import asyncio
import os
import shlex
import sys
import time

from . import runner as runner_mod
from .guard import GuardDecision
from .runner import (
    is_long_command,
    resolve_timeout,
    resolve_wall_timeout,
    run_shell,
)


class _AllowGuard:
    objective = "flag"

    def check_command(self, _command):
        return GuardDecision(True, "", "ok")


def _python(code: str) -> str:
    return f"{shlex.quote(sys.executable)} -u -c {shlex.quote(code)}"


def _group_gone(pgid: int) -> bool:
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


def _set_budgets(monkeypatch, *, soft, wall, long_soft=None, long_wall=None):
    monkeypatch.setattr(runner_mod.settings, "cmd_timeout", soft)
    monkeypatch.setattr(runner_mod.settings, "cmd_wall_timeout", wall)
    if long_soft is not None:
        monkeypatch.setattr(runner_mod.settings, "cmd_long_timeout", long_soft)
    if long_wall is not None:
        monkeypatch.setattr(runner_mod.settings, "cmd_long_wall_timeout", long_wall)
    monkeypatch.setattr(runner_mod.settings, "cmd_kill_grace_sec", 0.05)


def test_default_soft_and_wall_are_split(monkeypatch):
    """默认：无活动 90s / 总墙钟 600s；长任务 1800s / 1800s。"""
    monkeypatch.setattr(runner_mod.settings, "cmd_timeout", 90)
    monkeypatch.setattr(runner_mod.settings, "cmd_wall_timeout", 600)
    monkeypatch.setattr(runner_mod.settings, "cmd_long_timeout", 1800)
    monkeypatch.setattr(runner_mod.settings, "cmd_long_wall_timeout", 1800)

    assert resolve_timeout("python3 solve.py") == 90
    assert resolve_wall_timeout("python3 solve.py") == 600
    assert resolve_timeout("nmap -sV 10.0.0.1") == 1800
    assert resolve_wall_timeout("nmap -sV 10.0.0.1") == 1800
    # 持续输出 100s 远小于普通 600s 总墙钟：默认配置下不会被总墙钟误杀。
    assert 100 < resolve_wall_timeout("python3 solve.py")

    # 显式 timeout 是总上限：30s 同时收紧软超时与总墙钟，心跳不能拖到 class wall。
    assert resolve_timeout("python3 solve.py", 30) == 30
    assert resolve_wall_timeout("python3 solve.py", 30) == 30
    # 显式 0 = 全程不限。
    assert resolve_timeout("python3 solve.py", 0) == 0
    assert resolve_wall_timeout("python3 solve.py", 0) == 0


def test_continuous_output_renews_soft_but_not_wall(monkeypatch, tmp_path):
    """持续输出能在软超时之后继续跑，但不会超过总墙钟。

    默认语义等比模拟：普通软 90s / 墙 600s → 这里软 0.15s / 墙 2s，
    脚本持续输出 0.9s（是软超时的 6 倍），必须正常结束而不是被杀。
    """
    _set_budgets(monkeypatch, soft=0.15, wall=2.0)
    code = (
        "import sys, time\n"
        "for i in range(18):\n"
        "    print('tick', i, flush=True)\n"
        "    time.sleep(0.05)\n"
        "print('done', flush=True)\n"
    )
    started = time.monotonic()
    result = asyncio.run(asyncio.wait_for(run_shell(
        _python(code), cwd=str(tmp_path), guard=_AllowGuard(),
    ), timeout=8))
    elapsed = time.monotonic() - started
    assert result.exit_code == 0, result.stderr
    assert "done" in result.stdout
    assert elapsed >= 0.85, f"脚本被提前杀掉: {elapsed:.2f}s"
    assert elapsed < 2.0, elapsed


def test_silent_command_killed_by_inactivity_timeout(monkeypatch, tmp_path):
    """静默到无活动软超时就杀，且远早于 600s 普通总墙钟。"""
    _set_budgets(monkeypatch, soft=0.25, wall=5.0)
    started = time.monotonic()
    result = asyncio.run(asyncio.wait_for(run_shell(
        _python("import time; time.sleep(30)"),
        cwd=str(tmp_path), guard=_AllowGuard(),
    ), timeout=6))
    elapsed = time.monotonic() - started
    assert result.exit_code == -1
    assert "timeout after 0.25s" in result.stderr, result.stderr
    assert "wall-clock hard limit" not in result.stderr, result.stderr
    assert result.failure_class == "infra"
    assert 0.25 <= elapsed < 2.0, elapsed


def test_cpu_ticks_drop_does_not_renew_soft_timeout(monkeypatch, tmp_path):
    """CPU 心跳只认增长：组内 tick 连续下降不能续期，软超时必须照常到点。"""
    _set_budgets(monkeypatch, soft=0.35, wall=5.0)
    # 第一次建立基线，第二次增长（唯一一次合法心跳），之后持续下降。
    ticks = iter([100, 160, 159, 158, 157, 156, 155, 154, 153, 152, 151, 150])

    def fake_ticks(_pgid):
        try:
            return next(ticks)
        except StopIteration:
            return 150

    monkeypatch.setattr(runner_mod, "_process_group_cpu_ticks", fake_ticks)
    beats: list[float] = []
    started = time.monotonic()
    result = asyncio.run(asyncio.wait_for(run_shell(
        _python("import time; time.sleep(30)"),
        cwd=str(tmp_path), guard=_AllowGuard(),
        activity_callback=lambda: beats.append(time.monotonic()),
    ), timeout=4))
    elapsed = time.monotonic() - started
    assert result.exit_code == -1
    assert "timeout after 0.35s" in result.stderr, result.stderr
    # 只有 100→160 那一次增长算心跳；下降不得续期（旧实现会每次下降都心跳）。
    assert len(beats) == 1, beats
    assert elapsed < 2.5, "CPU tick 下降被误当成活动，软超时没有生效"


def test_heartbeat_cannot_extend_past_class_wall(monkeypatch, tmp_path):
    """持续输出（心跳）只能续期软超时，到 class wall 必须终止整组。"""
    _set_budgets(monkeypatch, soft=0.2, wall=0.6)
    code = (
        "import os, sys, time\n"
        "print('PGID', os.getpgrp(), flush=True)\n"
        "while True:\n"
        "    print('tick', flush=True)\n"
        "    time.sleep(0.02)\n"
    )
    started = time.monotonic()
    result = asyncio.run(asyncio.wait_for(run_shell(
        _python(code), cwd=str(tmp_path), guard=_AllowGuard(),
    ), timeout=6))
    elapsed = time.monotonic() - started
    assert result.exit_code == -1
    assert "timeout after 0.6s" in result.stderr, result.stderr
    assert "wall-clock hard limit" in result.stderr, result.stderr
    # 大量输出仍在墙钟到顶时被杀：已产出的部分必须保留。
    assert "PGID" in result.stdout
    assert "tick" in result.stdout
    assert result.partial_output == result.stdout
    assert result.failure_class == "infra"
    assert 0.6 <= elapsed < 3.0, elapsed
    assert _group_gone(int(result.stdout.split()[1]))


def test_cpu_infinite_loop_hits_wall_clock_and_keeps_output(monkeypatch, tmp_path):
    """持续 CPU 会一直续期软超时，但总墙钟到顶必须 TERM→KILL 整组。"""
    _set_budgets(monkeypatch, soft=0.3, wall=0.6)
    code = (
        "import os,sys; "
        "print('PGID', os.getpgrp(), flush=True); "
        "sys.stderr.write('banner-err\\n'); sys.stderr.flush(); "
        "exec('while True:\\n pass')"
    )
    started = time.monotonic()
    result = asyncio.run(asyncio.wait_for(run_shell(
        _python(code), cwd=str(tmp_path), guard=_AllowGuard(),
    ), timeout=6))
    elapsed = time.monotonic() - started
    assert result.exit_code == -1
    assert "timeout after 0.6s" in result.stderr, result.stderr
    assert "wall-clock hard limit" in result.stderr, result.stderr
    assert "banner-err" in result.stderr, "墙钟终止不能丢 stderr"
    assert "PGID" in result.stdout, "墙钟终止不能丢部分 stdout"
    assert result.partial_output == result.stdout
    assert result.failure_class == "infra"
    assert 0.6 <= elapsed < 3.0, elapsed
    pgid = int(result.stdout.split()[1])
    assert _group_gone(pgid), "总墙钟终止漏掉了孙进程/进程组"


def test_explicit_timeout_is_total_cap_despite_heartbeat(monkeypatch, tmp_path):
    """显式 30s 的语义：总上限就是 30s，输出心跳不能延长。

    resolver 直接钉住 30s 的软/硬预算；再用 0.6s 短配置等比复现行为，
    避免单元测试真的等 30s。
    """
    monkeypatch.setattr(runner_mod.settings, "cmd_timeout", 90)
    monkeypatch.setattr(runner_mod.settings, "cmd_wall_timeout", 600)
    monkeypatch.setattr(runner_mod.settings, "cmd_kill_grace_sec", 0.05)
    assert resolve_timeout("python3 solve.py", 30) == 30
    assert resolve_wall_timeout("python3 solve.py", 30) == 30

    code = (
        "import os, sys, time\n"
        "print('PGID', os.getpgrp(), flush=True)\n"
        "while True:\n"
        "    print('tick', flush=True)\n"
        "    time.sleep(0.02)\n"
    )
    started = time.monotonic()
    result = asyncio.run(asyncio.wait_for(run_shell(
        _python(code), cwd=str(tmp_path), guard=_AllowGuard(), timeout=0.6,
    ), timeout=6))
    elapsed = time.monotonic() - started
    assert result.exit_code == -1
    assert "timeout after 0.6s" in result.stderr, result.stderr
    assert "wall-clock hard limit" in result.stderr, result.stderr
    # 心跳没有把它拖到 class wall（600s）；已产出的 tick 必须保留。
    assert "tick" in result.stdout
    assert result.failure_class == "infra"
    assert 0.55 <= elapsed < 3.0, elapsed


def test_explicit_timeout_zero_stays_unlimited(monkeypatch, tmp_path):
    """显式 timeout=0 是 0=不限：即使超过类默认软/硬预算也不能被杀。"""
    _set_budgets(monkeypatch, soft=0.2, wall=0.2)
    code = "import time; time.sleep(0.6); print('unlimited', flush=True)"
    started = time.monotonic()
    result = asyncio.run(asyncio.wait_for(run_shell(
        _python(code), cwd=str(tmp_path), guard=_AllowGuard(), timeout=0,
    ), timeout=5))
    assert result.exit_code == 0, result.stderr
    assert "unlimited" in result.stdout
    assert time.monotonic() - started >= 0.5


def test_scanners_and_crackers_use_long_task_budget(monkeypatch):
    """sqlmap/ffuf/gobuster/dirsearch/feroxbuster/nuclei/hydra/hashcat/john 走长预算。"""
    monkeypatch.setattr(runner_mod.settings, "cmd_timeout", 90)
    monkeypatch.setattr(runner_mod.settings, "cmd_wall_timeout", 600)
    monkeypatch.setattr(runner_mod.settings, "cmd_long_timeout", 1800)
    monkeypatch.setattr(runner_mod.settings, "cmd_long_wall_timeout", 1800)
    scanners = (
        "sqlmap -u http://target/?id=1 --batch",
        "ffuf -u http://target/FUZZ -w words.txt",
        "gobuster dir -u http://target -w words.txt",
        "dirsearch -u http://target -w words.txt",
        "feroxbuster -u http://target -w words.txt",
        "nuclei -u http://target -t cves/",
        "hydra -l admin -P rock.txt ssh://target",
        "hashcat -m 0 hashes.txt rock.txt",
        "john --wordlist=rock.txt hashes.txt",
    )
    for command in scanners:
        assert is_long_command(command), command
        assert resolve_timeout(command) == 1800, command
        assert resolve_wall_timeout(command) == 1800, command
    # 普通命令不能被误判成长任务。
    for command in ("python3 solve.py", "curl -s http://target/", "cat flag.txt"):
        assert not is_long_command(command), command
        assert resolve_timeout(command) == 90, command
        assert resolve_wall_timeout(command) == 600, command
