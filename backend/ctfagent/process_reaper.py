# -*- coding: utf-8 -*-
"""T5：按 CTF_AGENT_CHALLENGE 环境变量标记，清理某道题遗留的孤儿后台进程。

## 为什么需要
run_cmd 里 `nohup xxx &` / `setsid` 起的进程不随工具调用结束而退出；托管赛关闭靶场后
平台会把 IP 复用给别的题，残留的扫描/爆破进程会打到别人的靶场（既浪费资源，也可能被
平台判为越界）。

## 为什么按环境变量找，而不是按记下来的 PID
PID 会被系统复用，按 PID 杀可能杀错别的进程；子进程会继承环境变量标记，
`/proc/<pid>/environ` 是可靠来源。

## fork/exec 竞态
刚 fork 出来还没 exec 完的子进程，`/proc/<pid>/environ` 读到的是空的，这一轮扫不到它。
所以「这一趟一个都没找到」时，等 50ms 再复扫一趟才认（借 rui-ctf-agent 实测结论：
400 遍里这样漏了 4 遍）。

## 安全边界（相对审计附件补齐的部分）
- 只按标记**精确匹配**：`kill_challenge_procs(code)` 不会碰其他题标记的进程；
- 自身与**全部祖先进程**永不参与匹配/击杀（附件只排除了自己，父进程有被误杀的风险）；
- 发信号前再读一次 `/proc/<pid>/environ` 复核，缩小「列目录后被 PID 复用」的窗口；
- 只在本机 `/proc` 里找，不跨容器、不扫网络。

## 用法
    env = mark_env(project_id)                 # 传给 run_cmd / InteractiveSession 的子进程
    kill_challenge_procs(project_id)           # close_challenge() 末尾调用
    kill_challenge_procs(None)                 # 进程退出前兜底：清所有题的

接线点（由主线程按 T13 的节奏改，本模块不动 tools.py / benchmark.py / session.py）：
- `exec/runner.py::run_shell`：`env` 构造完、`create_subprocess_shell` 之前
  `env = mark_env(project_id, env)`（run_cmd 的最终执行点，所有 AgentContext 命令都走它）；
- `benchmark.py::close_challenge`：容器关闭成功后在 `finally` 里
  `kill_challenge_procs(sub_project.get("id"))`；
- `agents/tools.py::interactive_session` 的 `action=start`：`InteractiveSession(..., project_id=ctx.project_id)`。
"""
from __future__ import annotations

import os
import signal
import time

MARK = "CTF_AGENT_CHALLENGE"
_RESCAN_DELAY = 0.05      # fork→exec 竞态的复扫间隔
_RESCAN_ROUNDS = 3        # 杀一轮可能又有新子进程冒出来，最多扫三遍
_SETTLE_SEC = 3.0         # 发 SIGKILL 后等进程真正消失的上限
_ANCESTOR_LIMIT = 64      # 祖先进程链最多走这么多层（防御 /proc 读失败造成的死循环）


def mark_env(project_id: str | None, base: dict | None = None) -> dict:
    """给子进程用的环境：在 base 之上打上「是哪道题启动的」标记。

    不修改传入的 base；project_id 为空（None/""）时写入空串——空串也是标记，
    能被 `kill_challenge_procs(None)` 的兜底清理收走。
    """
    env = dict(base if base is not None else os.environ)
    env[MARK] = str(project_id or "")
    return env


def _proc_mark(pid: int) -> str | None:
    """读某个进程的标记；读不到（权限/已退出/非本用户/zombie）返回 None。"""
    try:
        with open("/proc/%d/environ" % int(pid), "rb") as f:
            raw = f.read()
    except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
        return None
    prefix = MARK.encode() + b"="
    for item in raw.split(b"\0"):
        if item.startswith(prefix):
            return item.split(b"=", 1)[1].decode("utf-8", "replace")
    return None


def _ppid_of(pid: int) -> int:
    """读 /proc/<pid>/stat 的父 pid（第 4 字段）；读不到返回 0。"""
    try:
        with open("/proc/%d/stat" % int(pid), "rb") as f:
            raw = f.read()
    except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
        return 0
    end = raw.rfind(b")")
    if end < 0:
        return 0
    fields = raw[end + 2:].split()
    if len(fields) < 2:
        return 0
    try:
        return int(fields[1])
    except ValueError:
        return 0


def protected_pids() -> set[int]:
    """自身 + 全部祖先进程。本模块任何匹配/击杀都必须先排除这个集合。

    附件版本只排除 `os.getpid()`，但服务进程的父进程（supervisor / uvicorn /
    systemd 派生的 shell）也可能带着标记；一旦被 `kill_challenge_procs(None)`
    扫到就会把服务本身带走。这里沿 /proc 的 ppid 链一路向上，遇到 pid<=1 停止。
    """
    out: set[int] = set()
    pid = os.getpid()
    for _ in range(_ANCESTOR_LIMIT):
        if pid <= 1 or pid in out:
            break
        out.add(pid)
        pid = _ppid_of(pid)
    out.add(os.getpid())
    return out


def find_marked(code: str | None = None) -> list[int]:
    """返回所有带标记的进程号；code 为 None 时返回所有题的，为 '' 时返回标记为空的。

    自身与祖先进程永远不返回。
    """
    if not os.path.isdir("/proc"):
        return []
    blocked = protected_pids()
    want = None if code is None else str(code)
    out: list[int] = []
    try:
        names = os.listdir("/proc")
    except OSError:
        return out
    for name in names:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid in blocked:
            continue
        got = _proc_mark(pid)
        if got is None:
            continue
        if want is not None and got != want:
            continue
        out.append(pid)
    return sorted(out)


def _still_marked(pid: int, want: str | None) -> bool:
    """发信号前复核：PID 可能刚退出并被复用，必须重新确认标记。"""
    got = _proc_mark(pid)
    if got is None:
        return False
    return want is None or got == want


def kill_challenge_procs(code: str | None = None, *, dry_run: bool = False) -> int:
    """SIGKILL 掉带这道题标记的进程（含所有继承了标记的子孙进程），返回杀掉的进程数。

    只按标记精确匹配：`code` 给定时绝不碰其他题的进程；`code=None` 是进程退出前
    或服务停机时的兜底，会清掉所有题（但不含自身/祖先）。`dry_run=True` 时只返回
    命中的进程数、不发信号。
    """
    if not os.path.isdir("/proc"):
        return 0
    want = None if code is None else str(code)
    blocked = protected_pids()
    killed: set[int] = set()
    for round_no in range(_RESCAN_ROUNDS):
        pids = [p for p in find_marked(want) if p not in blocked]
        if not pids and round_no == 0:
            # fork 出来还没 exec 完的那批这一趟看不见，隔一下再扫一趟才认
            time.sleep(_RESCAN_DELAY)
            pids = find_marked(want)
        if not pids:
            break
        for pid in pids:
            if pid in blocked:
                continue
            if not _still_marked(pid, want):
                continue
            if not dry_run:
                try:
                    os.kill(pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    continue
            killed.add(pid)
        if round_no + 1 < _RESCAN_ROUNDS:
            time.sleep(_RESCAN_DELAY)
    if killed and not dry_run:
        deadline = time.time() + _SETTLE_SEC
        while time.time() < deadline and find_marked(want):
            time.sleep(0.05)
    return len(killed)


if __name__ == "__main__":          # 手工自检：python3 -m backend.ctfagent.process_reaper [code] [--dry-run]
    import sys

    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    code = args[0] if args else None
    print("marked:", find_marked(code))
    if "--dry-run" not in sys.argv:
        print("killed:", kill_challenge_procs(code))
