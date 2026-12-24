"""交互式会话（P45-5，借鉴 EnIGMA 的 interactive tools）。

## 为什么

EnIGMA（ICML 2025，390 道 CTF 上刷 SOTA）的结论是：**工具比提示词更重要**，
而它最关键的"新工具"就是能让 agent 跑**交互式终端程序**——debugger（gdb）
和长连接服务端（nc/ssh/python 交互）。

我们的 `run_cmd` 是"一次性命令"，`gdb` 只能靠 `-batch` 硬凑，pwn/协议题受限。

## 设计

- 每个会话 = 一个用 **pty** 起的子进程 + 后台读线程/任务，输出进 ring buffer（带全局偏移）；
- 工具动作：`start / send / read / close / list`；
- `read` 按**偏移**读增量（`since`），避免重复把整段输出灌回上下文；
- 会话随 AgentContext 存活（跨回合），`close_all()` 在会话销毁时兜底清理。

安全：启动命令与后续输入都由工具层经过 `guard.check_command` / P67 反作弊；
子进程只继承显式白名单里的非敏感环境变量，平台/API 凭据绝不下发。

T5：子进程 env 统一经 `process_reaper.mark_env` 打上 `CTF_AGENT_CHALLENGE`
（`project_id` 由调用方传入，缺省沿用父进程已有标记），close_challenge 才能按题
回收交互式会话里 `&` 出来的孤儿进程；除该标记外不转发任何 `CTF_AGENT_*` 变量。
"""
from __future__ import annotations

import asyncio
import os
import re
import shutil
import signal
from collections import deque

from ..process_reaper import MARK, mark_env

_MAX_BUF = 1_000_000     # 每会话最多保留 1MB 输出
_DEFAULT_READ = 6000     # 单次 read 默认最多回 6000 字符

# 这里是白名单而不是“复制后删几个名字”：新增加的平台密钥不会因漏维护黑名单而泄露。
# 不转发代理变量、Python 启动钩子或任何 CTF_AGENT_* 变量；交互式 shell 不需要它们。
_SUBPROCESS_ENV_WHITELIST = frozenset({
    "PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "SHELL",
    "USER", "LOGNAME", "TMPDIR", "TZ",
})
_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def _subprocess_env(project_id: str | None = None) -> dict[str, str]:
    """构造交互式子进程的最小环境：白名单 + CTF_AGENT_CHALLENGE 标记。

    先只复制白名单中的普通字符串值（平台密钥/代理/Python 钩子都不在其中），
    再由 `mark_env` 补上本题标记——标记是唯一放行的 `CTF_AGENT_*` 变量。
    `project_id` 为空时沿用父进程已有标记（没有就是空串），不会从白名单外取值。
    """
    env = {
        key: os.environ[key]
        for key in _SUBPROCESS_ENV_WHITELIST
        if isinstance(os.environ.get(key), str)
    }
    env.setdefault("PATH", _DEFAULT_PATH)
    env.setdefault("TERM", "xterm")
    code = str(project_id) if project_id else os.environ.get(MARK, "")
    return mark_env(code, env)


class InteractiveSession:
    def __init__(self, name: str, command: str, cwd: str | None = None,
                 *, project_id: str | None = None):
        self.name = name
        self.command = command
        self.cwd = cwd or os.getcwd()
        # T5：标记用的题 id；tools.interactive_session 应传 ctx.project_id。
        self.project_id = project_id
        self.proc: asyncio.subprocess.Process | None = None
        self.buf: deque[str] = deque()
        self.base_offset = 0       # self.buf[0] 对应的全局字符偏移
        self.total_written = 0     # 自启动以来写入缓冲区的全部字符数（含已裁剪部分）
        self.buf_len = 0           # 当前仍保留的字符数；避免每次对 deque 求 sum
        self.consumed = 0          # 自动续读到的全局偏移
        self._reader: asyncio.Task | None = None
        # 每个 wait_output 使用独立 Future；输出/退出只负责唤醒，取消时由等待者自清。
        self._output_waiters: set[asyncio.Future[None]] = set()
        self.exited = False
        self.exit_code: int | None = None
        self.error = ""

    async def start(self) -> None:
        env = _subprocess_env(self.project_id)
        if not shutil.which("script"):
            # 没有 script 时退回管道模式（很多交互程序会因此不 flush，但能跑）
            self.proc = await asyncio.create_subprocess_shell(
                self.command, cwd=self.cwd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                start_new_session=True,
                env=env,
            )
        else:
            # 用 script(1) 造 pty：gdb/nc/python 交互才有正常回显与行缓冲
            self.proc = await asyncio.create_subprocess_exec(
                "script", "-qefc", self.command, "/dev/null",
                cwd=self.cwd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                start_new_session=True,
                env=env,
            )
        self._reader = asyncio.create_task(self._pump())

    def _notify_output_waiters(self) -> None:
        """同步唤醒等待者；不在 reader 中创建额外任务或阻塞事件循环。"""
        for waiter in tuple(self._output_waiters):
            if not waiter.done():
                waiter.set_result(None)

    def _append_output(self, text: str) -> None:
        """追加输出并以均摊 O(1) 的簿记裁剪旧块，偏移始终使用全局字符坐标。"""
        if not text:
            return
        self.buf.append(text)
        size = len(text)
        self.buf_len += size
        self.total_written += size
        overflow = self.buf_len - _MAX_BUF
        while overflow > 0 and self.buf:
            first = self.buf[0]
            if len(first) <= overflow:
                self.buf.popleft()
                self.buf_len -= len(first)
                self.base_offset += len(first)
            else:
                # 只裁当前首块的前缀，保留块不能被整块丢掉，否则 read 会跳字节。
                self.buf[0] = first[overflow:]
                self.buf_len -= overflow
                self.base_offset += overflow
            overflow = self.buf_len - _MAX_BUF
        self._notify_output_waiters()

    async def _pump(self) -> None:
        assert self.proc and self.proc.stdout
        try:
            while True:
                chunk = await self.proc.stdout.read(4096)
                if not chunk:
                    break
                self._append_output(chunk.decode("utf-8", errors="replace"))
        except Exception as e:  # noqa: BLE001
            self.error = str(e)[:120]
        finally:
            self.exited = True
            # 先唤醒再 wait：即使子进程状态回收变慢，等待输出者也能及时退出。
            self._notify_output_waiters()
            try:
                self.exit_code = await self.proc.wait()
            except Exception:
                self.exit_code = None

    def _joined(self) -> str:
        return "".join(self.buf)

    async def send(self, data: str, *, newline: bool = True) -> None:
        if not self.proc or not self.proc.stdin:
            raise RuntimeError("会话未启动或已关闭")
        payload = data if (not newline or data.endswith("\n")) else data + "\n"
        self.proc.stdin.write(payload.encode())
        await self.proc.stdin.drain()

    def read(self, *, since: int | None = None, limit: int = _DEFAULT_READ) -> tuple[str, int]:
        start = self.consumed if since is None else max(0, int(since))
        # 已被 ring buffer 淘汰的内容无法重读；未被淘汰前则严格按全局 since 定位。
        start = min(self.total_written, max(self.base_offset, start))
        local_start = start - self.base_offset
        out = self._joined()[local_start:local_start + max(200, int(limit))]
        self.consumed = start + len(out)
        return out, self.consumed

    async def wait_output(
        self,
        expect_regex: str = "",
        idle_settle_ms: int = 100,
        max_wait_ms: int = 4000,
    ) -> tuple[str, int]:
        """自适应等待输出，返回值与 :meth:`read` 相同。

        正则命中立即返回；否则一段输出静止 ``idle_settle_ms`` 后返回。完全没有
        输出时等待进程退出或 ``max_wait_ms`` 上限。匹配范围从本次调用时未消费的
        全局偏移开始，使用裁剪后的连续缓冲区，因此可跨 chunk，也不会重匹配旧输出。
        """
        if not isinstance(expect_regex, str):
            raise ValueError("expect_regex 必须是长度不超过 512 的字符串")
        if len(expect_regex) > 512:
            raise ValueError("expect_regex 长度不能超过 512")
        for name, value, upper in (
            ("idle_settle_ms", idle_settle_ms, 1000),
            ("max_wait_ms", max_wait_ms, 5000),
        ):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{name} 必须是 0..{upper} 的整数毫秒")
            if not 0 <= value <= upper:
                raise ValueError(f"{name} 必须是 0..{upper} 的整数毫秒")
        try:
            pattern = re.compile(expect_regex) if expect_regex else None
        except re.error as exc:
            raise ValueError(f"expect_regex 不是有效正则：{exc}") from None

        loop = asyncio.get_running_loop()
        started = loop.time()
        deadline = started + max_wait_ms / 1000.0
        idle_settle = idle_settle_ms / 1000.0
        # 与 read() 使用同一全局坐标；已淘汰前缀只能钳到 base_offset。
        start = min(self.total_written, max(self.base_offset, self.consumed))
        seen_total = self.total_written
        last_output_at = started if self.total_written > start else None

        while True:
            # 先注册再检查状态，消除“检查后、睡眠前”出现输出所造成的丢失唤醒。
            waiter: asyncio.Future[None] = loop.create_future()
            self._output_waiters.add(waiter)
            try:
                now = loop.time()
                if self.total_written != seen_total:
                    seen_total = self.total_written
                    last_output_at = now

                if self.exited:
                    return self.read()
                if pattern is not None:
                    retained_start = max(self.base_offset, start)
                    local_start = retained_start - self.base_offset
                    if pattern.search(self._joined(), local_start):
                        return self.read()

                wake_at = deadline
                if last_output_at is not None:
                    settle_at = last_output_at + idle_settle
                    if now >= settle_at:
                        return self.read()
                    wake_at = min(wake_at, settle_at)
                if now >= deadline:
                    return self.read()

                try:
                    await asyncio.wait_for(waiter, timeout=max(0.0, wake_at - now))
                except TimeoutError:
                    # 超时后重查输出、退出和 deadline；不做固定间隔轮询。
                    pass
            finally:
                self._output_waiters.discard(waiter)
                if not waiter.done():
                    waiter.cancel()

    async def close(self) -> None:
        try:
            if self.proc and self.proc.returncode is None:
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
                except Exception:
                    self.proc.terminate()
                try:
                    await asyncio.wait_for(self.proc.wait(), timeout=3)
                except Exception:
                    try:
                        os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                    except Exception:
                        pass
        except Exception:
            pass
        if self._reader and not self._reader.done():
            self._reader.cancel()

    def status(self) -> dict:
        return {
            "name": self.name, "command": self.command[:200], "exited": self.exited,
            "project_id": str(self.project_id or ""),
            "exit_code": self.exit_code, "buffered": self.buf_len,
            "base_offset": self.base_offset, "total_written": self.total_written,
            "consumed": self.consumed, "error": self.error,
        }


class Registry:
    def __init__(self) -> None:
        self.sessions: dict[str, InteractiveSession] = {}

    def get(self, name: str) -> InteractiveSession | None:
        return self.sessions.get(str(name or "s1"))

    async def close_all(self) -> None:
        for s in list(self.sessions.values()):
            await s.close()
        self.sessions.clear()


def registry_for(ctx) -> Registry:
    reg = getattr(ctx, "_interactive_registry", None)
    if reg is None:
        reg = Registry()
        try:
            setattr(ctx, "_interactive_registry", reg)
        except Exception:
            pass
    return reg
