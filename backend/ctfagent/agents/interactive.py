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

安全：启动命令与 `run_cmd` 走同一套闸门（route_gate / maybe_confirm_command），
不做额外放行。
"""
from __future__ import annotations

import asyncio
import os
import shutil
import signal
from collections import deque

_MAX_BUF = 1_000_000     # 每会话最多保留 1MB 输出
_DEFAULT_READ = 6000     # 单次 read 默认最多回 6000 字符


class InteractiveSession:
    def __init__(self, name: str, command: str, cwd: str | None = None):
        self.name = name
        self.command = command
        self.cwd = cwd or os.getcwd()
        self.proc: asyncio.subprocess.Process | None = None
        self.buf: deque[str] = deque()
        self.buf_len = 0          # 累计写入的字符数（全局偏移）
        self.consumed = 0         # 已读到的偏移
        self._reader: asyncio.Task | None = None
        self.exited = False
        self.exit_code: int | None = None
        self.error = ""

    async def start(self) -> None:
        if not shutil.which("script"):
            # 没有 script 时退回管道模式（很多交互程序会因此不 flush，但能跑）
            self.proc = await asyncio.create_subprocess_shell(
                self.command, cwd=self.cwd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                start_new_session=True,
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
            )
        self._reader = asyncio.create_task(self._pump())

    async def _pump(self) -> None:
        assert self.proc and self.proc.stdout
        try:
            while True:
                chunk = await self.proc.stdout.read(4096)
                if not chunk:
                    break
                text = chunk.decode("utf-8", errors="replace")
                self.buf.append(text)
                self.buf_len += len(text)
                while self.buf_len and sum(len(x) for x in self.buf) > _MAX_BUF:
                    dropped = self.buf.popleft()
                    self.buf_len -= len(dropped)
        except Exception as e:  # noqa: BLE001
            self.error = str(e)[:120]
        finally:
            self.exited = True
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
        text = self._joined()
        start = self.consumed if since is None else max(0, int(since))
        if start > len(text):
            start = len(text)
        out = text[start:start + max(200, int(limit))]
        self.consumed = start + len(out)
        return out, self.consumed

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
            "exit_code": self.exit_code, "buffered": len(self._joined()),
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
