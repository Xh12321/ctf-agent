#!/usr/bin/env python3
"""transport.py —— 统一传输层（A2 read-until 稳健接收 + A3 pipe→pty 自动探测）

动机（复盘）：
  · 首打远程直接"空读"：banner 分片/延迟时，一次性 recv 拿不到完整提示 → 假失败。
  · 某二进制只从 tty 读一行：管道喂入只得到一行就 EOF/挂住，白跑数轮才想到 pty。
本工具把两件事标准化：模式化接收（带重试与 buffer 不丢半包）+ 子进程 pty 自动回退。

库用法:
    from transport import RemoteSession, PtyProcess
    s = RemoteSession("10.0.0.5", 1337, trace="~/ctf-data/trace.log")
    s.recv_until(rb"> ")            # 分片/延迟安全
    s.sendline(b"1")
    p = PtyProcess(["./chall"])      # 自动：先 pipe，探测失败退 pty
    p.recv_until(rb"cmd> ")
退出码: 0 全绿 / 1 失败
"""
from __future__ import annotations

import os
import pty
import re
import select
import socket
import subprocess
import sys
import time
from pathlib import Path


class RemoteSession:
    def __init__(self, host, port, timeout=8.0, trace=None, family=socket.AF_INET):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = b""
        self.trace = Path(trace).expanduser() if trace else None
        if self.trace:
            self.trace.parent.mkdir(parents=True, exist_ok=True)

    def _log(self, direction, data):
        if self.trace:
            with self.trace.open("ab") as f:
                f.write(direction.encode() + b" " + data + b"\n")

    def recv_until(self, pattern, timeout=8.0, retries=3, poll=0.2):
        """按模式接收：循环轮询（分片/逐字节都安全），超时才报错"""
        pat = re.compile(pattern)
        deadline = time.time() + timeout
        while time.time() < deadline:
            m = pat.search(self.buf)
            if m:
                out, self.buf = self.buf[:m.end()], self.buf[m.end():]
                return out
            try:
                self.sock.settimeout(poll)
                chunk = self.sock.recv(65536)
            except socket.timeout:
                continue
            if not chunk:
                break
            self.buf += chunk
            self._log("<", chunk)
        m = pat.search(self.buf)
        if m:
            out, self.buf = self.buf[:m.end()], self.buf[m.end():]
            return out
        raise TimeoutError(f"未匹配 {pattern!r}（已收 {len(self.buf)} 字节）")

    def send(self, data):
        self._log(">", data)
        self.sock.sendall(data)

    def sendline(self, data):
        self.send(data + b"\n")

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


class PtyProcess:
    """先 pipe；若目标拒答（isatty 检查/只读一行），自动退 pty 重开"""

    def __init__(self, argv, trace=None, timeout=8.0):
        self.argv, self.timeout, self.trace = argv, timeout, trace
        self.proc = None
        self.master = None
        self.mode = None
        self.buf = b""
        self._spawn_pipe()

    def _spawn_pipe(self):
        self.proc = subprocess.Popen(self.argv, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.mode = "pipe"

    def _spawn_pty(self):
        master, slave = pty.openpty()
        self.proc = subprocess.Popen(self.argv, stdin=slave, stdout=slave,
                                     stderr=slave, close_fds=True)
        os.close(slave)
        self.master = master
        self.mode = "pty"

    def _read_pipe(self, timeout):
        r, _, _ = select.select([self.proc.stdout], [], [], timeout)
        if not r:
            return b""
        return os.read(self.proc.stdout.fileno(), 65536)

    def _read_pty(self, timeout):
        r, _, _ = select.select([self.master], [], [], timeout)
        if not r:
            return b""
        try:
            return os.read(self.master, 65536)
        except OSError:            # 子进程退出时 Linux 上抛 EIO，等价 EOF
            return b""

    def _read(self, timeout):
        return self._read_pty(timeout) if self.mode == "pty" else self._read_pipe(timeout)

    def recv_until(self, pattern, timeout=None, retries=2):
        timeout = timeout or self.timeout
        pat = re.compile(pattern)
        for _ in range(retries):
            end = time.time() + timeout
            while time.time() < end:
                m = pat.search(self.buf)
                if m:
                    out, self.buf = self.buf[:m.end()], self.buf[m.end():]
                    return out
                chunk = self._read(max(0.05, end - time.time()))
                if chunk:
                    self.buf += chunk
                elif self.proc.poll() is not None and not self.buf:
                    break
            if pat.search(self.buf):
                continue
            # 未拿到预期输出：换 pty 重开一次
            if self.mode == "pipe":
                self._respawn_pty()
        m = pat.search(self.buf)
        if not m:
            raise TimeoutError(f"未匹配 {pattern!r}（mode={self.mode}）")
        out, self.buf = self.buf[:m.end()], self.buf[m.end():]
        return out

    def _respawn_pty(self):
        try:
            self.proc.kill()
        except Exception:
            pass
        self.buf = b""
        self._spawn_pty()

    def send(self, data, newline=True):
        payload = data + (b"\n" if newline else b"")
        if self.mode == "pty":
            os.write(self.master, payload)
        else:
            self.proc.stdin.write(payload)
            self.proc.stdin.flush()

    def close(self):
        try:
            self.proc.kill()
        except Exception:
            pass


# ---------------------------------------------------------------------- 自测
def selftest():
    print("[selftest] 传输层（分片 banner / 重试 / pty 回退）")
    ok_all = True

    # ---- A2：本地 TCP 服务，banner 故意分 5 片、每片间隔 30ms
    import threading
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    secret = b"s3cr3t"

    def serve():
        c, _ = srv.accept()
        for ch in b"[banner] ready> ":
            c.sendall(bytes([ch]))
            time.sleep(0.02)
        c.recv(64)
        c.sendall(b"send key: ")
        time.sleep(0.05)
        c.recv(64)
        c.sendall(b"flag{" + secret + b"}\n")
        c.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    s = RemoteSession("127.0.0.1", port, timeout=3)
    s.recv_until(rb"ready> ")
    s.sendline(b"hello")
    s.recv_until(rb"send key: ")
    s.sendline(b"key")
    got = s.recv_until(rb"flag\{[^}]*\}")
    ok_all &= secret in got
    print(f"  分片 banner + 多轮交互 → {got!r}")
    s.close(); srv.close()

    # ---- A3：只认 tty 的子进程（isatty 检查）
    child = ("import sys,os\n"
             "tty = os.isatty(0)\n"
             "print('isatty', tty, flush=True)\n"
             "sys.exit(1) if not tty else None\n"
             "line = sys.stdin.readline().strip()\n"
             "print('CMD:'+line, flush=True)\n")
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write(child)
        child_path = f.name
    p = PtyProcess([sys.executable, child_path], timeout=3)
    try:
        first = p.recv_until(rb"isatty True")      # 管道模式拿不到 → 应自动退 pty
    except TimeoutError:
        first = b""
    p.send(b"hello")
    try:
        out = p.recv_until(rb"CMD:hello|REJECTED")
    except TimeoutError:
        out = b""
    good = b"CMD:hello" in out and p.mode == "pty"
    ok_all &= good
    print(f"  pipe 失败后自动 pty 重开 → mode={p.mode} 结果={out!r}")
    p.close()

    print("[selftest]", "全绿" if ok_all else "失败")
    return 0 if ok_all else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv or len(sys.argv) == 1:
        sys.exit(selftest())
