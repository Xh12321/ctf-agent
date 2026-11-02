#!/usr/bin/env python3
"""protolib —— 裸 TCP 服务交互共享库(prompt 定界快读 / 横幅解析 / 探针电池)。

设计动机(多战役实战复盘):
1) "等 timeout 的 drain"读响应极慢;prompt 定界(recv_until token)快读要到
   0.27s/查询 —— 踩坑后才该有的能力,这里默认化;
2) 输入语义猜错(hex 解码 vs 原始字符串逐字符),一整轮分析建在错误模型上
   —— 校准探针电池必须先于建模(calib.py)。

只依赖标准库。calib.py / query.py 共用。
"""
import os
import re
import socket
import ssl
import time

# 横幅/响应尾部提示符:如 "pt> ", "> ", "$ ", "# ", "? ", ": "
PROMPT_RE = re.compile(rb'([\w\-)\]]*[>#$:?;][ \t]*)$')

# 校准探针电池:空/单字符/重复/非hex/大小写/长串/带空格 —— 足以判定输入语义
PROBES = ["", "A", "AA", "0", "00", "help", "xyz", "?", "FF", "ff",
          "0" * 64, "A" * 130]

ERR_WORDS = (b"error", b"invalid", b"wrong", b"exception", b"traceback",
             b"denied", b"fail", b"usage", b"unknown")


def data_dir() -> str:
    """跨回合数据目录(默认 ~/ctf-data;CTF_DATA_DIR 可覆盖)。flag 永不入 repo。"""
    d = os.environ.get("CTF_DATA_DIR") or os.path.expanduser("~/ctf-data")
    os.makedirs(d, exist_ok=True)
    return d


def detect_prompt(buf: bytes):
    """从静默读到的缓冲尾部猜提示符 token;无则 None(退回静默窗口读)。"""
    m = PROMPT_RE.search(buf.rstrip())
    return m.group(1) if m else None


def hex_words(resp: bytes):
    """响应里的十六进制词(≥4 字符),用于解析 'ct: <nonce> <ct>' 类结构。"""
    return re.findall(rb'[0-9a-fA-F]{2,}', resp)


class Conn:
    """一条裸 TCP 连接:send_line + read_until(token) 快读 + read_quiet 兜底。"""

    def __init__(self, host, port, timeout=6.0, tls=False):
        self.host, self.port, self.timeout = host, port, timeout
        raw = socket.create_connection((host, port), timeout=timeout)
        raw.settimeout(timeout)
        self.sock = ssl.create_default_context().wrap_socket(raw) if tls else raw
        self.alive = True
        self.last_resp_tail = b""

    # ---- 基础读写 ----
    def send_line(self, line: bytes):
        self.sock.sendall(line + b"\n")

    def read_until(self, token: bytes, timeout=None):
        """读到再次出现 token(含)或超时/对端关闭。返回累计缓冲。"""
        if not token:
            return self.read_quiet()
        self.sock.settimeout(timeout or self.timeout)
        buf = b""
        deadline = time.time() + (timeout or self.timeout)
        while token not in buf:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                break
            except OSError:
                self.alive = False
                break
            if not chunk:
                self.alive = False
                break
            buf += chunk
            if time.time() > deadline:
                break
        self.last_resp_tail = buf[-64:]
        return buf

    def read_quiet(self, quiet=1.2):
        """静默窗口读:直到 quiet 秒无新数据、对端关闭、或尾部出现提示符。"""
        self.sock.settimeout(quiet)
        buf = b""
        while True:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                break
            except OSError:
                self.alive = False
                break
            if not chunk:
                self.alive = False
                break
            buf += chunk
            if PROMPT_RE.search(buf.rstrip()):
                break  # 尾部已是提示符,不必等静默
        self.last_resp_tail = buf[-64:]
        return buf

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass
        self.alive = False


def connect(host, port, timeout=6.0, tls=False):
    """连接 + 读横幅 + 探测提示符。返回 (conn, banner, prompt_token|None)。"""
    c = Conn(host, port, timeout=timeout, tls=tls)
    banner = c.read_quiet(quiet=2.0)
    token = detect_prompt(banner)
    return c, banner, token


def ask(host, port, line, token=None, timeout=6.0, tls=False, reconnect=None):
    """便捷单问:可选复用已有 (conn, token);断线自动重连一次。"""
    if reconnect is None:
        reconnect = {}
    c = reconnect.get("conn")
    tok = token or reconnect.get("token")
    if c is None or not c.alive:
        c, _banner, auto = connect(host, port, timeout=timeout, tls=tls)
        reconnect["conn"], reconnect["token"] = c, auto
        tok = tok or auto
        # 新连接的横幅被吞掉没问题,但要重新等提示符就绪
        if tok:
            c.read_until(tok, timeout=timeout)
    c.send_line(line.encode() if isinstance(line, str) else line)
    resp = c.read_until(tok, timeout=timeout) if tok else c.read_quiet()
    return resp
