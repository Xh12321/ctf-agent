#!/usr/bin/env python3
"""netclient —— 带缓冲的稳健 TCP 行协议客户端(CTF 服务标配)。

铁律(实战死锁教训,已固化):
  1. 单一持久缓冲,until() 只取走匹配前缀,**绝不丢弃 rest**——
     同一 flush 里跟在标记后面的数据(下一个 prompt/JSON)必须在缓冲里。
  2. until(markerA) 之后立刻 until(markerB) 必须能命中已缓冲数据,零等待。
  3. 超时给诊断:打印缓冲尾巴再抛,别让 EOF/Timeout 黑盒。

用法:
  from netclient import LineClient
  c = LineClient("10.0.1.2", 1337)
  c.until(b"sbox: ")
  c.sendline(b"1")
  ...
CLI: python3 netclient.py --selftest   (本地起 echo/menu 服务器自检)
"""
import socket
import sys
import time


class LineClient:
    def __init__(self, host, port, timeout=60, name=""):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.buf = b""
        self.name = name or "%s:%s" % (host, port)
        self.log = []          # (dir, bytes) 诊断留痕
        self.deadline_base = time.time()

    # ---- 核心:缓冲式 until ----
    def until(self, marker, timeout=60):
        """读到 marker 出现,返回含 marker 的前缀;rest 留在缓冲。"""
        t0 = time.time()
        while marker not in self.buf:
            self.s.settimeout(max(0.5, timeout - (time.time() - t0)))
            try:
                d = self.s.recv(65536)
            except socket.timeout:
                raise TimeoutError("[%s] until(%r) %.0fs; buf tail=%r"
                                   % (self.name, marker, timeout, self.buf[-160:]))
            if not d:
                raise EOFError("[%s] closed; buf tail=%r"
                               % (self.name, self.buf[-160:]))
            self.buf += d
            self.log.append(("in", d))
        i = self.buf.index(marker) + len(marker)
        out, self.buf = self.buf[:i], self.buf[i:]
        return out

    def sendline(self, data):
        if isinstance(data, str):
            data = data.encode()
        self.s.sendall(data + b"\n")
        self.log.append(("out", data + b"\n"))

    def sendraw(self, data):
        if isinstance(data, str):
            data = data.encode()
        self.s.sendall(data)
        self.log.append(("out", data))

    def readsome(self, timeout=5):
        """非阻塞捞一把可用数据(诊断/收尾用)。"""
        self.s.settimeout(timeout)
        try:
            d = self.s.recv(65536)
        except socket.timeout:
            return b""
        if d:
            self.log.append(("in", d))
        return d

    def drain(self, seconds=3):
        """收尾读取:EOF 或超时前把剩余数据都捞出来(拿 flag 常用)。"""
        out = self.buf
        self.buf = b""
        t0 = time.time()
        while time.time() - t0 < seconds:
            d = self.readsome(timeout=max(0.5, seconds - (time.time() - t0)))
            if not d:
                break
            out += d
        return out

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


# ---- 便捷:菜单式 oracle 循环 ----

def menu_query(c, option, prompt, payload, resp_markers=(b"\n",)):
    """发送菜单选项 → 等 prompt → 发 payload → 返回到行尾的响应。"""
    c.sendline(option)
    c.until(prompt)
    c.sendline(payload)
    return c.until(resp_markers[0])


# ---- selftest ----

def selftest():
    import threading

    def server(sock):
        # 模拟典型 CTF 服务:banner + prompt,同 flush 发多段(经典陷阱)
        conn, _ = sock.accept()
        conn.sendall(b"sbox: deadbeef\nChoose:\n1. enc\n2. flag\n")
        buf = b""
        awaiting_hex = False
        while True:
            d = conn.recv(4096)
            if not d:
                break
            buf += d
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                line = line.rstrip(b"\r")
                if awaiting_hex:
                    conn.sendall(line + b"\nChoose:\n1. enc\n2. flag\n")
                    awaiting_hex = False
                elif line == b"1":
                    conn.sendall(b"(hex) text: ")
                    awaiting_hex = True
                elif line.startswith(b"2"):
                    conn.sendall(b"flag{test}\n")
                    conn.close()
                    return
                else:
                    conn.sendall(b"Choose:\n1. enc\n2. flag\n")

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    t = threading.Thread(target=server, args=(srv,), daemon=True)
    t.start()

    c = LineClient("127.0.0.1", port)
    line = c.until(b"\n")
    assert b"sbox" in line
    # 同 flush 的多段数据一次 until 取回,rest 不丢(铁律)
    menu = c.until(b"2. flag\n")
    assert b"1. enc" in menu, menu
    c.sendline("1")
    r = c.until(b"(hex) text: ")
    c.sendline("0123")
    # 响应与下一菜单同 flush:先取行,再取菜单,rest 不丢
    resp = c.until(b"\n")
    assert resp.strip() == b"0123", resp
    menu = c.until(b"2. flag\n")
    assert b"1. enc" in menu
    c.sendline("2")
    flag = c.until(b"\n")
    assert flag.strip() == b"flag{test}", flag
    tail = c.drain(2)
    assert b"flag{test}" in (flag + tail)
    c.close()
    srv.close()
    print("netclient selftest PASS (buffered until / no-rest-loss / drain)")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        print(__doc__)
