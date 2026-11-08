#!/usr/bin/env python3
"""coarse_adapter 模板 —— 把「值域粗粒度预言机」接进 tools/coarsebisect.py。

用法:
  1) 复制到 work/<code>/adapter.py，改 HOST/PORT 与协议解析（只需两处）；
  2) python3 tools/coarsebisect.py run --adapter work/<code>/adapter.py \
         --bits <明文位宽> --pred ceilhalf_parity --submit submit
     （适配器实现 boot() 后，--n/--ct 可省略：工具会调用 boot() 自己取）

契约（coarsebisect 只认这三个可选符号）:
  boot()          -> (n, e, ct)   在**同一个连接**里读 banner 并保存会话；
  oracle(f)       -> 观测量(int)   工具会提交 v_ct = ct * f^e mod n；
                                  返回服务解出的**值域粗信号**（如 (x+y)&1、bitlen 奇偶）；
                                  工具已保证 m*f < n（无回绕），该窗口内这就是"比大小"。
  submit(m)       -> str（可选）   把恢复出的整数按题目约定编码后提交，换 flag。
"""
import re
import socket

HOST, PORT = "127.0.0.1", 9999
BLOCK_HINT_BITS = 128        # 明文位宽估计（工具会用 pow 自证并平移重试）

_state: dict = {}


def _recv_until(s, token: bytes, limit: int = 1 << 16) -> bytes:
    buf = b""
    while token not in buf and len(buf) < limit:
        d = s.recv(4096)
        if not d:
            break
        buf += d
    return buf


def boot():
    """读 banner 拿 n/e/ct，并保持这条连接（多数服务实例绑定连接）。"""
    s = socket.create_connection((HOST, PORT), timeout=10)
    banner = _recv_until(s, b"> ")
    n = int(re.search(rb"n\s*=\s*(\d+)", banner).group(1))
    e = int(re.search(rb"e\s*=\s*(\d+)", banner).group(1))
    ct = int(re.search(rb"0x([0-9a-fA-F]+)", banner).group(1), 16)
    _state.update(s=s, n=n, e=e, ct=ct)
    return n, e, ct


def oracle(f: int) -> int:
    if "s" not in _state:
        boot()
    s, n, e, ct = _state["s"], _state["n"], _state["e"], _state["ct"]
    v_ct = (ct * pow(f, e, n)) % n
    s.sendall(b"1\n")
    _recv_until(s, b"hex: ")
    s.sendall(format(v_ct, "x").encode() + b"\n")
    out = _recv_until(s, b"> ")
    m = re.search(rb"\(\s*(-?\d+)\s*,\s*(-?\d+)\s*\)", out)     # 走位类：回终点坐标
    if m:
        return (int(m.group(1)) + int(m.group(2))) & 1
    m2 = re.search(rb"bitlen\D+(\d+)", out)                     # 只回比特长度
    if m2:
        return int(m2.group(1)) & 1
    raise RuntimeError(f"无法解析服务响应: {out[:200]!r}")


def submit(m: int) -> str:
    """按 2bit/步 编码为方向字母提交（L/R/U/D 约定按题目改）。"""
    b = max(m.bit_length(), 1)
    b += b & 1
    bits = format(m, f"0{b}b")
    table = {"00": "L", "01": "R", "10": "U", "11": "D"}
    path = "".join(table[bits[i:i + 2]] for i in range(0, b, 2))
    if "s" not in _state:
        boot()
    s = _state["s"]
    s.sendall(b"2\n")
    _recv_until(s, b"Solution: ")
    s.sendall(path.encode() + b"\n")
    return _recv_until(s, b"\n").decode(errors="replace").strip()


if __name__ == "__main__":
    n, e, ct = boot()
    print(f"n={n.bit_length()} bit  e={e}  ct={ct.bit_length()} bit")
