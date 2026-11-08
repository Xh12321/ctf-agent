#!/usr/bin/env python3
"""septable adapter 模板 —— 把「CTR 形状的线性尾部密码服务」接进 tools/cryptolab/septable.py。

用法:
  python3 tools/cryptolab/septable.py collect --adapter work/<code>/adapter.py \
      --out work/<code>/pairs.json --target work/<code>/target.json --min-samples 900
  python3 tools/cryptolab/septable.py solve --pairs work/<code>/pairs.json \
      --target work/<code>/target.json --linear aes10

契约:
  boot()              -> (flag_nonce: bytes12, flag_ct: bytes)   读 banner，保持连接
  encrypt(pt: bytes)  -> (nonce: bytes12, ct: bytes)             ct = pt XOR E(nonce||ctr_be32)
如果服务把 nonce/counter 拼法不同（小端、counter 从 1 起），改 encrypt 里那两行。
"""
import re
import socket

HOST, PORT = "127.0.0.1", 9998
_state: dict = {}


def _recv_until(s, token: bytes, limit: int = 1 << 20) -> bytes:
    buf = b""
    while token not in buf and len(buf) < limit:
        d = s.recv(65536)
        if not d:
            break
        buf += d
    return buf


def boot():
    s = socket.create_connection((HOST, PORT), timeout=15)
    banner = _recv_until(s, b"pt> ")
    nonce = bytes.fromhex(re.search(rb"flag:\s*([0-9a-f]{24})", banner).group(1).decode())
    ct = bytes.fromhex(re.search(rb"flag:\s*[0-9a-f]{24}\s*([0-9a-f]+)", banner).group(1).decode())
    _state.update(s=s)
    return nonce, ct


def encrypt(pt: bytes):
    if "s" not in _state:
        boot()
    s = _state["s"]
    s.sendall(pt + b"\n")
    out = _recv_until(s, b"pt> ")
    nonce = bytes.fromhex(re.search(rb"ct:\s*([0-9a-f]{24})", out).group(1).decode())
    ct = bytes.fromhex(re.search(rb"ct:\s*[0-9a-f]{24}\s*([0-9a-f]+)", out).group(1).decode())
    return nonce, ct
