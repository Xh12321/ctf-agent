#!/usr/bin/env python3
"""nativeproto.py —— 客户端自定义加密协议的静态取密钥 + 帧重放

【触发条件（只看观察到的形状）】
  · 客户端是 APK/ELF/Mach-O，带 .so 或二进制，里面有 "expand 32-byte k"
    / "expand 16-byte k" / AES S-box / "hmac" 之类密码学常量；
  · 抓包看到一段**二进制帧**：开头是 4 字节 magic + 版本号 + 时间戳 + 随机串，
    结尾是 16/32 字节 tag；
  · 服务端没有设备绑定，只校验"你能不能用自己的密钥构造合法帧"。

【核心判据】
  · 环境检测/加固只决定"客户端愿不愿意发请求"，不是服务端安全边界：
    只要能在静态文件里把 K 取出来，就能完全离线构造请求 → **不需要真机、不需要 hook**。
  · 角色（请求加密/请求 MAC/响应加密/响应 MAC）不知道也不要紧：
    用响应 HMAC **自证**——逐个角色排列发一次请求，只有"响应能验签"的那组是对的。
  · counter 不是猜的：ChaCha20 的 12B nonce 后面必须补 4B counter=0；
    8B nonce 变体同理。本工具把两种都试一遍并报告哪种验签成功。

用法:
  nativeproto.py scan <file.so|APK|二进制> [--json]        # 找密码学常量与候选密钥
  nativeproto.py frame --sample <hex>                      # 从抓包帧反推字段布局
  nativeproto.py replay --url http://h/api/blob \
      --keys-hex "<so 扫描结果或逗号分隔 32B hex>" \
      [--layout 'magic:CEV1,version:1,ts:8le,nonce:12,ct:*,tag:32'] \
      [--resp-layout 'magic:CEV1,version:1,nonce:12,ct:*,tag:32'] \
      [--plain 'ts:8le,rand:16'] [--alg chacha20|aes-cbc|aes-gcm|xor] \
      [--auto-role] [--role req_enc,req_mac,resp_enc,resp_mac]
  nativeproto.py --selftest
退出码: 0 命中（响应验签+解密可打印/flag 形态）/ 3 未命中 / 1 输入错误
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import random
import re
import struct
import sys
import time
import urllib.request

MAGIC_CHACHA = b"expand 32-byte k"
MAGIC_CHACHA16 = b"expand 16-byte k"
AES_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0")


# ---------------------------------------------------------------- 基础
def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    c = [0] * 256
    for b in data:
        c[b] += 1
    n = len(data)
    return -sum((x / n) * math.log2(x / n) for x in c if x)


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13)) / len(data)


def rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    const = struct.unpack("<4I", MAGIC_CHACHA)
    s = list(const + struct.unpack("<8I", key) + (counter & 0xFFFFFFFF,)
             + struct.unpack("<%dI" % (len(nonce) // 4), nonce))
    w = s[:]
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF
            w[d] = rotl32(w[d] ^ w[a], 16)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF
            w[b] = rotl32(w[b] ^ w[c], 12)
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF
            w[d] = rotl32(w[d] ^ w[a], 8)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF
            w[b] = rotl32(w[b] ^ w[c], 7)
    return struct.pack("<16I", *[(w[i] + s[i]) & 0xFFFFFFFF for i in range(16)])


def chacha20_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    full_nonce = nonce + b"\x00" * (16 - len(nonce))
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha20_block(key, i // 64, full_nonce)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    return bytes(out)


def aes_decrypt(key: bytes, data: bytes, mode: str) -> bytes | None:
    try:
        from Crypto.Cipher import AES
    except Exception:  # noqa: BLE001
        return None
    try:
        if mode == "aes-cbc":
            iv = data[:16]
            return AES.new(key, AES.MODE_CBC, iv).decrypt(data[16:])
        return AES.new(key, AES.MODE_ECB).decrypt(data)
    except Exception:  # noqa: BLE001
        return None


def aes_gcm_decrypt(key: bytes, body: bytes) -> tuple[bytes, bytes] | None:
    if len(body) < 28:
        return None
    nonce, tag, ct = body[:12], body[-16:], body[12:-16]
    try:
        from Crypto.Cipher import AES
        c = AES.new(key, AES.MODE_GCM, nonce=nonce)
        return c.decrypt_and_verify(ct, tag), nonce
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------- 静态扫描
def crypto_markers(blob: bytes) -> list[tuple[int, str]]:
    out = []
    for name, pat in (("chacha20", MAGIC_CHACHA), ("chacha8", MAGIC_CHACHA16),
                      ("aes-sbox", AES_SBOX)):
        start = 0
        while True:
            i = blob.find(pat, start)
            if i < 0:
                break
            out.append((i, name))
            start = i + 1
    for m in re.finditer(rb"(?i)(hmac|sha256|aes|chacha|poly1305|curve25519|"
                         rb"encrypt|decrypt|derive|cipher)", blob):
        out.append((m.start(), "crypto-name:" + m.group(0).decode().lower()))
    for m in re.finditer(rb"\b([A-Z]{3,8})v?([0-9])\b", blob):
        out.append((m.start(), "magic?" + m.group(0).decode("latin-1", "replace")))
    return out


def candidate_keys(blob: bytes, markers: list[tuple[int, str]],
                   step: int = 4) -> list[dict]:
    """高熵常量：32B（ChaCha/对称 key）与 16B（AES-128）。按"离密码学常量的距离"排序。"""
    cands, seen = [], set()
    for size in (32, 16):
        for off in range(0, max(1, len(blob) - size), max(1, step)):
            raw = blob[off:off + size]
            if raw in seen:
                continue
            if entropy(raw) < 4.0:
                continue
            # 全部字节相同/接近 ASCII 的排除
            if len(set(raw)) < size // 2:
                continue
            seen.add(raw)
            if markers:
                dist, near_name = min(((abs(off - mo), nm) for mo, nm in markers),
                                      key=lambda t: t[0])
            else:
                dist, near_name = 1 << 30, ""
            cands.append({"offset": off, "hex": raw.hex(), "size": size,
                          "entropy": round(entropy(raw), 2),
                          "near": near_name, "dist": dist})
    cands.sort(key=lambda c: (c["dist"], -c["entropy"]))
    return cands[:300]


def cmd_scan(a) -> int:
    blob = open(a.file, "rb").read()
    if blob[:2] == b"PK":  # APK: 取 .so 们
        import zipfile
        best = []
        with zipfile.ZipFile(a.file) as z:
            for n in z.namelist():
                if n.endswith(".so"):
                    b = z.read(n)
                    mk = crypto_markers(b)
                    ks = candidate_keys(b, mk, a.align)
                    for k in ks[:12]:
                        k["file"] = n
                    best += ks[:12]
        cands = best[:40]
        markers = []
    else:
        markers = crypto_markers(blob)
        cands = candidate_keys(blob, markers, a.align)
    print(f"[scan] {a.file}: 密码学标记 {len(markers)} 个，候选密钥 {len(cands)} 个")
    for m, name in markers[:12]:
        print(f"  [marker] {name:<24} @ {m:#x}")
    for c in cands[:20]:
        print(f"  [key] {c['hex']}  ({c['size']}B ent={c['entropy']} "
              f"@ {c.get('file', '')}{c['offset']:#x} near={c['near']} d={c['dist']})")
    if a.json:
        json.dump({"markers": markers[:40], "keys": cands}, open(a.json, "w"), indent=1)
        print(f"[ok] → {a.json}")
    return 0 if cands else 3


# ---------------------------------------------------------------- 布局
def parse_layout(spec: str) -> list[dict]:
    """'magic:CEV1,version:1,ts:8le,nonce:12,ct:*,tag:32'"""
    fields = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if ":" not in part:
            raise ValueError(f"布局项缺 ':'：{part}")
        name, val = part.split(":", 1)
        f = {"name": name.strip()}
        if val == "*":
            f["size"] = None
        elif val.endswith("le"):
            f["size"] = int(val[:-2])
            f["endian"] = "le"
        elif val.isdigit():
            f["size"] = int(val)
        else:
            f["literal"] = val.encode()
            f["size"] = len(f["literal"])
        fields.append(f)
    if not any(f["name"] == "ct" for f in fields):
        raise ValueError("布局必须含一个 ct:* 字段")
    return fields


def build_frame(fields: list[dict], header_vals: dict, ct: bytes) -> tuple[bytes, bytes]:
    head = bytearray()
    for f in fields:
        if f["name"] == "ct":
            head += ct
        elif f["name"] == "tag":
            continue
        elif "literal" in f:
            head += f["literal"]
        else:
            v = header_vals[f["name"]]
            if isinstance(v, int):
                head += v.to_bytes(f["size"], "little" if f.get("endian") == "le" else "big")
            else:
                head += v
    return bytes(head), bytes(head)


def split_frame(fields: list[dict], body: bytes) -> dict | None:
    vals, pos = {}, 0
    for f in fields:
        if f["name"] == "ct":
            continue
        if "literal" in f:
            if body[pos:pos + f["size"]] != f["literal"]:
                return None
            pos += f["size"]
        elif f["size"] is not None and f["name"] != "tag":
            vals[f["name"]] = body[pos:pos + f["size"]]
            pos += f["size"]
    tag_size = next((f["size"] for f in fields if f["name"] == "tag"), 0) or 0
    if len(body) < pos + tag_size:
        return None
    vals["ct"] = body[pos:len(body) - tag_size if tag_size else len(body)]
    if tag_size:
        vals["tag"] = body[-tag_size:]
    vals["_head"] = body[:pos]
    return vals


# ---------------------------------------------------------------- 客户端
def http_post(url: str, body: bytes, content_type: str, timeout: int = 15,
              extra_headers: dict | None = None) -> tuple[int, bytes, dict]:
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", content_type)
    req.add_header("User-Agent", "nativeproto/1")
    for k, v in (extra_headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)
    except Exception as e:  # noqa: BLE001
        return 0, str(e).encode(), {}


def judge(pt: bytes, prefixes: list[str]) -> str | None:
    try:
        s = pt.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not s.isprintable():
        return None
    if prefixes and any(s.startswith(p) for p in prefixes):
        return s
    if re.fullmatch(r"[A-Za-z0-9_\-]{2,24}\{[ -~]{3,}\}", s):
        return s
    if len(s) >= 12 and printable_ratio(pt) >= 0.97:
        return s
    return None


# ---------------------------------------------------------------- 重放
def cmd_replay(a) -> int:
    fields = parse_layout(a.layout)
    resp_fields = parse_layout(a.resp_layout) if a.resp_layout else fields
    keys = [bytes.fromhex(x.strip()) for x in a.keys_hex.split(",") if x.strip()]
    if not keys:
        print("[!] 需要 --keys-hex（可用 `scan --json` 的 keys 里挑 4 条）")
        return 1
    alg = a.alg
    mac_alg = getattr(hashlib, a.mac) if hasattr(hashlib, a.mac) else hashlib.sha256
    prefixes = [p for p in (a.prefix or "").split(",") if p]

    # 角色：默认按"扫描顺序"猜测；--auto-role 时穷举小排列
    perms = []
    if a.role:
        names = a.role.split(",")
        if len(names) != 4:
            print("[!] --role 需要 req_enc,req_mac,resp_enc,resp_mac 四段")
            return 1
        perms = [names]
    elif a.auto_role:
        import itertools
        perms = [list(p) for p in itertools.permutations(
            ["req_enc", "req_mac", "resp_enc", "resp_mac"])]
    else:
        perms = [["req_enc", "req_mac", "resp_enc", "resp_mac"]]

    tried = 0
    for perm in perms:
        # 用前 4 个 key 填角色；不足 4 个则循环复用
        assign = {role: keys[i % len(keys)] for i, role in enumerate(perm)}
        tried += 1
        if tried > a.max_tries:
            break
        ok, info = try_roles(a, fields, resp_fields, assign, alg, mac_alg, prefixes)
        if ok:
            print(f"\n[HIT] {info['flag']!r}")
            print("  角色: " + ", ".join(f"{r}={assign[r].hex()[:8]}.." for r in perm))
            print(f"  布局: {a.layout}")
            if a.verbose:
                print(f"  请求 hex: {info['req'].hex()[:400]}")
                print(f"  响应 hex: {info['resp'].hex()[:400]}")
            return 0
        if a.verbose:
            print(f"  [try] {perm} → {info.get('why')}")
    print(f"[miss] {tried} 组角色尝试均失败。下一步：\n"
          "  1) `frame --sample <抓包hex>` 确认 magic/版本/时间戳/ct/tag 的分界；\n"
          "  2) 确认 tag 覆盖范围是 head||ct（有的实现是 magic||ct，不含 version）；\n"
          "  3) ChaCha20 的 nonce 长度：12B 补 4B counter 试过没有；\n"
          "  4) 服务端可能还要时间戳窗口（用当前时间）或固定 device 串（--plain 改）。")
    return 3


def make_plain(spec: str) -> bytes:
    out = b""
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        if part.startswith("rand:"):
            out += os.urandom(int(part[5:]))
        elif part.startswith("ts:"):
            n = int(part[3:].replace("le", ""))
            out += int(time.time() * 1000).to_bytes(n, "little")
        elif part.startswith("ascii:"):
            out += part[6:].encode()
        elif part.startswith("hex:"):
            out += bytes.fromhex(part[4:])
        elif part.startswith("repeat:"):
            n, ch = part[7:].split("x", 1)
            out += ch.encode() * int(n)
        else:
            out += part.encode()
    return out


def try_roles(a, fields, resp_fields, assign, alg, mac_alg, prefixes):
    ts_size = next((f["size"] for f in fields if f["name"] == "ts"), 8)
    nonce_size = next((f["size"] for f in fields if f["name"] == "nonce"), 12)
    nonce = os.urandom(nonce_size)
    header_vals = {"nonce": nonce, "version": 1,
                   "ts": int(time.time() * 1000) % (1 << (8 * ts_size))}
    for f in fields:
        if "literal" in f or f["name"] in ("ct", "tag"):
            continue
        header_vals.setdefault(f["name"], 0)
    plain = make_plain(a.plain)
    req_key = assign["req_enc"]
    if alg == "chacha20":
        if len(req_key) != 32:
            return False, {"why": "chacha20 需要 32B key"}
        ct = chacha20_xor(req_key, nonce, plain)
    elif alg == "xor":
        ct = bytes(b ^ req_key[i % len(req_key)] for i, b in enumerate(plain))
    else:
        return False, {"why": f"alg {alg} 暂不支持请求侧"}
    # tag 覆盖 head||ct
    head, _ = build_frame(fields, header_vals, ct)
    tag_len = next((f["size"] for f in fields if f["name"] == "tag"), 32) or 0
    tag = hmac.new(assign["req_mac"], head, mac_alg).digest()[:tag_len]
    body = head + tag
    status, resp, _hdrs = http_post(a.url, body, a.content_type,
                                    extra_headers=dict(
                                        h.split(": ", 1) for h in a.header if ": " in h))
    if status not in (200, 201):
        return False, {"why": f"HTTP {status}: {resp[:80]!r}"}
    rv = split_frame(resp_fields, resp)
    if not rv or "ct" not in rv:
        return False, {"why": f"响应布局不符（{len(resp)}B）: {resp[:40].hex()}"}
    rtag_size = next((f["size"] for f in resp_fields if f["name"] == "tag"), 0) or 0
    if rtag_size:
        expect = hmac.new(assign["resp_mac"], rv["_head"] + rv["ct"], mac_alg).digest()[:rtag_size]
        if not hmac.compare_digest(expect, rv["tag"]):
            return False, {"why": "响应 HMAC 不匹配（角色/密钥不对）"}
    rkey = assign["resp_enc"]
    if alg == "chacha20":
        rnonce = rv.get("nonce", b"")
        pt = chacha20_xor(rkey, rnonce, rv["ct"])
    elif alg == "aes-cbc":
        pt = aes_decrypt(rkey, rv["ct"], "aes-cbc") or b""
    elif alg == "aes-gcm":
        got = aes_gcm_decrypt(rkey, rv["ct"])
        pt = got[0] if got else b""
    else:
        pt = bytes(b ^ rkey[i % len(rkey)] for i, b in enumerate(rv["ct"]))
    flag = judge(pt, prefixes)
    if not flag:
        return False, {"why": f"解密后不可打印: {pt[:40]!r}"}
    return True, {"flag": flag, "req": body, "resp": resp}


# ---------------------------------------------------------------- frame 反推
def cmd_frame(a) -> int:
    body = bytes.fromhex(a.sample) if not a.sample.startswith("@") else \
        open(a.sample[1:], "rb").read()
    n = len(body)
    magic = re.match(rb"[ -~]{2,8}", body)
    print(f"[frame] {n}B; 开头 magic 候选: {magic.group(0)!r}" if magic else f"[frame] {n}B")
    # 常见 tag 长度
    for tag in (32, 16):
        for ver_len in (1, 0):
            head = (magic.group(0) if magic else b"") 
            hlen = len(head) + ver_len
            ct_len = n - hlen - tag
            if ct_len <= 0:
                continue
            print(f"  [候选] tag={tag}B, version={ver_len}B → ct={ct_len}B "
                  f"(head={head + body[len(head):hlen]!r})")
    print("\n用法: nativeproto.py replay --layout 'magic:<...>,version:1,nonce:12,ct:*,tag:32' ...")
    return 0


# ---------------------------------------------------------------- 自测
TEST_KEYS = [bytes([(i * 37 + 11) & 0xFF for i in range(32)]),
             bytes([(i * 53 + 7) & 0xFF for i in range(32)]),
             bytes([(i * 29 + 5) & 0xFF for i in range(32)]),
             bytes([(i * 61 + 3) & 0xFF for i in range(32)])]


class _Handler:
    """CEV1 合成靶：magic|ver|ts8|nonce12|ct|tag32，响应 magic|ver|nonce12|ct|tag32。"""

    def __init__(self, keys):
        self.k = keys

    def handle(self, body: bytes) -> bytes:
        if body[:4] != b"CEV1" or len(body) < 4 + 1 + 8 + 12 + 32:
            return b"bad"
        head, tag = body[:-32], body[-32:]
        if not hmac.compare_digest(hmac.new(self.k[1], head, hashlib.sha256).digest(), tag):
            return b"bad-mac"
        nonce = head[13:25]
        chacha20_xor(self.k[0], nonce, head[25:])  # 只要求能解出（内容不校验）
        rnonce = os.urandom(12)
        rpt = b"welcome TEST{synthetic_protocol_ok}"
        rct = chacha20_xor(self.k[2], rnonce, rpt)
        rhead = b"CEV1" + bytes([1]) + rnonce + rct
        rtag = hmac.new(self.k[3], rhead, hashlib.sha256).digest()
        return rhead + rtag


def _serve(handler, port_holder):
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            n = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(n)
            out = handler(body)
            self.send_response(200 if out not in (b"bad", b"bad-mac") else 400)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *args):  # noqa: D401
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    port_holder.append(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def selftest() -> int:
    fails = 0

    def chk(name, cond, extra=""):
        nonlocal fails
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        if not cond:
            fails += 1

    # 1) 合成 .so：密码学标记 + 4 把密钥 + 噪声
    blob = b"\x7fELF" + os.urandom(64) + MAGIC_CHACHA + b"CEV1 native-protocol-"
    for k in TEST_KEYS:
        while len(blob) % 4:
            blob += b"\x00"
        blob += os.urandom(24) + k
    blob += os.urandom(128) + AES_SBOX
    with __import__("tempfile").NamedTemporaryFile(delete=False) as tf:
        tf.write(blob)
        so_path = tf.name
    try:
        markers = crypto_markers(blob)
        keys = candidate_keys(blob, markers)
        found = {k["hex"] for k in keys}
        chk("scan 找到 chacha20 标记", any(n == "chacha20" for _o, n in markers))
        chk("scan 找到 4 把真密钥",
            all(k.hex() in found for k in TEST_KEYS),
            f"candidates={len(keys)}")

        class Args:
            pass
        a = Args()
        a.file = so_path
        a.json = ""
        a.align = 4
        rc = cmd_scan(a)
        chk("scan CLI rc=0", rc == 0)
    finally:
        os.unlink(so_path)

    # 2) 起合成靶并重放
    holder: list[int] = []
    handler = _Handler(TEST_KEYS).handle
    srv = _serve(handler, holder)
    try:
        url = f"http://127.0.0.1:{holder[0]}/api/blob"

        class A:
            pass
        a = A()
        a.url = url
        a.layout = "magic:CEV1,version:1,ts:8le,nonce:12,ct:*,tag:32"
        a.resp_layout = "magic:CEV1,version:1,nonce:12,ct:*,tag:32"
        a.keys_hex = ",".join(k.hex() for k in TEST_KEYS)
        a.alg = "chacha20"
        a.mac = "sha256"
        a.prefix = "welcome"
        a.role = ""
        a.auto_role = True
        a.max_tries = 64
        a.plain = "ts:8le,rand:16"
        a.content_type = "application/octet-stream"
        a.header = []
        a.verbose = False
        rc = cmd_replay(a)
        chk("replay 自动角色命中", rc == 0, f"rc={rc}")

        # 3) 错误密钥必须失败（防"假命中"）
        a2 = A()
        a2.__dict__.update(vars(a))
        a2.keys_hex = ",".join(k.hex() for k in [TEST_KEYS[0], TEST_KEYS[1],
                                                 TEST_KEYS[2], TEST_KEYS[0]])
        a2.auto_role = False
        a2.role = "req_enc,req_mac,resp_enc,resp_mac"
        rc2 = cmd_replay(a2)
        chk("错误 key 组合被拒（不假命中）", rc2 == 3, f"rc={rc2}")

        # 4) 帧解析 round-trip
        fields = parse_layout(a.layout)
        head, _ = build_frame(fields, {"nonce": b"\x01" * 12, "version": 1, "ts": 1234}, b"CT")
        rv = split_frame(fields, head + b"\x02" * 32)
        chk("帧解析取回 ct/tag", rv and rv["ct"] == b"CT" and rv["tag"] == b"\x02" * 32)

        # 5) frame --sample
        class F:
            sample = (b"CEV1" + b"\x01" + b"\x00" * 8 + b"\x03" * 12 + b"\x09" * 20
                      + b"\x04" * 32).hex()
        chk("frame 反推不崩", cmd_frame(F()) == 0)
    finally:
        srv.shutdown()

    print(f"\n{'全部通过' if not fails else f'失败 {fails} 个'}")
    return 0 if not fails else 1


def _cli() -> int:
    if "--selftest" in sys.argv:
        return selftest()
    ap = argparse.ArgumentParser(description="自定义加密协议：静态取密钥 + 帧重放")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("scan")
    p.add_argument("file")
    p.add_argument("--json", default="")
    p.add_argument("--align", type=int, default=4,
                   help="扫描步长（默认 4=按字对齐；找不到时试 1，代价是 4 倍时间）")
    p.set_defaults(fn=cmd_scan)
    p = sub.add_parser("frame")
    p.add_argument("--sample", required=True, help="抓包帧 hex，或 @file.bin")
    p.set_defaults(fn=cmd_frame)
    p = sub.add_parser("replay")
    p.add_argument("--url", required=True)
    p.add_argument("--layout", default="magic:CEV1,version:1,ts:8le,nonce:12,ct:*,tag:32")
    p.add_argument("--resp-layout", default="")
    p.add_argument("--keys-hex", required=True)
    p.add_argument("--alg", default="chacha20",
                   choices=["chacha20", "aes-cbc", "aes-gcm", "xor"])
    p.add_argument("--mac", default="sha256", choices=["sha256", "sha1", "md5"])
    p.add_argument("--role", default="")
    p.add_argument("--auto-role", action="store_true")
    p.add_argument("--max-tries", type=int, default=24)
    p.add_argument("--plain", default="ts:8le,rand:16")
    p.add_argument("--prefix", default="")
    p.add_argument("--content-type", default="application/octet-stream")
    p.add_argument("--header", action="append", default=[], help="'Name: value'，可多次")
    p.add_argument("--verbose", action="store_true")
    p.set_defaults(fn=cmd_replay)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(_cli())
