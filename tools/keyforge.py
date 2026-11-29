#!/usr/bin/env python3
"""keyforge.py —— 客户端"密钥素材组合"搜索：把散落在包里的常量拼回明文

【触发条件（只看观察到的形状，不看题目）】
  · 客户端分发物里有一段**高熵密文**（res/raw、assets、JS 常量数组、DEX fill-array-data、
    Electron app.asar 里的二进制文件），长度通常 16~512 字节；
  · 包里同时存在若干"像密钥素材"的东西：Base64 常量、短 ASCII 串、签名证书、
    数字/十六进制常量、打包的 JS 源（密钥在运行时拼出来）；
  · 明文是 flag 形态（`xxx{...}`）或至少是长可打印文本。

【核心判据】
  纯客户端加密 = 攻击者拥有全部输入。所以不必"读懂算法"：
    1) 把包里所有**素材**收齐（原始字节、Base64 解码、hex 解码、SHA-256/SHA-1/MD5、
       ROT13、大小写、证书 DER 及其摘要、JS 常量求值结果、JS 派生函数的返回值）；
    2) 枚举**组合**（单素材 / 素材异或对 / 证书摘要⊕常量 / 字符串+数字拼接）；
    3) 枚举**逐字节变换**（循环 XOR、逐字节循环移位后 XOR、加减、RC4、AES-ECB/CBC；
       以及"单字节 XOR"这条最快的路）；
    4) 用**明文判据**（前缀/大括号形态/可打印率）筛，再**回环加密**自证。
  命中会打印完整 recipe（素材名 + 组合方式 + 变换），可原样复现。
  三个最常见的误判：Base64 缺 `=` 填充、证书哈希算成了整段 PKCS#7、只用了两层里的
  一层（必须 seed 与证书摘要同时参与）——这三条工具都内建。

用法:
  keyforge.py apk <file.apk> [--prefix 'flag{'] [--json inv.json] [--time 120]
  keyforge.py dir <目录> [--prefix ...]          # 解开的 app、asar 目录、Electron app
  keyforge.py asar <app.asar> [--prefix ...]
  keyforge.py file <二进制>                       # 单个文件（含 Mach-O/so）
  keyforge.py harvest <路径> [--json inv.json]    # 只收集素材，不做搜索
  keyforge.py solve --inventory inv.json [--prefix ...]
  keyforge.py pem <证书/ PKCS#7 / PEM>            # 只取单张证书 DER + 摘要
  keyforge.py --selftest
退出码: 0 找到强命中 / 4 只找到弱命中(可打印但无 flag 形态) / 3 未命中 / 1 输入错误
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import math
import os
import re
import struct
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
JSEVAL = os.path.join(HERE, "jseval.py")

HIGH_ENTROPY = 3.2
MAX_MATERIALS = 900
MAX_CTS = 48
MAX_CT_LEN = 4096


# ---------------------------------------------------------------- 基础工具
def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13)) / len(data)


def looks_b64(s: str) -> bool:
    if not (12 <= len(s) <= 4096):
        return False
    if not re.fullmatch(r"[A-Za-z0-9+/_\-]+={0,2}", s):
        return False
    core = s.rstrip("=")
    if len(core) % 4 == 1:
        return False
    return any(c.isupper() for c in core) and any(c.islower() for c in core)


def b64d(s: str) -> bytes | None:
    s = s.strip()
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=False)
    except Exception:  # noqa: BLE001
        try:
            return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        except Exception:  # noqa: BLE001
            return None


def hexd(s: str) -> bytes | None:
    t = re.sub(r"[^0-9a-fA-F]", "", s)
    if len(t) < 16 or len(t) % 2:
        return None
    try:
        return bytes.fromhex(t)
    except Exception:  # noqa: BLE001
        return None


def rot13(s: str) -> str:
    out = []
    for ch in s:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + 13) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + 13) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def uleb(data: bytes, off: int) -> tuple[int, int]:
    val = shift = 0
    while off < len(data):
        b = data[off]
        off += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
        if shift > 28:
            break
    return val, off


# ---------------------------------------------------------------- 证书
def cert_der(blob: bytes) -> bytes | None:
    """从 PKCS#7 / PEM / 裸 DER 里取出**单张**证书 DER（多一个字节哈希就全变）。"""
    if b"-----BEGIN CERTIFICATE-----" in blob:
        try:
            import re as _re
            txt = blob.decode("latin-1")
            m = _re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----",
                           txt, _re.S)
            if m:
                return base64.b64decode(re.sub(r"\s", "", m.group(1)))
        except Exception:  # noqa: BLE001
            pass
    try:
        from asn1crypto import cms
        ci = cms.ContentInfo.load(blob)
        certs = ci["content"]["certificates"]
        if certs:
            return certs[0].chosen.dump()
    except Exception:  # noqa: BLE001
        pass
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        return x509.load_der_x509_certificate(blob).public_bytes(Encoding.DER)
    except Exception:  # noqa: BLE001
        pass
    # 裸 DER: SEQUENCE 长度必须精确等于文件长度
    if len(blob) > 8 and blob[0] == 0x30:
        try:
            total = blob[1]
            if total & 0x80:
                n = total & 0x7F
                total = int.from_bytes(blob[2:2 + n], "big")
                if 2 + n + total == len(blob):
                    return blob
            elif 2 + total == len(blob):
                return blob
        except Exception:  # noqa: BLE001
            pass
    return None


def cert_materials(blob: bytes, tag: str) -> list[dict]:
    der = cert_der(blob)
    if not der:
        return []
    mats = [
        {"name": f"cert:{tag}:der", "kind": "cert", "data": der.hex()},
        {"name": f"cert:{tag}:sha256", "kind": "digest",
         "data": hashlib.sha256(der).hexdigest()},
        {"name": f"cert:{tag}:sha1", "kind": "digest",
         "data": hashlib.sha1(der).hexdigest()},
        {"name": f"cert:{tag}:md5", "kind": "digest", "data": hashlib.md5(der).hexdigest()},
        {"name": f"cert:{tag}:b64", "kind": "b64",
         "data": base64.b64encode(der).decode()},
    ]
    return mats


# ---------------------------------------------------------------- DEX
def dex_strings(data: bytes) -> list[str]:
    if not data.startswith(b"dex\n"):
        return []
    try:
        size = struct.unpack_from("<I", data, 56)[0]
        off = struct.unpack_from("<I", data, 60)[0]
    except Exception:  # noqa: BLE001
        return []
    out, seen = [], set()
    for i in range(min(size, 20000)):
        try:
            sid = struct.unpack_from("<I", data, off + 4 * i)[0]
            _n, p = uleb(data, sid)
            end = data.index(b"\x00", p)
            s = data[p:end].decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        if 3 <= len(s) <= 200 and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def dex_fill_arrays(data: bytes) -> list[bytes]:
    """扫 fill-array-data payload（ident 0x0300）：DEX 里的硬编码字节数组。"""
    out, seen = [], set()
    i = 0
    n = len(data)
    while True:
        i = data.find(b"\x00\x03", i)
        if i < 0 or i + 8 > n:
            break
        try:
            width = struct.unpack_from("<H", data, i + 2)[0]
            size = struct.unpack_from("<I", data, i + 4)[0]
        except Exception:  # noqa: BLE001
            break
        if width in (1, 2, 4, 8) and 8 <= size <= 4096 and i + 8 + width * size <= n:
            raw = data[i + 8: i + 8 + width * size]
            if width != 1:
                raw = raw[::width]
            if len(raw) >= 8 and raw not in seen and entropy(raw) >= 2.6:
                seen.add(raw)
                out.append(raw)
        i += 2
    return out


# ---------------------------------------------------------------- asar
def asar_extract(path: str) -> tuple[dict, list[tuple[str, bytes]]]:
    data = open(path, "rb").read()
    idx = data.find(b'{"files"')
    if idx < 0:
        idx = data.find(b'{"files":')
    if idx < 0:
        raise ValueError("不是 asar：找不到 header JSON")
    # 括号配对找 JSON 结束
    depth, end = 0, None
    in_str, esc = False, False
    for j in range(idx, min(len(data), idx + 4 * 1024 * 1024)):
        ch = data[j:j + 1]
        if in_str:
            if esc:
                esc = False
            elif ch == b"\\":
                esc = True
            elif ch == b'"':
                in_str = False
            continue
        if ch == b'"':
            in_str = True
        elif ch == b"{":
            depth += 1
        elif ch == b"}":
            depth -= 1
            if depth == 0:
                end = j + 1
                break
    if end is None:
        raise ValueError("asar header JSON 不完整")
    header = json.loads(data[idx:end])
    base = (end + 3) & ~3
    files: list[tuple[str, bytes]] = []

    def walk(node, prefix):
        for name, ent in (node.get("files") or {}).items():
            p = f"{prefix}/{name}" if prefix else name
            if "files" in ent:
                walk(ent, p)
            else:
                try:
                    off = base + int(ent.get("offset", 0))
                    size = int(ent.get("size", 0))
                    if 0 <= size <= 64 * 1024 * 1024 and off + size <= len(data):
                        files.append((p, data[off:off + size]))
                except Exception:  # noqa: BLE001
                    continue

    walk(header, "")
    return header, files


# ---------------------------------------------------------------- 收集
class Inventory:
    def __init__(self):
        self.materials: list[dict] = []
        self.cts: list[dict] = []
        self.js_files: list[tuple[str, str]] = []   # (name, source)
        self.texts: list[tuple[str, str]] = []
        self.endpoints: set[str] = set()
        self.headers: set[str] = set()
        self.notes: list[str] = []
        self._mat_seen: set[bytes] = set()
        self._ct_seen: set[bytes] = set()

    def add_material(self, name: str, kind: str, data: bytes):
        if not data or len(data) > 8192:
            return
        if data in self._mat_seen:
            return
        if len(self._mat_seen) >= MAX_MATERIALS:
            return
        self._mat_seen.add(data)
        self.materials.append({"name": name, "kind": kind, "data": data.hex()})

    def add_ct(self, name: str, data: bytes):
        if not (8 <= len(data) <= MAX_CT_LEN) or data in self._ct_seen:
            return
        if len(self.cts) >= MAX_CTS:
            return
        self._ct_seen.add(data)
        self.cts.append({"name": name, "data": data.hex(),
                         "entropy": round(entropy(data), 2),
                         "len": len(data)})

    def add_text(self, name: str, text: str):
        self.texts.append((name, text))
        # 端点/自定义头：客户端逆向的后半程（接口清单）
        for m in re.finditer(r"https?://[A-Za-z0-9._:\-]{4,120}", text):
            self.endpoints.add(m.group(0).rstrip(".,\"')"))
        for m in re.finditer(r"/api/[A-Za-z0-9_./{}?=&:\-]{1,80}", text):
            self.endpoints.add(m.group(0))
        for m in re.finditer(r"\b(X-[A-Za-z0-9\-]{2,40}|Sec-[A-Za-z0-9\-]{2,40})"
                             r"(?=[\"']\s*[\),;:]|\s*\+|:\s*['\"])", text):
            self.headers.add(m.group(1))

    def to_json(self) -> dict:
        return {
            "materials": self.materials,
            "cts": self.cts,
            "js_files": [{"name": n, "source": s} for n, s in self.js_files],
            "texts": [{"name": n, "text": t} for n, t in self.texts[:40]],
            "endpoints": sorted(self.endpoints)[:80],
            "headers": sorted(self.headers)[:40],
            "notes": self.notes,
        }

    @staticmethod
    def from_json(d: dict) -> "Inventory":
        inv = Inventory()
        inv.materials = d.get("materials", [])
        inv.cts = d.get("cts", [])
        for x in d.get("js_files", []):
            inv.js_files.append((x["name"], x["source"]))
        inv.texts = [(x["name"], x["text"]) for x in d.get("texts", [])]
        inv.endpoints = set(d.get("endpoints", []))
        inv.headers = set(d.get("headers", []))
        return inv


def scan_bytes(name: str, blob: bytes, inv: Inventory, is_text: bool = False):
    """一个文件：文本进 texts/js，二进制看密文，任何东西都抽字符串素材。"""
    if blob.startswith(b"dex\n"):
        for s in dex_strings(blob):
            inv.add_text(f"{name}#dexstr", s)
            inv.add_material(f"dexstring:{s[:40]}", "string", s.encode("utf-8", "replace"))
        for i, a in enumerate(dex_fill_arrays(blob)):
            inv.add_ct(f"{name}#fillarray[{i}]", a)
            inv.add_material(f"dexarray:{name}[{i}]", "array", a)
        return
    if is_text or printable_ratio(blob) > 0.93:
        try:
            text = blob.decode("utf-8")
        except UnicodeDecodeError:
            text = blob.decode("latin-1")
        inv.add_text(name, text)
        if name.lower().endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")):
            inv.js_files.append((name, text))
        for lit in re.findall(r"['\"]([^'\"\n]{3,120})['\"]", text):
            inv.add_material(f"literal:{auth_tag(lit)}", "string", lit.encode("utf-8", "replace"))
        for lit in re.findall(r"\b([0-9a-fA-F]{16,})\b", text):
            h = hexd(lit)
            if h:
                inv.add_material(f"hexlit:{lit[:24]}", "hex", h)
        return
    # 二进制
    for m in re.finditer(rb"[\x20-\x7e]{4,120}", blob):
        s = m.group(0).decode("ascii", "replace")
        inv.add_material(f"binstr:{auth_tag(s)}", "string", s.encode())
    if len(blob) <= MAX_CT_LEN and entropy(blob) >= HIGH_ENTROPY and printable_ratio(blob) < 0.8:
        inv.add_ct(name, blob)


def auth_tag(s: str) -> str:
    """素材名只保留可读前缀，避免把密钥原文写进报告/日志。"""
    return re.sub(r"[^A-Za-z0-9_.:/#\[\]-]", "_", s)[:48]


def harvest_zip(path: str) -> Inventory:
    inv = Inventory()
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            if info.is_dir() or info.file_size > 8 * 1024 * 1024:
                continue
            name = info.filename
            try:
                blob = z.read(info)
            except Exception:  # noqa: BLE001
                continue
            low = name.lower()
            if low.startswith("meta-inf/") and low.endswith((".rsa", ".dsa", ".ec", ".p7b")):
                mats = cert_materials(blob, os.path.basename(name))
                for m in mats:
                    inv.add_material(m["name"], m["kind"], bytes.fromhex(m["data"])
                                     if m["kind"] != "b64" else m["data"].encode())
                if not mats:
                    inv.notes.append(f"{name}: 证书解析失败（可能是 v2 签名块，非 v1 PKCS#7）")
                continue
            if low.startswith(("res/raw/", "assets/")) or low.endswith(
                    (".bin", ".dat", ".enc", ".cfg", ".key", ".so", ".json", ".xml")):
                if low.endswith(".so"):
                    scan_bytes(name, blob, inv)
                    # .so 里的 32 字节对齐高熵常量（硬编码密钥）
                    for off in range(0, max(1, len(blob) - 32), 4):
                        cand = blob[off:off + 32]
                        if entropy(cand) >= 4.2:
                            inv.add_material(f"so32:{name}@{off:#x}", "array", cand)
                else:
                    scan_bytes(name, blob, inv, is_text=low.endswith((".json", ".xml", ".txt", ".md")))
            elif low.endswith((".dex", ".js", ".html", ".json", ".txt", ".xml", ".properties")):
                scan_bytes(name, blob, inv, is_text=low.endswith(
                    (".js", ".html", ".json", ".txt", ".xml", ".properties")))
            else:
                if len(blob) <= MAX_CT_LEN and entropy(blob) >= HIGH_ENTROPY:
                    inv.add_ct(name, blob)
    return inv


def harvest_dir(path: str) -> Inventory:
    inv = Inventory()
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__")]
        for fn in files:
            p = os.path.join(root, fn)
            if os.path.getsize(p) > 8 * 1024 * 1024:
                continue
            try:
                blob = open(p, "rb").read()
            except Exception:  # noqa: BLE001
                continue
            rel = os.path.relpath(p, path)
            low = fn.lower()
            if low.endswith((".rsa", ".dsa", ".ec", ".p7b", ".pem", ".crt", ".cer")):
                for m in cert_materials(blob, rel):
                    inv.add_material(m["name"], m["kind"],
                                     bytes.fromhex(m["data"]) if m["kind"] != "b64"
                                     else m["data"].encode())
                continue
            scan_bytes(rel, blob, inv, is_text=low.endswith(
                (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", ".txt", ".html",
                 ".xml", ".properties", ".md", ".yml", ".yaml", ".ini", ".conf")))
    return inv


def harvest_asar(path: str) -> Inventory:
    inv = Inventory()
    _header, files = asar_extract(path)
    for name, blob in files:
        low = name.lower()
        scan_bytes(name, blob, inv, is_text=low.endswith(
            (".js", ".json", ".txt", ".html", ".css", ".md", ".yml", ".yaml")))
    return inv


# ---------------------------------------------------------------- JS 常量接入
def js_boost(inv: Inventory, limit_files: int = 6) -> None:
    """用 node 把 JS 里的常量表达式/派生函数**真跑一遍**，结果当素材。"""
    if not inv.js_files or not os.path.exists(JSEVAL):
        return
    if not (subprocess.run(["bash", "-lc", "command -v node"],
                           capture_output=True).returncode == 0):
        inv.notes.append("无 node：跳过 JS 常量求值（密钥可能因此找不到）")
        return
    added = 0
    names_hint = re.compile(r"(derive|key|secret|token|license|sign|decrypt|encrypt|"
                            r"proof|auth|master)", re.I)
    for name, src in inv.js_files[:limit_files]:
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
            tf.write(src)
            tmp = tf.name
        try:
            p = subprocess.run([sys.executable, JSEVAL, "sweep", tmp, "--json"],
                               capture_output=True, text=True, timeout=60)
            if p.returncode == 0:
                try:
                    d = json.loads(p.stdout)
                except Exception:  # noqa: BLE001
                    d = {}
                for c in d.get("constants", []):
                    v = str(c.get("v", ""))
                    inv.add_material(f"jsconst:{auth_tag(v)}", "string", v.encode())
                    added += 1
                for c in d.get("concats", []):
                    v = str(c.get("v", ""))
                    inv.add_material(f"jsconcat:{auth_tag(v)}", "string", v.encode())
                    added += 1
                for v in d.get("literals", {}).get("atob", []):
                    inv.add_material("jsatob", "string", v.encode("utf-8", "replace"))
                    added += 1
                for v in d.get("literals", {}).get("fromcharcode", []):
                    inv.add_material("jsfromcharcode", "string", v.encode("utf-8", "replace"))
                    added += 1
                for v in d.get("literals", {}).get("hexarrays", []):
                    try:
                        inv.add_material("jshexarray", "array", bytes.fromhex(v))
                        added += 1
                    except Exception:  # noqa: BLE001
                        pass
                for v in d.get("literals", {}).get("b64", []):
                    try:
                        inv.add_material("jsb64", "array", bytes.fromhex(v))
                        added += 1
                    except Exception:  # noqa: BLE001
                        pass
            # 派生函数：名字像 key/derive 的零参函数直接调
            nodes = subprocess.run([sys.executable, JSEVAL, "nodes", tmp],
                                   capture_output=True, text=True, timeout=60)
            funcs = nodes.stdout.split() if nodes.returncode == 0 else []
            for fn in [f for f in funcs if names_hint.search(f)][:8]:
                r = subprocess.run([sys.executable, JSEVAL, "func", tmp, "--name", fn],
                                   capture_output=True, text=True, timeout=60)
                m = re.search(r"\[hit\] (.*)", r.stdout)
                if not m:
                    continue
                val = m.group(1).strip()
                if val.startswith("bytes:"):
                    inv.add_material(f"jsfunc:{fn}", "array", bytes.fromhex(val[6:]))
                elif val.startswith("buffer:"):
                    inv.add_material(f"jsfunc:{fn}", "array", bytes.fromhex(val[7:]))
                else:
                    inv.add_material(f"jsfunc:{fn}", "string", val.encode("utf-8", "replace"))
                added += 1
        except Exception as e:  # noqa: BLE001
            inv.notes.append(f"{name}: JS 求值失败 {e}")
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    if added:
        inv.notes.append(f"JS 常量层新增素材 {added} 条")


# ---------------------------------------------------------------- 密钥变体
def key_variants(inv: Inventory) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    seen: set[bytes] = set()

    def push(name, data):
        if not data or len(data) > 512 or data in seen:
            return
        seen.add(data)
        out.append((name, data))

    for m in inv.materials:
        raw = bytes.fromhex(m["data"]) if m["kind"] != "b64" else m["data"].encode()
        base = m["name"]
        push(base, raw)
        # 摘要只对"原始素材"算一次，避免 hash(hash(...)) 这类噪声
        if len(raw) <= 64 and "|" not in base:
            for alg, fn in (("sha256", hashlib.sha256), ("sha1", hashlib.sha1),
                            ("md5", hashlib.md5)):
                push(f"{base}|{alg}", fn(raw).digest())
        # 文本变换只对**真文本**做：对二进制密钥做 rot13 会造出"看起来也像 flag"
        # 的假明文（字母↔字母），是最容易骗过肉眼的一类误报。
        if printable_ratio(raw) >= 0.97:
            txt = raw.decode("latin-1")
            if 4 <= len(txt) <= 128:
                push(f"{base}|rot13", rot13(txt).encode("latin-1"))
                if txt.lower() != txt:
                    push(f"{base}|lower", txt.lower().encode("latin-1"))
                if txt.upper() != txt:
                    try:
                        push(f"{base}|upper", txt.upper().encode("latin-1"))
                    except UnicodeEncodeError:
                        pass
            if looks_b64(txt):
                dec = b64d(txt)
                if dec:
                    push(f"{base}|b64dec", dec)
            h = hexd(txt) if re.fullmatch(r"[0-9a-fA-F\s:,\-]{16,}", txt) else None
            if h:
                push(f"{base}|hexdec", h)
        if len(out) > 1200:
            break
    return out


def short_strings(inv: Inventory, cap: int = 36) -> list[str]:
    """拼密钥用的短串：优先"像名字/常量"的，长度 3..24。"""
    vals, seen = [], set()
    for m in inv.materials:
        try:
            s = bytes.fromhex(m["data"]).decode("utf-8")
        except Exception:  # noqa: BLE001
            continue
        if not (3 <= len(s) <= 24) or not s.isprintable():
            continue
        if s in seen:
            continue
        if re.fullmatch(r"[0-9]+", s) or re.fullmatch(r"[0-9a-fA-F]{16,}", s):
            continue
        seen.add(s)
        vals.append(s)
    return vals[:cap]


def numbers(inv: Inventory, cap: int = 60) -> list[str]:
    """拼密钥用的数字串：纯数字、hex 字面量的十进制/十六进制形式、JS 常量结果。"""
    vals, seen = [], set()

    def push(v):
        if v and v not in seen and len(v) <= 8:
            seen.add(v)
            vals.append(v)

    for m in inv.materials:
        name = m["name"]
        try:
            s = bytes.fromhex(m["data"]).decode("utf-8")
        except Exception:  # noqa: BLE001
            continue
        if re.fullmatch(r"[0-9]{1,8}", s):
            push(s)
        if name.startswith(("jsconst:", "jsfunc:", "jsconcat:")) and re.fullmatch(r"0?[0-9a-fA-F]{1,8}", s):
            push(s.lower())
        for m2 in re.finditer(r"0x([0-9a-fA-F]{1,8})", s):
            v = int(m2.group(1), 16)
            push(str(v))
            push(format(v, "x"))
    return vals[:cap]


# ---------------------------------------------------------------- 变换与判据
ROR_TABLE = {n: bytes((((b >> n) | (b << (8 - n))) & 0xFF) for b in range(256))
             for n in range(1, 8)}
ROL_TABLE = {n: bytes((((b << n) | (b >> (8 - n))) & 0xFF) for b in range(256))
             for n in range(1, 8)}


def op_xor(ct: bytes, key: bytes) -> bytes:
    k = len(key)
    return bytes(c ^ key[i % k] for i, c in enumerate(ct))


def op_ror_xor(ct: bytes, key: bytes, n: int) -> bytes:
    tbl = ROR_TABLE[n]
    k = len(key)
    return bytes(tbl[c] ^ key[i % k] for i, c in enumerate(ct))


def op_rol_xor(ct: bytes, key: bytes, n: int) -> bytes:
    tbl = ROL_TABLE[n]
    k = len(key)
    return bytes(tbl[c] ^ key[i % k] for i, c in enumerate(ct))


def op_rori_xor(ct: bytes, key: bytes, n: int) -> bytes:
    """逐字节循环右移 i%n 位后 XOR（"防静态特征"的常见写法）。"""
    k = len(key)
    out = bytearray(len(ct))
    for i, c in enumerate(ct):
        r = i % n
        out[i] = (ROR_TABLE[r][c] if r else c) ^ key[i % k]
    return bytes(out)


def op_roli_xor(ct: bytes, key: bytes, n: int) -> bytes:
    k = len(key)
    out = bytearray(len(ct))
    for i, c in enumerate(ct):
        r = i % n
        out[i] = (ROL_TABLE[r][c] if r else c) ^ key[i % k]
    return bytes(out)


def op_add(ct: bytes, key: bytes) -> bytes:
    k = len(key)
    return bytes((c + key[i % k]) & 0xFF for i, c in enumerate(ct))


def op_sub(ct: bytes, key: bytes) -> bytes:
    k = len(key)
    return bytes((c - key[i % k]) & 0xFF for i, c in enumerate(ct))


def op_rc4(ct: bytes, key: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray()
    i = j = 0
    for c in ct:
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(c ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)


def op_aes(ct: bytes, key: bytes, mode: str) -> bytes | None:
    if len(key) not in (16, 24, 32) or len(ct) < 16 or len(ct) % 16:
        return None
    try:
        from Crypto.Cipher import AES
    except Exception:  # noqa: BLE001
        return None
    try:
        if mode == "aes-ecb":
            return AES.new(key, AES.MODE_ECB).decrypt(ct)
        iv = key[:16] if len(key) >= 16 else b"\x00" * 16
        return AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
    except Exception:  # noqa: BLE001
        return None


FLAG_RE = re.compile(r"[A-Za-z0-9_\-]{2,24}\{[ -~]{3,}\}")


def judge(pt: bytes, prefixes: list[str]) -> tuple[str, str]:
    """返回 (strong/weak/none, 文本)。strong=有 flag 形态；weak=长可打印。"""
    try:
        s = pt.decode("utf-8")
    except UnicodeDecodeError:
        return "none", ""
    # 只认"整段都能打印"的明文：错误密钥常有 1~2 个字节恰好对上前缀，
    # 但整段必然混入控制字符/反斜杠噪声 —— 前缀命中必须再过这道门。
    if not s.isprintable() or "\\" in s or "\x7f" in s:
        return "none", s
    pr = printable_ratio(pt)
    if prefixes:
        for p in prefixes:
            if (s.startswith(p) and s.endswith("}") and len(s) >= len(p) + 3
                    and pr >= 0.97):
                return "strong", s
    if FLAG_RE.fullmatch(s) and pr >= 0.97 and s.endswith("}"):
        return "strong", s
    if len(pt) >= 12 and printable_ratio(pt) >= 0.97 and s.isprintable() and " " in s or (
            len(pt) >= 16 and printable_ratio(pt) >= 0.97 and s.isprintable()):
        return "weak", s
    return "none", s


# ---------------------------------------------------------------- 搜索
def search(inv: Inventory, prefixes: list[str], budget_s: float = 120.0,
           show_weak: bool = False, verbose: bool = False) -> int:
    import time
    t0 = time.time()
    cts = [(c["name"], bytes.fromhex(c["data"])) for c in inv.cts]
    if not cts:
        print("[miss] 没有高熵密文候选。先用 `harvest` 看素材，"
              "或用 `--ct` 手动指定文件（可能在 dex 字节数组里）。")
        return 3
    hits: list[tuple[str, str, str]] = []
    weaks: list[tuple[str, str, str]] = []
    print(f"[plan] 密文 {len(cts)}；开始单字节 XOR 快扫")
    for cname, ct in cts:
        for kb in range(256):
            pt = bytes(c ^ kb for c in ct)
            kind, text = judge(pt, prefixes)
            if kind == "strong":
                if not any(h[1].casefold() == text.casefold() for h in hits):
                    hits.append((kind, text, f"ct={cname} | key=single-byte {kb:#04x} | op=xor"))
                    print(f"[HIT] {text!r}\n      recipe: ct={cname} | key=single-byte {kb:#04x} | op=xor")
    keys = key_variants(inv)
    if not keys:
        if hits:
            return 0
        print("[miss] 没有密钥素材候选（单字节 XOR 已扫完）。")
        return 3
    print(f"[plan] 素材 {len(inv.materials)} → 密钥变体 {len(keys)}；"
          f"密文 {len(cts)}；预算 {budget_s:.0f}s")

    def record(kind, text, recipe):
        if kind == "strong":
            if not any(h[1].casefold() == text.casefold() for h in hits):
                hits.append((kind, text, recipe))
                print(f"[HIT] {text!r}\n      recipe: {recipe}")
        elif show_weak and len(weaks) < 24:
            if not any(h[1] == text for h in weaks):
                weaks.append((kind, text, recipe))

    def check(pt: bytes, recipe: str):
        kind, text = judge(pt, prefixes)
        if kind != "none":
            record(kind, text, recipe)

    # 1) 单素材/变体 × 全部变换
    for cname, ct in cts:
        for kname, key in keys:
            if time.time() - t0 > budget_s:
                print(f"[stop] 预算用尽（已枚举单素材层）")
                break
            check(op_xor(ct, key), f"ct={cname} | key={kname} | op=xor")
            check(op_add(ct, key), f"ct={cname} | key={kname} | op=add")
            check(op_sub(ct, key), f"ct={cname} | key={kname} | op=sub")
            check(op_rc4(ct, key), f"ct={cname} | key={kname} | op=rc4")
            for n in range(1, 8):
                check(op_ror_xor(ct, key, n), f"ct={cname} | key={kname} | op=ror(fixed%{n})^xor")
                check(op_rol_xor(ct, key, n), f"ct={cname} | key={kname} | op=rol(fixed%{n})^xor")
                check(op_rori_xor(ct, key, n), f"ct={cname} | key={kname} | op=ror(i%{n})^xor")
                check(op_roli_xor(ct, key, n), f"ct={cname} | key={kname} | op=rol(i%{n})^xor")
            for mode in ("aes-ecb", "aes-cbc"):
                pt = op_aes(ct, key, mode)
                if pt:
                    check(pt, f"ct={cname} | key={kname} | op={mode}")

    # 2) 两素材异或（证书摘要 ⊕ Base64 nonce 型）
    if time.time() - t0 < budget_s:
        small = [(n, k) for n, k in keys if len(k) <= 64][:420]
        for i in range(len(small)):
            ni, ki = small[i]
            for j in range(i + 1, len(small)):
                nj, kj = small[j]
                if time.time() - t0 > budget_s:
                    print("[stop] 预算用尽（已枚举异或对层）")
                    break
                # 对齐长度：循环截取较短者
                ln = min(len(ki), len(kj))
                pair = bytes(ki[x] ^ kj[x] for x in range(ln))
                for cname, ct in cts[:8]:
                    check(op_xor(ct, pair), f"ct={cname} | key=xor({ni},{nj}) | op=xor")
                    for n in (1, 7):
                        check(op_rori_xor(ct, pair, n),
                              f"ct={cname} | key=xor({ni},{nj}) | op=ror(i%{n})^xor")

    # 3) 三段拼接（字符串 + 数字 + 数字；密钥"运行时拼出来"的形态）
    if time.time() - t0 < budget_s:
        ss = short_strings(inv)
        nums = numbers(inv)
        print(f"[plan] 拼接层：短串 {len(ss)} × 数字 {len(nums)}² = {len(ss) * len(nums) ** 2}")
        done = 0
        for s in ss:
            for n1 in nums:
                for n2 in nums:
                    if time.time() - t0 > budget_s:
                        break
                    key = (s + n1 + n2).encode("utf-8", "replace")
                    if not (6 <= len(key) <= 40):
                        continue
                    done += 1
                    for cname, ct in cts[:4]:
                        check(op_xor(ct, key), f"ct={cname} | key=concat({auth_tag(s)},{n1},{n2}) | op=xor")
                        for n in (1, 7):
                            check(op_rori_xor(ct, key, n),
                                  f"ct={cname} | key=concat({auth_tag(s)},{n1},{n2}) | op=ror(i%{n})^xor")
                if time.time() - t0 > budget_s:
                    break
            if time.time() - t0 > budget_s:
                break
        if verbose:
            print(f"[stats] 拼接候选 {done} 条")

    dt = time.time() - t0
    print(f"\n[done] {dt:.1f}s，强命中 {len(hits)} 条"
          + (f"，弱命中 {len(weaks)} 条" if show_weak else ""))
    if hits:
        print("\n复现建议：按 recipe 用 Python 逐字节复算一遍并回环加密（工具已隐去明文中的密钥原文）。")
        return 0
    if weaks:
        for _k, text, recipe in weaks:
            print(f"[weak] {text[:80]!r}\n       recipe: {recipe}")
        return 4
    print("未命中。下一步（按顺序，别自由发挥）：\n"
          "  1) `keyforge.py harvest <path> --json inv.json` 看素材是否收全（尤其证书、多 dex、assets）；\n"
          "  2) 密文若是 dex 内联数组，用 `rabin2 -zz`/`r2 px` 手工确认长度；\n"
          "  3) `jseval.py sweep <main.js>` 手工看派生函数（工具只调零参且名字含 key 的函数）；\n"
          "  4) 变换不在枚举表里时（如 AES-CBC 带随机 IV），回到静态反汇编按代码复现。")
    return 3


# ---------------------------------------------------------------- 入口
def do_harvest(kind: str, path: str) -> Inventory:
    if kind == "apk":
        return harvest_zip(path)
    if kind == "asar":
        return harvest_asar(path)
    if kind == "dir":
        return harvest_dir(path)
    if kind == "file":
        inv = Inventory()
        scan_bytes(os.path.basename(path), open(path, "rb").read(), inv)
        return inv
    raise ValueError(kind)


def print_inventory(inv: Inventory):
    print(f"[inventory] 素材 {len(inv.materials)} 条，密文候选 {len(inv.cts)} 个，"
          f"JS 文件 {len(inv.js_files)} 个")
    for c in inv.cts:
        print(f"  [ct] {c['name']:<50} {c['len']:>5}B entropy={c['entropy']}")
    if inv.endpoints:
        print("  [endpoints] " + ", ".join(sorted(inv.endpoints)[:12]))
    if inv.headers:
        print("  [headers] " + ", ".join(sorted(inv.headers)[:12]))
    for n in inv.notes:
        print(f"  [note] {n}")


def cmd_pem(a) -> int:
    blob = open(a.file, "rb").read()
    der = cert_der(blob)
    if not der:
        print("[miss] 无法从该文件解析出单张证书 DER（试 `openssl pkcs7 -print_certs`）")
        return 3
    out = a.out or (a.file + ".der")
    open(out, "wb").write(der)
    print(f"[ok] cert DER {len(der)}B → {out}")
    for name, fn in (("sha256", hashlib.sha256), ("sha1", hashlib.sha1), ("md5", hashlib.md5)):
        print(f"  {name}: {fn(der).hexdigest()}")
    print(f"  b64 body: {base64.b64encode(der).decode()[:80]}...")
    return 0


def cmd_bundle(a) -> int:
    inv = do_harvest(a.kind, a.path)
    if a.kind in ("apk", "asar", "dir"):
        js_boost(inv)
    if a.json:
        json.dump(inv.to_json(), open(a.json, "w"), indent=1)
        print(f"[ok] inventory → {a.json}")
    print_inventory(inv)
    if a.harvest_only:
        return 0
    prefixes = [p for p in (a.prefix or "").split(",") if p]
    return search(inv, prefixes, a.time, a.show_weak, a.verbose)


def cmd_solve(a) -> int:
    d = json.load(open(a.inventory))
    inv = Inventory.from_json(d)
    if inv.js_files:
        js_boost(inv)
    print_inventory(inv)
    prefixes = [p for p in (a.prefix or "").split(",") if p]
    return search(inv, prefixes, a.time, a.show_weak, a.verbose)


# ---------------------------------------------------------------- 自测
def _mk_dex(strings: list[str], arrays: list[bytes]) -> bytes:
    """造一个最小合法 dex：字符串表 + fill-array-data payload。"""
    header = bytearray(112)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 32, 0)      # file_size 回填
    struct.pack_into("<I", header, 36, 112)    # header_size
    struct.pack_into("<I", header, 40, 0x12345678)
    body = bytearray()
    string_ids = []
    for s in strings:
        string_ids.append(112 + len(string_ids) * 4 + 4 * len(strings) + len(body))
        raw = s.encode("utf-8")
        body += bytes([len(s)]) + raw + b"\x00"
        while len(body) % 4:
            body += b"\x00"
    sid_off = 112
    arr_off = 112 + 4 * len(strings) + len(body)
    arr = bytearray()
    for a in arrays:
        while (arr_off + len(arr)) % 4:
            arr += b"\x00"
        arr += b"\x00\x03" + struct.pack("<H", 1) + struct.pack("<I", len(a)) + a
        if len(arr) % 2:
            arr += b"\x00"
    out = bytearray(header)
    for off in string_ids:
        out += struct.pack("<I", off)
    out += body
    out += arr
    struct.pack_into("<I", out, 32, len(out))
    struct.pack_into("<I", out, 56, len(strings))
    struct.pack_into("<I", out, 60, sid_off)
    return bytes(out)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ b[i % len(b)] for i, x in enumerate(a))


def _ror8(x: int, n: int) -> int:
    n %= 8
    return x if n == 0 else ((x >> n) | (x << (8 - n))) & 0xFF


def _mk_asar(files: dict[str, bytes]) -> bytes:
    header = {"files": {}}
    blobs, off = b"", 0
    for name, data in files.items():
        header["files"][name] = {"size": len(data), "offset": str(off)}
        blobs += data
        off += len(data)
    js = json.dumps(header).encode()
    # 真实 asar：前缀 8B + pickle(len)+json；解析器按 JSON 结束位置对齐取 base
    prefix = struct.pack("<I", 4) + struct.pack("<I", len(js) + 4)
    raw = prefix + struct.pack("<I", len(js)) + js
    while len(raw) % 4:
        raw += b"\x00"
    return raw + blobs


def selftest() -> int:
    fails = 0

    def chk(name, cond, extra=""):
        nonlocal fails
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        if not cond:
            fails += 1

    with tempfile.TemporaryDirectory() as td:
        # --- 场景 1：dex 内联密文 + dex 字符串密钥（单字节循环 XOR）
        key1 = b"SyntheticUnlock#9"
        pt1 = b"TEST{dex_inline_array_works}"
        ct1 = _xor(pt1, key1)
        dex = _mk_dex(["SyntheticUnlock#9", "decodeToken", "assets"], [ct1])
        apk1 = os.path.join(td, "a1.apk")
        with zipfile.ZipFile(apk1, "w") as z:
            z.writestr("classes.dex", dex)
            z.writestr("res/raw/platform_cfg", b"\x00" * 8)
        inv = harvest_zip(apk1)
        chk("dex 字符串被收集", any("SyntheticUnlock#9" in n for n in
                                [m["name"] for m in inv.materials]))
        chk("dex fill-array 密文被收集", any(len(bytes.fromhex(c["data"])) == len(ct1)
                                            for c in inv.cts))
        rc = search(inv, ["TEST{"], budget_s=30)
        chk("场景1 单字节循环 XOR 命中", rc == 0, f"rc={rc}")

        # --- 场景 2：资源密文 + Base64 seed + 证书 SHA-256（两层异或）
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.x509.oid import NameOID
            import datetime as _dt
            k = ec.generate_private_key(ec.SECP256R1())
            nm = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic.local")])
            cert = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm)
                    .public_key(k.public_key()).serial_number(1)
                    .not_valid_before(_dt.datetime(2024, 1, 1))
                    .not_valid_after(_dt.datetime(2034, 1, 1)).sign(k, hashes.SHA256()))
            der = cert.public_bytes(serialization.Encoding.DER)
        except Exception as e:  # noqa: BLE001
            print(f"[SKIP] 证书场景（cryptography 不可用: {e}）")
            der = b""
        if der:
            seed = bytes(range(1, 33))
            seed_b64 = base64.b64encode(seed).decode()
            ct2 = bytes(a ^ b ^ c for a, b, c in zip(
                b"TEST{seed_and_cert_two_layers!}", seed,
                hashlib.sha256(der).digest()))
            apk2 = os.path.join(td, "a2.apk")
            with zipfile.ZipFile(apk2, "w") as z:
                z.writestr("classes.dex", _mk_dex([seed_b64, "FlagManager"], []))
                z.writestr("res/raw/platform_cfg", ct2)
                z.writestr("META-INF/SYNTHETIC.RSA", der)
            inv2 = harvest_zip(apk2)
            chk("证书 DER 摘要被收集",
                any(m["name"].endswith(":sha256") for m in inv2.materials))
            rc = search(inv2, ["TEST{"], budget_s=45)
            chk("场景2 两层异或命中", rc == 0, f"rc={rc}")

        # --- 场景 3：asar + JS 派生密钥 + 逐字节循环右移 XOR
        key3 = "FancSybj132604"
        pt3 = b"TEST{asar_rotr_xor_key_works}"
        def _rol8(x, n):
            n %= 8
            return x if n == 0 else ((x << n) | (x >> (8 - n))) & 0xFF
        ct3 = bytes(_rol8(c ^ ord(key3[i % len(key3)]), i % 7)
                    for i, c in enumerate(pt3))
        main_js = (
            "const p1 = 'FancSybj'\n"
            "const p2 = ((0x5A ^ 0x3C) * 3).toString(16)\n"
            "const p3 = (((0xDEAD ^ 0xBEEF) >>> 4)).toString(16)\n"
            "function _deriveKey(){ return p1 + p2 + p3 }\n"
            "const _ENC = '00'\n"
        ).encode()
        asar = _mk_asar({"main.js": main_js, "license.bin": ct3})
        ap = os.path.join(td, "app.asar")
        open(ap, "wb").write(asar)
        inv3 = harvest_asar(ap)
        chk("asar 文件被解包", len(inv3.materials) > 0 and len(inv3.cts) == 1,
            f"mats={len(inv3.materials)} cts={len(inv3.cts)}")
        js_boost(inv3)
        chk("JS 派生函数产出密钥素材",
            any(m["name"].startswith("jsfunc:") for m in inv3.materials),
            str([m["name"] for m in inv3.materials if m["name"].startswith("jsfunc:")][:3]))
        rc = search(inv3, ["TEST{"], budget_s=60)
        chk("场景3 rotr+xor 命中", rc == 0, f"rc={rc}")

        # --- 场景 4：单字节 XOR 资源（无其他素材）
        ct4 = bytes(c ^ 0x5A for c in b"TEST{single_byte_xor_asset}")
        inv4 = Inventory()
        inv4.add_ct("assets/prompts/a.enc", ct4)
        rc = search(inv4, ["TEST{"], budget_s=10)
        chk("场景4 单字节 XOR 命中", rc == 0, f"rc={rc}")

    print(f"\n{'全部通过' if not fails else f'失败 {fails} 个'}")
    return 0 if not fails else 1


def _cli() -> int:
    if "--selftest" in sys.argv:
        return selftest()
    ap = argparse.ArgumentParser(description="客户端密钥素材组合搜索（纯离线）")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for kind, help_ in (("apk", "APK/zip"), ("dir", "目录"), ("asar", "Electron app.asar"),
                        ("file", "单个二进制")):
        p = sub.add_parser(kind, help=help_)
        p.add_argument("path")
        p.add_argument("--prefix", default="")
        p.add_argument("--json", default="")
        p.add_argument("--harvest-only", action="store_true")
        p.add_argument("--show-weak", action="store_true")
        p.add_argument("--verbose", action="store_true")
        p.add_argument("--time", type=float, default=120.0)
        p.set_defaults(fn=cmd_bundle, kind=kind)
    p = sub.add_parser("solve", help="从 inventory JSON 继续搜索")
    p.add_argument("--inventory", required=True)
    p.add_argument("--prefix", default="")
    p.add_argument("--show-weak", action="store_true")
    p.add_argument("--verbose", action="store_true")
    p.add_argument("--time", type=float, default=120.0)
    p.set_defaults(fn=cmd_solve)
    p = sub.add_parser("pem", help="从证书/PKCS#7 取单张 DER 并打印摘要")
    p.add_argument("file")
    p.add_argument("--out", default="")
    p.set_defaults(fn=cmd_pem)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(_cli())
