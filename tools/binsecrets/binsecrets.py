#!/usr/bin/env python3
"""binsecrets —— 二进制藏密三合一(单文件、零依赖)。

通用逆向启发式:CTF/固件题的口令/访问码常以轻混淆(单字节 XOR、
常量异或、leet 形态)藏在二进制本体里。拿到二进制先扫混淆,
再谈字典爆破——先 xor/fp/near 三扫,通常比爆破快得多。

子命令:
  xor  <file> [--min N] [--keys 0xNN,0xMM|all] [--max-lines N]
       全 256 键单字节 XOR 扫描,输出可打印串(key, offset, text);
       连续 4+ 同字符视为填充噪音自动切除;含 FLAG{...}/KEY/PASS/
       ADMIN 等敏感形态且混排(字母+数字/大小写混合)的串标 [HIT]。
  fp   <file>
       算法常量指纹:TEA/XTEA delta、djb2/sdbm、FNV、CRC32、
       MD5/SHA 家族初始化向量、AES/SM4 S 盒、ChaCha/Salsa 常量,
       LE/BE 都扫。
  near <file> [--min N]
       关键词邻近串:password/passwd/secret/key/token/user/admin/
       login/auth 附近 ±3 行的字符串(带偏移)。

退出码恒 0(找不到东西不是错误);文件不存在退出码 2。
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# 敏感形态:命中且"混排"才标 [HIT](纯单词如 PASSWORD 也会列,但排后面)
HIT_RE = re.compile(
    r"(flag\{|key|pass|pwd|secret|admin|token|root|backdoor|"
    r"nest|vm_|gate|door|auth|user|login|cred)",
    re.IGNORECASE,
)
# 混排 = 字母+数字,或大小写混合,或字母+符号(口令形态)
MIXED_RE = re.compile(
    r"(?=.*[A-Za-z])(?=.*\d)|(?=.*[a-z])(?=.*[A-Z])|(?=.*[A-Za-z])(?=.*[_!@#$%^&*.\-])"
)

# 纯噪音串:全同字符、纯数字、短十六进制
NOISE_RE = re.compile(r"^(.)\1+$|^\d{1,5}$|^[0-9a-f]{1,5}$|^[0-9A-F]{1,5}$")

PRINTABLE = re.compile(rb"[A-Za-z0-9_\-!?@#$%^&*().,:/+=~{}\\[\]<>|;\"' ]")
# 连续 4+ 同字符 = 填充(全零区 XOR 出来的 ZZZZ/<<<< 等)
PAD_RE = re.compile(r"(.)\1{3,}")


# ---------------------------------------------------------------- xor ----
def _segments(buf: bytes, key: int, minlen: int):
    """buf^key 的可打印段;段内连续同字符≥4 切除,产出 (精确偏移, 子段)。"""
    start = None
    for i in range(len(buf) + 1):
        if i < len(buf) and PRINTABLE.match(bytes([buf[i] ^ key])):
            if start is None:
                start = i
        else:
            if start is not None:
                text = bytes(b ^ key for b in buf[start:i]).decode(
                    "ascii", "replace")
                pos = 0
                bounds = [m.span() for m in PAD_RE.finditer(text)]
                bounds.append((len(text), len(text)))
                for a, b in bounds:
                    seg = text[pos:a]
                    s = seg.strip()
                    if len(s) >= minlen and not NOISE_RE.match(s):
                        lead = len(seg) - len(seg.lstrip())
                        yield start + pos + lead, s
                    pos = b
                start = None


def cmd_xor(path: Path, minlen: int, keys: list[int], max_lines: int) -> None:
    buf = path.read_bytes()
    rows = []
    for key in keys:
        for off, text in _segments(buf, key, minlen):
            hit = HIT_RE.search(text)
            mixed = bool(MIXED_RE.search(text))
            # leet 形态:字母中混 4/0/3/1/5/7 替换(P4SSW0RD 类)
            leet = mixed and bool(re.search(r"[A-Za-z][403157]|[403157][A-Za-z]", text))
            if hit and mixed:
                rank = 0
            elif leet:
                rank = 1
            elif hit or mixed:
                rank = 2
            else:
                rank = 3
            tag = ""
            if hit:
                tag = " [HIT]" if mixed else " [hit?]"
            elif leet:
                tag = " [leet]"
            rows.append((rank, f"key=0x{key:02x} off=0x{off:06x} "
                          f"len={len(text):3d} {text!r}{tag}"))
    rows.sort(key=lambda r: (r[0], r[1]))
    n_hit = sum(1 for r, _ in rows if r == 0)
    for rank, line in rows[:max_lines]:
        print(line)
    if len(rows) > max_lines:
        print(f"... (共 {len(rows)} 行,已截断;其中强命中 {n_hit} 行已优先显示)")
    if not rows:
        print("(no runs) 单字节 XOR 未发现 >=%d 长度的可打印段" % minlen)


# ----------------------------------------------------------------- fp ----
# (名称, 常量值, 字节宽) —— 按 LE+BE 两种字节序展开搜索
_CONSTS: list[tuple[str, int, int]] = [
    ("TEA/XTEA/XXTEA delta", 0x9E3779B9, 4),
    ("djb2 hash init 5381", 5381, 4),
    ("djb2 multiplier 33", 33, 1),      # 噪音大,单字节不扫 → 移除
    ("sdbm hash 65599", 65599, 4),
    ("FNV-1a 32 offset", 2166136261, 4),
    ("FNV-1 32 prime 16777619", 16777619, 4),
    ("FNV-1a 64 offset", 0xCBF29CE484222325, 8),
    ("FNV-1 64 prime", 0x100000001B3, 8),
    ("Adler-32 mod 65521", 65521, 4),
    ("CRC32 reversed poly", 0xEDB88320, 4),
    ("CRC32 forward poly", 0x04C11DB7, 4),
    ("MD5 init A / SHA-family", 0x67452301, 4),
    ("MD5 init B / SHA1 H1", 0xEFCDAB89, 4),
    ("SHA256 init H0", 0x6A09E666, 4),
    ("SHA512 init H0", 0x6A09E667F3BCC909, 8),
    ("MurmurHash3 c1", 0xCC9E2D51, 4),
    ("xxHash prime1", 0x9E3779B1, 4),
    ("MD4/RIPEMD? const 0x50A28BE6", 0x50A28BE6, 4),
]
_CONSTS = [c for c in _CONSTS if c[2] >= 4]

_BYTESEQ: list[tuple[str, bytes]] = []
for _name, _val, _w in _CONSTS:
    _BYTESEQ.append((_name + " (LE)", _val.to_bytes(_w, "little")))
    _BYTESEQ.append((_name + " (BE)", _val.to_bytes(_w, "big")))
_BYTESEQ += [
    ("AES S-box", bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")),
    ("SM4 S-box", bytes.fromhex("d690e9fecce13db716b614c228fb2c05")),
    ("ChaCha20/Salsa20 sigma", b"expand 32-byte k"),
    ("AES-256? Rcon start", bytes.fromhex("0102040810204080")),
]
_RC4_NOTE = ("RC4 无魔数常量:看 KSA 循环(256 次交换 S[i]/S[j])与"
             " 'i,j = (i+1)&0xff' 结构;XTEA 看 delta+32/64 轮移位异或。")


def cmd_fp(path: Path) -> None:
    buf = path.read_bytes()
    found = 0
    for name, pat in _BYTESEQ:
        start = 0
        while True:
            i = buf.find(pat, start)
            if i < 0:
                break
            print(f"off=0x{i:06x} {name}")
            found += 1
            start = i + 1
    if not found:
        print("(no fingerprint) 未匹配已知算法常量。"
              "自定义 VM/魔改变换时:先 objdump 看 rol/add/xor 轮结构与跳转表,"
              "再用 xor 子命令扫口令;" + _RC4_NOTE)


# --------------------------------------------------------------- near ----
_NEAR_KW = re.compile(
    rb"(password|passwd|pass_|pwd|secret|token|api[_-]?key|private[_-]?key|"
    rb"user(name)?|admin|login|auth|credential|access)", re.IGNORECASE)


def _strings(buf: bytes, minlen: int):
    start = None
    for i in range(len(buf) + 1):
        if i < len(buf) and 0x20 <= buf[i] < 0x7F:
            if start is None:
                start = i
        else:
            if start is not None:
                if i - start >= minlen:
                    yield start, buf[start:i]
                start = None


def cmd_near(path: Path, minlen: int) -> None:
    buf = path.read_bytes()
    items = list(_strings(buf, minlen))
    hit_idx = {i for i, (_, s) in enumerate(items) if _NEAR_KW.search(s)}
    shown = set()
    for i in sorted(hit_idx):
        for j in range(max(0, i - 3), min(len(items), i + 4)):
            if j not in shown:
                off, s = items[j]
                mark = " <-- keyword" if j == i else ""
                print(f"off=0x{off:06x} {s.decode('ascii', 'replace')!r}{mark}")
                shown.add(j)
        print("-" * 40)
    if not hit_idx:
        print("(no keyword) 未发现凭据关键词附近的字符串")


# --------------------------------------------------------------- main ----
def _parse_keys(spec: str) -> list[int]:
    if spec == "all":
        return list(range(256))
    out = []
    for part in spec.split(","):
        p = part.strip()
        if p:
            out.append(int(p, 0))
    return out or list(range(256))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="binsecrets",
                                 description="二进制藏密三合一:xor/fp/near")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_xor = sub.add_parser("xor", help="全 256 键单字节 XOR 扫描")
    p_xor.add_argument("file")
    p_xor.add_argument("--min", type=int, default=6, help="最短串长(默认 6)")
    p_xor.add_argument("--keys", default="all", help="0x5a,0x37 或 all")
    p_xor.add_argument("--max-lines", type=int, default=120)
    p_fp = sub.add_parser("fp", help="算法常量指纹")
    p_fp.add_argument("file")
    p_near = sub.add_parser("near", help="关键词邻近串")
    p_near.add_argument("file")
    p_near.add_argument("--min", type=int, default=4)

    args = ap.parse_args(argv)
    path = Path(args.file)
    if not path.is_file():
        print(f"file not found: {path}", file=sys.stderr)
        return 2
    if args.cmd == "xor":
        cmd_xor(path, max(2, args.min), _parse_keys(args.keys), args.max_lines)
    elif args.cmd == "fp":
        cmd_fp(path)
    else:
        cmd_near(path, max(2, args.min))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
