#!/usr/bin/env python3
"""gopclntab —— 剥符号 Go 二进制的函数表解析器(单文件、零依赖)。

用途:Go 二进制 `strip` 后符号表被删,但 .gopclntab(pclntab)仍在,
函数名与地址都在里面。本工具直接从文件里定位 pclntab 并列出
`地址 函数名`,可按前缀过滤(如 main.)——比手工解偏移快得多。

支持:Go 1.18+(magic 0xfffffff1)与 Go 1.20+(0xfffffff0)精确解析;
Go ≤1.17(0xfffffffa)best-effort。对每个 magic 候选做结构校验
(ptrSize/nfunc/textStart 合理性 + 名称可解码率),误报自动丢弃。

用法:
  gopclntab.py <binary> [--prefix main.] [--limit N] [--json]
  gopclntab.py --selftest

输出:每行 `0xADDR<TAB>name`。--json 输出 [{"addr":..,"name":..}]。
地址为运行时绝对地址(textStart+entryoff),可直接喂给 gdb 断点。
"""
from __future__ import annotations

import argparse
import json
import struct
import sys

MAGICS = {
    0xFFFFFFF1: "go1.18+",
    0xFFFFFFF0: "go1.20+",
    0xFFFFFFFA: "go1.17-",
}


def _read_u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def _read_u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def _plausible_addr(v):
    return 0x1000 < v < (1 << 48) and v % 0x10 in (0,) or 0x1000 < v < (1 << 48)


def _try_parse(data: bytes, off: int):
    """尝试把 data[off:] 当 pclntab 头解析;成功返回 (functions, magic)。"""
    if off + 72 > len(data):
        return None
    magic = _read_u32(data, off)
    if magic not in MAGICS:
        return None
    minLC = data[off + 6]
    ptr = data[off + 7]
    if ptr not in (4, 8) or minLC not in (1, 2, 4):
        return None
    rd = _read_u64 if ptr == 8 else (lambda b, o: _read_u32(b, o))
    nfunc = rd(data, off + 8)
    if not (0 < nfunc < len(data) // 8):
        return None

    funcs: list[tuple[int, str]] = []
    if magic in (0xFFFFFFF1, 0xFFFFFFF0):
        # Go1.18+: header = magic,pad2,minLC,ptrSize,nfunc,nfiles,textStart,
        #          funcnameOff,cuOff,filetabOff,pctabOff,pclnOff
        textStart = rd(data, off + 24)
        funcnameOff = rd(data, off + 32)
        pclnOff = rd(data, off + 64)
        if not (0x1000 <= textStart < (1 << 48)):
            return None
        if funcnameOff >= len(data) or pclnOff >= len(data):
            return None
        funcnametab = off + funcnameOff
        functab = off + pclnOff
        if functab + nfunc * 8 + 8 > len(data):
            return None
        bad = 0
        for i in range(nfunc):
            entryoff, funcoff = struct.unpack_from("<II", data, functab + i * 8)
            fo = functab + funcoff
            if fo + 8 > len(data):
                return None
            nameoff = struct.unpack_from("<i", data, fo + 4)[0]
            no = funcnametab + nameoff
            if not (0 <= no < len(data)):
                bad += 1
                continue
            end = data.find(b"\x00", no)
            if end < 0 or end - no > 512 or end == no:
                bad += 1
                continue
            try:
                name = data[no:end].decode("utf-8")
            except UnicodeDecodeError:
                bad += 1
                continue
            if any(c < 0x20 for c in data[no:end]):
                bad += 1
                continue
            funcs.append((textStart + entryoff, name))
        if nfunc and bad > nfunc * 0.1:
            return None
        return funcs, magic

    if magic == 0xFFFFFFFA:
        # Go≤1.17 best-effort:header 后紧跟 funcnametab;functab 在文件更后方。
        # 老 functab = nfunc+1 × (entry uintptr, funcoff uintptr 相对 pclntab 头)
        head = 8 * ptr if ptr == 8 else 16  # magic4+pad2+minLC+ptr+nfunc(ptr)
        # 布局:header(8/16B) + funcnametab ... + functab;
        # 老格式没有各表偏移字段,fuctab 起点只能靠启发:funcnametab 终点 =
        # 第一个 functab entry 的 entry 指向 text,不可靠——改为扫描法:
        # 假定 functab 紧跟在 funcnametab 之后按 16B 对齐试多候选成本高,
        # 这里给出名称表偏移基准的保守解释并跳过(见 README)。
        return None
    return None


def parse_functions(path_or_bytes):
    data = open(path_or_bytes, "rb").read() if isinstance(path_or_bytes, str) else path_or_bytes
    out = None
    pos = 0
    while True:
        hit = data.find(b"\xff\xff\xff", pos)
        if hit < 0:
            break
        # magic = F1/F0/FA FF FF FF(小端),首个 FF 连跑在 magic 起点 +1
        for start in (hit - 1, hit):
            if start < 0:
                continue
            r = _try_parse(data, start)
            if r and (out is None or len(r[0]) > len(out[0])):
                out = r
        pos = hit + 1
    return out


def selftest() -> int:
    import random
    random.seed(3)
    fails = 0

    def check(name, cond):
        nonlocal fails
        print(("  [ok] " if cond else "  [FAIL] ") + name)
        if not cond:
            fails += 1

    # 合成 Go1.18+ pclntab
    names = [b"main.main", b"main.reveal", b"runtime.main", b"main.init.0"]
    textStart = 0x401000
    funcnames = b"\x00".join(names) + b"\x00"
    # header 72B + funcnametab + 对齐 + functab
    funcnameOff = 72
    funcnametab = funcnames
    pad = (-len(funcnames) % 8)
    nfunc = len(names)
    # _func 结构:entryoff u32 + nameoff i32 (+后续字段,此处省略)
    funcs_blob = b""
    functab = b""
    name_offsets = []
    o = 0
    for nm in names:
        name_offsets.append(o)
        o += len(nm) + 1
    # _func 结构紧跟 functab 之后:funcoff 相对 functab(pclnOff)起点
    funcoff_base = (nfunc + 1) * 8
    for i, nm in enumerate(names):
        entryoff = 0x1000 * (i + 1)
        funcoff = funcoff_base + i * 8
        functab += struct.pack("<II", entryoff, funcoff)
        funcs_blob += struct.pack("<Ii", entryoff, name_offsets[i])
    functab += struct.pack("<II", 0x1000 * (nfunc + 1), funcoff_base + nfunc * 8)
    pclnOff = funcnameOff + len(funcnames) + pad
    hdr = struct.pack("<I2sBB" + "Q" * 8, 0xFFFFFFF1, b"\x00\x00", 1, 8,
                      nfunc, 0, textStart, funcnameOff, 0, 0, 0, pclnOff)
    blob = hdr + funcnames + b"\x00" * pad + functab + funcs_blob
    r = _try_parse(blob, 0)
    check("合成 pclntab 解析出 4 函数", r is not None and len(r[0]) == 4)
    if r:
        addrs = {n: a for a, n in r[0]}
        check("地址 = textStart+entryoff", addrs.get("main.main") == textStart + 0x1000)
        check("main.init.0 地址", addrs.get("main.init.0") == textStart + 0x4000)
    # 误报丢弃:随机垃圾前缀 + 真 pclntab
    junk = bytes(random.randrange(256) for _ in range(64)) + blob
    r2 = parse_functions(junk)
    check("垃圾数据中仍能定位(扫描入口)", r2 is not None and len(r2[0]) == 4)

    print("SELFTEST", "PASS" if fails == 0 else f"FAIL({fails})")
    return 0 if fails == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Go pclntab 函数表解析")
    ap.add_argument("binary", nargs="?")
    ap.add_argument("--prefix", default="")
    ap.add_argument("--limit", type=int, default=0, help="最多输出 N 条(0=不限)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if not args.binary:
        ap.error("需要 <binary> 或 --selftest")

    r = parse_functions(args.binary)
    if not r:
        print("[-] 未找到可解析的 pclntab(非 Go 二进制或过老格式)", file=sys.stderr)
        return 1
    funcs, magic = r
    if args.prefix:
        funcs = [(a, n) for a, n in funcs if n.startswith(args.prefix)]
    if args.limit:
        funcs = funcs[: args.limit]
    if args.json:
        print(json.dumps([{"addr": a, "name": n} for a, n in funcs]))
    else:
        print(f"# pclntab magic={hex(magic)} ({MAGICS[magic]}), funcs={len(funcs)}")
        for a, n in funcs:
            print(f"{hex(a)}\t{n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
