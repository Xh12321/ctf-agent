#!/usr/bin/env python3
"""cipher_sweep —— 轻量组合密码全参数扫描(单文件、零依赖)。

适用:CTF/固件静态逆向后,拿到「密文表 + 一组小 pad 表(4~16B)」但组合
方式未知时,一次扫完常见原语空间,按可读度排序输出候选明文与配方。

设计动机(血泪教训):纯 xor/add/sub 表组合全灭时,答案往往是
**旋转+加减混搭**(例:pt = ror8(ct^pad[i&3], 3) - imm)。本工具把
混搭原语放进默认搜索空间,输出配方可直接翻译成 python 复现。

原语族(quick 档全跑;pad 变体=每表全部旋转+反转旋转):
  F1  out = (ct OP pad) ⊛ c           OP∈{xor,add,sub,rsub},⊛∈{^,+}
  F2  out = rol/ror8(ct OP pad, r) ⊛ c   ★混搭核心族
  F3  out = (rol/ror8(ct, r)) OP pad ⊛ c   ★密文预旋转族
  F4(deep)  out = rol/ror8(ct PRE c1, r) OP pad   先常数后旋转
  --dual: pad = p1 ⊕/+/− p2(不同表两两组合,含旋转相位)
  --counter: 计数器族 pad = i×m(m∈常用乘数表)
  ct 变体:原序 / 反序

判定(松→紧分层,避免窄判定漏解):候选=全部可打印;得分=字母数字占比
+前后缀命中加权;--strict 要求前后缀必须命中。
**一次跑完整空间按分排序**,不要反复用窄条件重跑。

用法:
  cipher_sweep.py --ct <hex|@file> --pad <hex|@file> [--pad ...]
                  [--prefix 'FLAG{'] [--suffix '}'] [--top 20] [--strict]
                  [--counter] [--deep] [--dual] [--min-alnum 0.75]
  cipher_sweep.py --selftest

输出:每行 `得分 配方 明文`。无候选时退出码 1 并打印周期 pad 可行性
剪枝分析(不可行结论用于排除假设,不是答案)。
"""
from __future__ import annotations

import argparse
import string
import sys

# ---------------------------------------------------------------- 基础原语
def rol8(b: int, r: int) -> int:
    r &= 7
    return ((b << r) | (b >> (8 - r))) & 0xFF if r else b & 0xFF


def ror8(b: int, r: int) -> int:
    r &= 7
    return ((b >> r) | (b << (8 - r))) & 0xFF if r else b & 0xFF


def _apply(op: str, a: int, b: int) -> int:
    if op == "xor":
        return a ^ b
    if op == "add":
        return (a + b) & 0xFF
    if op == "sub":
        return (a - b) & 0xFF
    if op == "rsub":
        return (b - a) & 0xFF
    raise ValueError(op)


OPS = ("xor", "add", "sub", "rsub")
XLAT_XOR = [bytes(b ^ c for b in range(256)) for c in range(256)]
XLAT_ADD = [bytes((b + c) & 0xFF for b in range(256)) for c in range(256)]
PRINTABLE = bytes(range(0x20, 0x7F))
ALNUM = bytes(sorted(set(bytes(string.ascii_letters + string.digits + "_-", "ascii"))))
# 删除给定字节后为空 ⟺ 全部在给定集合内(C 速度可打印判定)
DEL_NONPRINT_CHECK = PRINTABLE          # translate(None, PRINTABLE) == b"" ⟺ 全可打印
ALNUM_SET = set(ALNUM)

CNT_MULTS = (1, 3, 5, 7, 11, 13, 17, 31, 33, 37, 63, 127)


def parse_blob(s: str) -> bytes:
    if s.startswith("@"):
        return open(s[1:], "rb").read()
    return bytes.fromhex(s.replace(" ", "").replace(",", ""))


# ---------------------------------------------------------------- pad 变体
def pad_variants(pads: list[bytes]) -> list[tuple[str, bytes]]:
    """每张表:全部旋转 + 反转后全部旋转,展开成 256 字节逐位取值表。"""
    out: list[tuple[str, bytes]] = []
    for pi, p in enumerate(pads):
        n = len(p)
        for r in range(n):
            out.append((f"pad{pi}rot{r}", bytes(p[(i + r) % n] for i in range(256))))
        rp = p[::-1]
        for r in range(n):
            out.append((f"pad{pi}rev{r}", bytes(rp[(i + r) % n] for i in range(256))))
    return out


def counter_variants() -> list[tuple[str, bytes]]:
    return [(f"i*{m}", bytes((i * m) & 0xFF for i in range(256))) for m in CNT_MULTS]


# ---------------------------------------------------------------- 主扫描
def sweep(ct: bytes, pads: list[bytes], *, prefix: bytes = b"", suffix: bytes = b"",
          counter: bool = False, deep: bool = False, dual: bool = False,
          top: int = 20, strict: bool = False, min_alnum: float = 0.75):
    n = len(ct)
    variants = pad_variants(pads)
    if counter:
        variants += counter_variants()
    need = max(3, int(n * min_alnum))
    results: list[tuple[int, str, bytes]] = []

    def push(out: bytes, recipe: str):
        if out.translate(None, DEL_NONPRINT_CHECK):
            return  # 有不可打印字节
        alnum = n - len(out.translate(None, ALNUM))
        hit = ((not prefix or out.startswith(prefix)) and
               (not suffix or out.endswith(suffix)))
        if strict and not hit:
            return
        s = alnum + (8 if hit else 0)
        if s < need and not hit:
            # 前缀命中的低字母串也保留(如含空格的句子)
            if not (prefix and out.startswith(prefix)):
                return
        results.append((s, recipe, out))

    def const_loop(base: bytes, recipe_tpl: str):
        push(base, recipe_tpl.format(""))
        for c in range(1, 256):
            push(base.translate(XLAT_XOR[c]), recipe_tpl.format(f"^ 0x{c:02x}"))
            push(base.translate(XLAT_ADD[c]), recipe_tpl.format(f"+ 0x{c:02x}"))

    ctrots: list[tuple[bytes, str]] = [(ct, "ct")]
    ctrots.append((ct[::-1], "ctrev"))
    for r in range(1, 8):
        ctrots.append((bytes(rol8(x, r) for x in ct), f"rol{r}(ct)"))
        ctrots.append((bytes(ror8(x, r) for x in ct), f"ror{r}(ct)"))

    # F1/F2:组合后(可旋转)叠常数
    for cname, cvar in [("ct", ct), ("ctrev", ct[::-1])]:
        for pname, pv in variants:
            for op in OPS:
                base = bytes(_apply(op, cvar[i], pv[i]) for i in range(n))
                const_loop(base, f"{cname}[i] {op} {pname}[i]{{}}")
                for r in range(1, 8):
                    for fn, nm in ((rol8, "rol"), (ror8, "ror")):
                        rb = bytes(fn(x, r) for x in base)
                        const_loop(rb, f"{nm}8({cname}[i] {op} {pname}[i], {r}){{}}")
    # F3:密文预旋转再组合
    for cvar, cname in ctrots[2:]:  # 跳过 ct/ctrev(已在 F1)
        for pname, pv in variants:
            for op in OPS:
                base = bytes(_apply(op, cvar[i], pv[i]) for i in range(n))
                const_loop(base, f"{cname}[i] {op} {pname}[i]{{}}")
    # F4(deep):先常数后旋转再组合
    if deep:
        for preop in ("xor", "add", "sub"):
            for c1 in range(256):
                t0 = bytes(_apply(preop, x, c1) for x in ct)
                for r in range(1, 8):
                    for fn, nm in ((rol8, "rol"), (ror8, "ror")):
                        t1 = bytes(fn(x, r) for x in t0)
                        for pname, pv in variants:
                            for op in OPS:
                                push(bytes(_apply(op, t1[i], pv[i]) for i in range(n)),
                                     f"{nm}8(ct[i] {preop} 0x{c1:02x}, {r}) {op} {pname}[i]")
    # dual:两表组合 pad(含旋转相位)
    if dual and len(pads) >= 2:
        for a in range(len(pads)):
            for b in range(a + 1, len(pads)):
                pa, pb = pads[a], pads[b]
                for mop in ("xor", "add", "sub"):
                    for r1 in range(len(pa)):
                        for r2 in range(len(pb)):
                            pad = bytes(_apply(mop, pa[(i + r1) % len(pa)],
                                               pb[(i + r2) % len(pb)]) for i in range(256))
                            for op in OPS:
                                base = bytes(_apply(op, ct[i], pad[i]) for i in range(n))
                                const_loop(base, f"ct[i] {op} (pad{a}rot{r1} "
                                                f"{mop} pad{b}rot{r2})[i]{{}}")

    results.sort(key=lambda t: -t[0])
    seen, uniq = set(), []
    for s, recipe, out in results:
        if out in seen:
            continue
        seen.add(out)
        uniq.append((s, recipe, out))
    return uniq[:top]


# ---------------------------------------------------------------- 可行性分析
def feasibility(ct: bytes, max_period: int = 15):
    """周期 p 的 pad(异或/加法)能否让全部字节可打印——代数剪枝。
    返回不可行结论列表(剪枝证据,用于排除假设,不是答案)。"""
    PR = set(range(0x20, 0x7F))
    dead = []
    n = len(ct)
    for p in range(1, max_period + 1):
        for mode in ("xor", "add"):
            ok = True
            for r in range(p):
                cls = [ct[j] for j in range(r, n, p)]
                if not any(all(((b ^ P) if mode == "xor" else ((b + P) & 0xFF)) in PR
                               for b in cls) for P in range(256)):
                    ok = False
                    break
            if not ok:
                dead.append(f"period-{p} {mode} pad: 不可行(存在无可打印解的等价类)")
    return dead


# ---------------------------------------------------------------- 自测
def selftest() -> int:
    import random
    random.seed(7)
    fails = 0

    def check(name, cond):
        nonlocal fails
        print(("  [ok] " if cond else "  [FAIL] ") + name)
        if not cond:
            fails += 1

    pt = b"FLAG{demo_mixed_primitives_ok}"
    pad = bytes(random.randrange(256) for _ in range(4))
    t0 = __import__("time").time()

    # A(混搭·血泪原型):ct = rol8(pt+17,3) ^ pad  <=>  pt = ror8(ct^pad,3)-17
    ct = bytes(rol8((p + 17) & 0xFF, 3) ^ pad[i & 3] for i, p in enumerate(pt))
    res = sweep(ct, [pad], prefix=b"FLAG{", suffix=b"}")
    check("A 混搭 ror(ct^pad)-常数 命中", any(r[2] == pt for r in res))

    # B(朴素 xor + 常数)
    ct = bytes(p ^ pad[i & 3] ^ 0x37 for i, p in enumerate(pt))
    res = sweep(ct, [pad], prefix=b"FLAG{", suffix=b"}")
    check("B xor+常数 命中", any(r[2] == pt for r in res))

    # C(密文预旋转):ct = ror8(pt + pad,5)  <=>  pt = rol8(ct,5) - pad
    ct = bytes(ror8((p + pad[i & 3]) & 0xFF, 5) for i, p in enumerate(pt))
    res = sweep(ct, [pad], prefix=b"FLAG{", suffix=b"}")
    check("C 密文预旋转-sub pad 命中", any(r[2] == pt for r in res))

    # D(计数器乘数):ct = pt ^ ((i*13)^0x5a)
    ct = bytes(p ^ (((i * 13) ^ 0x5A) & 0xFF) for i, p in enumerate(pt))
    res = sweep(ct, [pad], prefix=b"FLAG{", suffix=b"}", counter=True)
    check("D 计数器pad 命中", any(r[2] == pt for r in res))

    # E(deep:先常数后旋转):ct = rol8(pt ^ 0x42, 4) ^ pad
    ct = bytes(rol8(p ^ 0x42, 4) ^ pad[i & 3] for i, p in enumerate(pt))
    res = sweep(ct, [pad], prefix=b"FLAG{", suffix=b"}", deep=True)
    check("E deep 先常数后旋转 命中", any(r[2] == pt for r in res))

    # F(dual 双表):ct = pt ^ (k1[i%4] ^ k2[i%6])
    k2 = bytes(random.randrange(256) for _ in range(6))
    ct = bytes(p ^ pad[i & 3] ^ k2[i % 6] for i, p in enumerate(pt))
    res = sweep(ct, [pad, k2], prefix=b"FLAG{", suffix=b"}", dual=True)
    check("F dual 双表 命中", any(r[2] == pt for r in res))

    # G(反序密文):ct = (pt ^ pad)[::-1]
    ct = bytes(p ^ pad[i & 3] for i, p in enumerate(pt))[::-1]
    res = sweep(ct, [pad], prefix=b"FLAG{", suffix=b"}")
    check("G 密文反序 命中", any(r[2] == pt for r in res))

    dead = feasibility(bytes(random.randrange(256) for _ in range(31)))
    check("H 可行性分析有输出", len(dead) >= 10)

    print(f"  ({__import__('time').time() - t0:.1f}s)")
    print("SELFTEST", "PASS" if fails == 0 else f"FAIL({fails})")
    return 0 if fails == 0 else 1


# ---------------------------------------------------------------- CLI
def main() -> int:
    ap = argparse.ArgumentParser(description="轻量组合密码全参数扫描")
    ap.add_argument("--ct", help="密文 hex 或 @file")
    ap.add_argument("--pad", action="append", default=[],
                    help="pad 表 hex 或 @file(可多次)")
    ap.add_argument("--prefix", default="")
    ap.add_argument("--suffix", default="")
    ap.add_argument("--top", type=int, default=20)
    ap.add_argument("--strict", action="store_true", help="要求前后缀必须命中")
    ap.add_argument("--counter", action="store_true", help="计数器族 pad=i×m")
    ap.add_argument("--deep", action="store_true", help="追加先常数后旋转族")
    ap.add_argument("--dual", action="store_true", help="追加双表组合 pad")
    ap.add_argument("--min-alnum", type=float, default=0.75, help="字母数字占比下限")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if not args.ct or not args.pad:
        ap.error("需要 --ct 与至少一个 --pad(或 --selftest)")

    ct = parse_blob(args.ct)
    pads = [parse_blob(p) for p in args.pad]
    res = sweep(ct, pads, prefix=args.prefix.encode(), suffix=args.suffix.encode(),
                counter=args.counter, deep=args.deep, dual=args.dual,
                top=args.top, strict=args.strict, min_alnum=args.min_alnum)
    if not res:
        print("[-] 无候选。周期 pad 可行性剪枝参考:")
        for line in feasibility(ct):
            print("   ", line)
        return 1
    for s, recipe, out in res:
        print(f"[{s:3d}] {recipe}\n     -> {out.decode('ascii', 'replace')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
