#!/usr/bin/env python3
"""fnv32_mitm —— FNV-1a-32 任意原像求解(中间相遇,分块防 OOM)。

场景:逆向遇到 `hash(input) == 0xTARGET` 型口令校验且哈希是 FNV-1a-32
(常量:init 0x811c9dc5 / prime 0x01000193,binsecrets fp 可指纹识别)。
哈希不可逆但**不抗长度扩展的选择原像攻击**:只需构造任意 N 字节串
使哈希命中目标即可过校验(校验器通常不限字符集)。

算法:长度 2k 时,前 k 字节正向枚举得中间态集合 A,后 k 字节从目标
**反向折叠**(h_prev = (h_after · prime⁻¹) ^ b)得所需中间态集合 B,
排序对撞。numpy 可用时向量化(秒级);否则纯 Python 分桶排序(慢但
内存安全)。**禁止全量 ravel/broadcast**——数百 MB 内存环境会被 OOM kill。

用法:
  fnv32_mitm.py --target 0xNNNNNNNN [--len 8] [--alphabet alnum|lower|upper|digits|hex|ascii]
                 [--out 3] [--selftest]

注意:若校验器限定了字符集/长度(如 strcmp 固定串),本工具不适用
(那是密码恢复问题,不是选择原像问题)。
"""
from __future__ import annotations

import argparse
import itertools
import string
import sys
import time

INIT = 0x811C9DC5
PRIME = 0x01000193
M = 0xFFFFFFFF
PINV = pow(PRIME, -1, 1 << 32)  # 素数模 2^32 的逆元(存在:prime 为奇数)

ALPHABETS = {
    "alnum": (string.ascii_letters + string.digits).encode(),
    "lower": (string.ascii_lowercase + string.digits).encode(),
    "upper": (string.ascii_uppercase + string.digits).encode(),
    "digits": string.digits.encode(),
    "hex": string.hexdigits.encode(),
    "ascii": bytes(range(0x21, 0x7F)),
}


def fnv1a32(data: bytes, h: int = INIT) -> int:
    for b in data:
        h = ((h ^ b) * PRIME) & M
    return h


def _backward(target: int, suffix: bytes) -> int:
    """从终态反向折叠掉 suffix,得到进入 suffix 前的中间态。"""
    h = target
    for b in reversed(suffix):
        h = ((h * PINV) & M) ^ b
    return h


def _prefix_states_iter(alphabet: bytes, k: int):
    """生成全部前 k 字节组合及其正向中间态(惰性,供分块)。"""
    for combo in itertools.product(alphabet, repeat=k):
        h = INIT
        for b in combo:
            h = ((h ^ b) * PRIME) & M
        yield h, combo


def solve(target: int, n: int, alphabet: bytes, want: int = 3, verbose=True):
    if n % 2:
        raise SystemExit("[-] --len 需为偶数(奇数长度请自行在中段加 1 字节枚举)")
    k = n // 2
    total = len(alphabet) ** k
    if total > 62 ** 6:
        raise SystemExit(f"[-] 单侧组合数 {total} 过大,降低 --len 或换小 --alphabet")

    # 后半侧:所需中间态 → 反向折叠
    if verbose:
        print(f"[*] 后侧枚举 {len(alphabet)}^{k} = {total}", file=sys.stderr)
    t0 = time.time()
    try:
        import numpy as np
        alpha = np.frombuffer(alphabet, dtype=np.uint8)
        # 迭代生成 k 长笛卡尔积的哈希(向量化反向折叠)
        suf_states = np.zeros(total, dtype=np.uint32)
        # 用 itertools 生成组合数组(一次性),再逐字节反向折叠
        combos = np.fromiter(
            itertools.chain.from_iterable(itertools.product(alphabet, repeat=k)),
            dtype=np.uint8, count=total * k).reshape(total, k)
        h = np.full(total, target, dtype=np.uint64)
        pinv = np.uint64(PINV)
        for j in range(k - 1, -1, -1):
            h = ((h * pinv) & np.uint64(0xFFFFFFFF)) ^ combos[:, j]
        suf_states = h.astype(np.uint32)
        order = np.argsort(suf_states, kind="stable")
        suf_sorted = suf_states[order]
        use_np = True
    except ImportError:
        use_np = False
        suf = []
        for combo in itertools.product(alphabet, repeat=k):
            suf.append((_backward(target, bytes(combo)), combo))
        suf.sort(key=lambda t: t[0])
        suf_sorted = [s for s, _ in suf]
    if verbose:
        print(f"[*] 后侧就绪 {time.time()-t0:.1f}s,开始前侧对撞", file=sys.stderr)

    results = []
    if use_np:
        import numpy as np
        # 前侧分块(防 OOM):每块 1<<20 个前缀
        CH = 1 << 20
        it = itertools.product(alphabet, repeat=k)
        done = 0
        while len(results) < want:
            chunk = list(itertools.islice(it, CH))
            if not chunk:
                break
            arr = np.fromiter(itertools.chain.from_iterable(chunk),
                              dtype=np.uint8, count=len(chunk) * k).reshape(len(chunk), k)
            h = np.full(len(chunk), INIT, dtype=np.uint64)
            prime = np.uint64(PRIME)
            for j in range(k):
                h = ((h ^ arr[:, j]) * prime) & np.uint64(0xFFFFFFFF)
            idx = np.searchsorted(suf_sorted, h.astype(np.uint32))
            for i, hv in enumerate(h.astype(np.uint32)):
                j = idx[i]
                if j < total and suf_sorted[j] == hv:
                    prefix = bytes(chunk[i])
                    # 找回对应后缀:order[j] 是原组合序号
                    if use_np:
                        sel = order[j]
                        suffix = bytes(combos[sel])
                    cand = prefix + suffix
                    if fnv1a32(cand) == target and cand not in [r for r in results]:
                        results.append(cand)
                        if verbose:
                            print(f"[+] 原像: {cand.decode()}", file=sys.stderr)
                        if len(results) >= want:
                            break
            done += len(chunk)
            if verbose and done % (CH * 4) == 0:
                print(f"[*] 前侧进度 {done}/{total}", file=sys.stderr)
    else:
        import bisect
        for h, combo in _prefix_states_iter(alphabet, k):
            j = bisect.bisect_left(suf_sorted, h)
            if j < len(suf_sorted) and suf_sorted[j] == h:
                suffix = suf[j][1]
                cand = bytes(combo) + bytes(suffix)
                if fnv1a32(cand) == target:
                    results.append(cand)
                    if verbose:
                        print(f"[+] 原像: {cand.decode()}", file=sys.stderr)
                    if len(results) >= want:
                        break
    return results


def selftest() -> int:
    fails = 0

    def check(name, cond):
        nonlocal fails
        print(("  [ok] " if cond else "  [FAIL] ") + name)
        if not cond:
            fails += 1

    # 反向折叠自洽:backward(forward 态, suffix) == mid
    mid, suffix = 0x12345678, b"Ab3x"
    end = fnv1a32(suffix, mid)
    check("反向折叠自洽", _backward(end, suffix) == mid)

    # 已知向量:FNV-1a-32("") = 0x811c9dc5;("a")=0xe40c292c
    check("FNV 已知向量 a", fnv1a32(b"a") == 0xE40C292C)
    check("FNV 已知向量 foobar",
          fnv1a32(b"foobar") == 0xBF9CF968)

    # 小字母表 MITM:digits len 6
    secret = b"742091"
    tgt = fnv1a32(secret)
    res = solve(tgt, 6, ALPHABETS["digits"], want=1, verbose=False)
    check("MITM(digits,6) 找到原像", bool(res) and fnv1a32(res[0]) == tgt)

    # alnum len 8(实战形态,numpy 路径)
    import random
    random.seed(1)
    secret2 = bytes(random.choice(ALPHABETS["alnum"]) for _ in range(8))
    tgt2 = fnv1a32(secret2)
    res2 = solve(tgt2, 8, ALPHABETS["alnum"], want=1, verbose=False)
    check("MITM(alnum,8) 找到原像", bool(res2) and fnv1a32(res2[0]) == tgt2)

    print("SELFTEST", "PASS" if fails == 0 else f"FAIL({fails})")
    return 0 if fails == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="FNV-1a-32 中间相遇原像")
    ap.add_argument("--target", help="目标哈希 0xNNNNNNNN")
    ap.add_argument("--len", type=int, default=8)
    ap.add_argument("--alphabet", default="alnum", choices=sorted(ALPHABETS))
    ap.add_argument("--out", type=int, default=3, help="输出前 N 个原像")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if not args.target:
        ap.error("需要 --target(或 --selftest)")
    target = int(args.target, 0) & M
    res = solve(target, args.len, ALPHABETS[args.alphabet], want=args.out,
                verbose=not args.quiet)
    for c in res:
        print(c.decode("latin1"))
    return 0 if res else 1


if __name__ == "__main__":
    sys.exit(main())
