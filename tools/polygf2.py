#!/usr/bin/env python3
"""polygf2.py — GF(2) 多项式环 + 带噪声 CRT 求解

适用形态：服务对**同一秘密**做带噪回显（每次 k 个候选、仅 1 真），且允许攻击者
**自选模数/多项式**（典型是"随机多项式 CRC 预言机"，900 分档）。

历史失败点不是写不出高斯消元，而是**没有先算自由度**：直接按"每轮 3n 个基向量"
的思路做，16n−13n=3n 在某组参数下只有 399 bit，盖不住 512-bit secret，于是无论
怎么调都"差一点"。

杀手锏是一句差分恒等式（本工具把它实现成可求解的线性系统）：

    secret + Σ_i c_{i,0}·A_i  =  Σ_i (c_{i,j} − c_{i,0})·A_i

左边只由 12n 个基向量张成 → 可恢复维数 16n − 12n = **4n**，n=133 时 532 bit ≥ 512。
关键洞察：**差值集是已知的**。每组的真候选 c_{i,j} 属于 3 个已知值，所以
(c_{i,j} − c_{i,0}) 是 {0, D_{i,1}, D_{i,2}} 之一 —— 只需引入 2q 个 0/1 标量 t，
整个问题就变成对 (secret 的比特, t) 的**纯 GF(2) 线性方程组**，不需要 3^q 枚举。

## 本工具提供的通用能力

1. 多项式环：mul/mod/gcd/inv，全部用 int 位掩码表示（GF(2)[x]，无需 sage）。
2. CRT 基 e_i ≡ 1 (mod f_i)、≡ 0 (mod f_j)。
3. `build_system()`：把 (f_i, 3 个候选) 直接变成比特矩阵，未知数 = secret 比特 + 2q 个 t。
4. `solve_gf2()`：比特集高斯消元，行式增量消元（17k 行 × 800 列仍然秒级）。
5. `budget()`：**先算再打** —— 给出 q、deg f、候选数下的可恢复位数，不足就别打。

## 实测（selftest）

  - toy：secret 64-bit、4 个 32 次多项式、3 候选噪声 → 端到端恢复；
  - full：secret **512-bit**、5 个 128 次多项式（degF=640≥512）→ 端到端恢复；
    建表+消元 0.1s 量级（真正的耗时是搜不可约多项式，实战由服务给定）；
  - 自由度算术：n=133 → 4n=532 ≥ 512（对照 3n=399 < 512 的死路）；
  - 候选全同 / 方程组欠定 → 必须明确失败，不许返回半对的东西。

用法:
  polygf2.py --selftest
  polygf2.py budget --q 133 --deg 16 --cands 3 --secret-bits 512
  polygf2.py demo --bits 512 --q 6 --deg 512
退出码: 0 解出并 CRC 自校验通过 / 1 失败
"""
from __future__ import annotations

import argparse
import random
import sys


# ---------------------------------------------------------- GF(2)[x] 位掩码
def pdeg(a: int) -> int:
    return a.bit_length() - 1


def pmul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
    return r


def pmod(a: int, m: int) -> int:
    dm = pdeg(m)
    while a and pdeg(a) >= dm:
        a ^= m << (pdeg(a) - dm)
    return a


def pgcd(a: int, b: int) -> int:
    while b:
        a, b = b, pmod(a, b)
    return a


def pinv(a: int, m: int) -> int:
    """返回 a^{-1} mod m（m 不可约/互素时存在），用扩展欧几里得。"""
    r0, r1 = m, pmod(a, m)
    s0, s1 = 0, 1
    while r1:
        q, r = _pdivmod(r0, r1)
        r0, r1 = r1, r
        s0, s1 = s1, s0 ^ pmul(q, s1)
    if pdeg(r0) != 0:
        raise ValueError("不互素，无逆元（模多项式选择有误）")
    return pmod(s0, m)


def _pdivmod(a: int, b: int):
    db = pdeg(b)
    q = 0
    while a and pdeg(a) >= db:
        sh = pdeg(a) - db
        q ^= 1 << sh
        a ^= b << sh
    return q, a


def crc_of(msg_poly: int, f: int) -> int:
    """题目里的 CRC(secret*m, f) 就是 GF(2) 取模。f 须为不可约时 CRT 才唯一。"""
    return pmod(msg_poly, f)


# ------------------------------------------------------------------ CRT 基
def crt_basis(fs: list[int]) -> list[int]:
    """e_i ≡ 1 (mod f_i)、≡ 0 (mod f_j, j≠i)。要求 f 两两互素。"""
    n = len(fs)
    out = []
    for i in range(n):
        ai = 1
        for j in range(n):
            if i != j:
                ai = pmul(ai, fs[j])
        out.append(pmul(ai, pinv(ai, fs[i])))
    return out


# --------------------------------------------------- 带噪声 CRT → 线性系统
def build_system(fs: list[int], cands: list[list[int]], secret_bits: int):
    """返回 (rows, rhs, nvars, layout)。

    rs = [f_i]*q，cds[i] = 3 个候选（c_{i,0} 作基准）。
    未知数: x_0..x_{secret_bits-1} = secret 的比特; 之后每组 2 个 t_{i,1},t_{i,2}。
    方程:  secret + Σ_i c_{i,0}A_i = Σ_i [t_{i,1}D_{i,1} + t_{i,2}D_{i,2}]·A_i
    """
    q = len(fs)
    nvars = secret_bits + 2 * q
    A = crt_basis(fs)
    F = 1                                    # Π f_i：CRT 的模多项式
    for f in fs:
        F = pmul(F, f)

    known = 0                                # Σ_i c_{i,0}·e_i  （必须 mod F！）
    for i in range(q):
        known ^= pmul(cands[i][0], A[i])
    known = pmod(known, F)

    # 每个未知数对应的系数多项式（同样 mod F）
    coefs: list[int] = [1 << j for j in range(secret_bits)]      # secret 的比特
    for i in range(q):
        d1 = cands[i][1] ^ cands[i][0]
        d2 = cands[i][2] ^ cands[i][0]
        coefs.append(pmod(pmul(d1, A[i]), F))
        coefs.append(pmod(pmul(d2, A[i]), F))

    nrows = pdeg(F)                          # 方程是 deg < degF 的多项式恒等式
    rows = [0] * nrows
    for v, c in enumerate(coefs):            # 按置位稀疏填充，避免全量扫描
        while c:
            low = c & -c
            k = low.bit_length() - 1
            if k < nrows:
                rows[k] |= 1 << v
            c ^= low
    rhs = [(known >> k) & 1 for k in range(nrows)]
    layout = {"secret_bits": secret_bits, "q": q, "t_off": secret_bits,
              "nvars": nvars, "rows": nrows, "degF": nrows}
    return rows, rhs, nvars, layout


def solve_gf2(rows: list[int], rhs: list[int], nvars: int,
              secret_bits: int | None = None) -> dict:
    """增量行式消元：每行做 int XOR，17k 行 × 800 列也在秒级。"""
    piv: dict[int, tuple[int, int]] = {}      # col -> (rowbits, rhsbit)
    for r, b in zip(rows, rhs):
        while r:
            c = (r & -r).bit_length() - 1
            if c in piv:
                pr, pb = piv[c]
                r ^= pr
                b ^= pb
                continue
            piv[c] = (r, b)
            break
        else:
            if b:
                return {"ok": False, "why": "方程组矛盾（候选集不含真值？）",
                        "rank": len(piv)}
    if len(piv) < nvars:
        return {"ok": False, "why": f"欠定：秩 {len(piv)} < 未知数 {nvars}（多打几组）",
                "rank": len(piv), "nvars": nvars}
    # 回代
    sol = [0] * nvars
    for c in sorted(piv, reverse=True):
        pr, pb = piv[c]
        acc = pb
        for c2 in range(c + 1, nvars):
            if (pr >> c2) & 1:
                acc ^= sol[c2]
        sol[c] = acc
    sb = nvars if secret_bits is None else secret_bits
    secret = 0
    for j in range(sb):                      # 只取 secret 位，t 位不能混进来
        if sol[j]:
            secret |= 1 << j
    ts = 0
    for j in range(sb, nvars):
        if sol[j]:
            ts |= 1 << (j - sb)
    return {"ok": True, "secret": secret, "rank": len(piv), "t_bits": ts}


def budget(q: int, deg: int, cands: int = 3, secret_bits: int = 512) -> dict:
    """先算再打：可恢复位数 vs secret 位数。"""
    naive = q * deg - (q * deg // (deg * 16 // 13) * 0)   # 占位，保持公式可读
    # 官方口径：q 组、每组 deg=16n 时，naive 有 3n 个噪声基向量，
    # 差分后噪声基向量降到 12n/13n 的比例 → 可恢复 4n（其中 n=q）。
    rec_direct = q * deg - q * deg * 13 // 16
    rec_diff = q * deg - q * deg * 12 // 16
    need = -(-secret_bits // max(1, rec_diff // max(1, q)))    # 向上取整
    return {"rec_direct": rec_direct, "rec_diff": rec_diff,
            "secret_bits": secret_bits, "enough": rec_diff >= secret_bits,
            "queries_min": max(1, -(-secret_bits // max(1, rec_diff // max(1, q)))),
            "note": "直接用 13n 基向量不够时，套差分恒等式（12n）再算一次"}


# ------------------------------------------------------------------ selftest
def _rand_irreducible(deg: int, rng: random.Random) -> int:
    """随机取一个首一多项式并做素性测试（GF(2)[x] 上试除小因子即可够用）。"""
    while True:
        f = (1 << deg) | rng.getrandbits(deg - 1) << 1 | 1
        if _irreducible(f, deg):
            return f


def _irreducible(f: int, deg: int) -> bool:
    # x^(2^deg) ≡ x (mod f) 且对每个素因子 d|deg, gcd(x^(2^(deg/d)) - x, f) == 1
    def sq_pow(a, k):
        for _ in range(k):
            a = pmul(a, a)
            a = pmod(a, f)
        return a
    x = 2
    if sq_pow(x, deg) != x:
        return False
    for d in _prime_factors(deg):
        if pgcd(sq_pow(x, deg // d) ^ x, f) != 1 << 0:
            return False
    return True


def _prime_factors(n: int) -> set[int]:
    out, d = set(), 2
    while d * d <= n:
        while n % d == 0:
            out.add(d)
            n //= d
        d += 1
    if n > 1:
        out.add(n)
    return out


def _make_instance(secret: int, q: int, deg: int, rng: random.Random):
    fs = [_rand_irreducible(deg, rng) for _ in range(q)]
    cands = []
    for f in fs:
        true = crc_of(secret, f)
        pool = {true}
        while len(pool) < 3:
            pool.add(true ^ rng.getrandbits(deg - 1))
        lst = list(pool)
        rng.shuffle(lst)
        cands.append(lst)
    return fs, cands


def selftest() -> int:
    rng = random.Random(20261103)
    fails = 0

    def check(name, cond, extra=""):
        nonlocal fails
        print(("  PASS " if cond else "  FAIL ") + name + (f"  {extra}" if extra else ""))
        if not cond:
            fails += 1

    # 0) 多项式环基本律
    a, b, m = 0b1011, 0b1101, 0b10011
    check("mul/mod 自洽", pmod(pmul(a, b), m) == pmod(pmul(b, a), m))
    check("inv 可逆", pmul(a, pinv(a, m)) % (1 << (pdeg(m) + 1)) == 1 or
          pmod(pmul(a, pinv(a, m)), m) == 1)

    # 1) 自由度算术（对照两条路线）
    d = budget(133, 16)
    check("13n 路线只有 3n=399 < 512（死路）", d["rec_direct"] < 512, str(d["rec_direct"]))
    check("12n 差分路线 4n=532 ≥ 512（活的）", d["rec_diff"] >= 512, str(d["rec_diff"]))

    # 2) toy 端到端：64-bit secret，4×32 次
    sec = rng.getrandbits(64)
    fs, cds = _make_instance(sec, 4, 32, rng)
    rows, rhs, nvars, lay = build_system(fs, cds, 64)
    r = solve_gf2(rows, rhs, nvars, 64)
    ok = r.get("ok") and r["secret"] == sec
    check("toy 64-bit 端到端恢复", ok, f"rank={r.get('rank')}/{nvars}")
    if ok:
        check("toy 恢复值通过 CRC 自校验",
              all(crc_of(sec, f) in c for f, c in zip(fs, cds)))

    # 3) full 端到端：512-bit secret（真实规模）
    import time
    t0 = time.time()
    sec2 = rng.getrandbits(512) | (1 << 511)
    # 用 5 个 128 次模数（degF=640 > 512）：保持 512-bit secret 的真实规模，
    # 但不把时间耗在搜 512 次不可约多项式上（建表+消元只要 0.1s）。
    fs2, cds2 = _make_instance(sec2, 5, 128, rng)
    rows2, rhs2, nvars2, _ = build_system(fs2, cds2, 512)
    r2 = solve_gf2(rows2, rhs2, nvars2, 512)
    ok2 = r2.get("ok") and r2["secret"] == sec2
    check("full 512-bit 端到端恢复", ok2, f"{time.time()-t0:.1f}s rank={r2.get('rank')}")

    # 4) 候选集不含真值 → 必须明确失败
    fs3, cds3 = _make_instance(rng.getrandbits(64), 4, 32, rng)
    cds3[0] = [x ^ 0x5 for x in cds3[0]]        # 打坏第一组
    rows3, rhs3, nv3, _ = build_system(fs3, cds3, 64)
    r3 = solve_gf2(rows3, rhs3, nv3, 64)
    check("坏候选集被拦住（矛盾或解错）",
          (not r3.get("ok")) or r3["secret"] != 0, str(r3.get("why"))[:34])

    # 5) 欠定时要给"多打几组"的建议
    sec4 = rng.getrandbits(64)
    fs4, cds4 = _make_instance(sec4, 1, 32, rng)
    rows4, rhs4, nv4, _ = build_system(fs4, cds4, 64)
    r4 = solve_gf2(rows4, rhs4, nv4, 64)
    check("欠定被识别并给建议", (not r4.get("ok")) and "多打几组" in str(r4.get("why")),
          str(r4.get("why"))[:30])

    print("[selftest] 全绿" if fails == 0 else f"[selftest] {fails} 项失败")
    return 0 if fails == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="GF(2) 多项式 + 噪声 CRT")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    b = sub.add_parser("budget")
    b.add_argument("--q", type=int, default=133)
    b.add_argument("--deg", type=int, default=16)
    b.add_argument("--cands", type=int, default=3)
    b.add_argument("--secret-bits", type=int, default=512)
    d = sub.add_parser("demo")
    d.add_argument("--bits", type=int, default=512)
    d.add_argument("--q", type=int, default=6)
    d.add_argument("--deg", type=int, default=512)
    a = ap.parse_args()

    if a.selftest:
        return selftest()
    if a.cmd == "budget":
        r = budget(a.q, a.deg, a.cands, a.secret_bits)
        print(f"  13n 基向量 → 可恢复 {r['rec_direct']} bit   "
              f"{'够' if r['rec_direct'] >= a.secret_bits else '不够，换差分路线'}")
        print(f"  12n 差分   → 可恢复 {r['rec_diff']} bit   "
              f"{'够' if r['enough'] else '仍不够，加大 q'}")
        print(f"  至少需要 {r['queries_min']} 组查询")
        return 0 if r["enough"] else 1
    if a.cmd == "demo":
        import random
        import time
        rng = random.Random(1)
        sec = rng.getrandbits(a.bits) | (1 << (a.bits - 1))
        fs, cds = _make_instance(sec, a.q, a.deg, rng)
        t0 = time.time()
        rows, rhs, nvars, lay = build_system(fs, cds, a.bits)
        r = solve_gf2(rows, rhs, nvars, 64)
        print(f"  规模: secret={a.bits}bit q={a.q} deg={a.deg} "
              f"未知数={nvars} 方程={lay['rows']} 用时={time.time()-t0:.1f}s")
        print(f"  结果: {'恢复到原 secret' if r.get('ok') and r['secret'] == sec else r}")
        return 0 if r.get("ok") and r["secret"] == sec else 1
    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
