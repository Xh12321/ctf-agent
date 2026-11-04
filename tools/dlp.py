#!/usr/bin/env python3
"""dlp.py —— 抽象群离散对数（Pohlig–Hellman + BSGS）· 实战缺口补齐

来自本轮 g-33：对称群上的 DH，g 的阶 N 是光滑数（素因子全 ≤ 379），
逐个素数幂暴力 + CRT 就解开了；但工具层当时没有"给定群运算与阶，求指数"的入口，
只能现场手写。本工具把这条路固化，并**如实报告不可行**（阶不光滑时给 BSGS 规模估计）。

接口（群运算由调用方注入，因此整数模 p、置换群、矩阵群都能用）：
    solve(g, h, order, mul=..., pw=..., factors=None, brute_cap=200000)
      -> {"x": int|None, "backend": "brute"|"bsgs"|"ph", "feasible": bool,
          "factors": {...}, "work": int, "why": str}
    default_mul/default_pw  针对"整数模 p"（g,h 为 int，需同时给 modulus）

CLI: python3 dlp.py --selftest
"""
from __future__ import annotations

import argparse
import math
import random
import sys


# ---------------------------------------------------------------- 群运算
def int_mul(p):
    return lambda a, b: (a * b) % p


def int_pw(p):
    return lambda a, k: pow(a, k, p)


def perm_mul(a, b):
    return [a[b[i]] for i in range(len(a))]


def perm_pw(a, k):
    n = len(a)
    r = list(range(n))
    base = a
    while k:
        if k & 1:
            r = perm_mul(r, base)
        base = perm_mul(base, base)
        k >>= 1
    return r


def perm_identity(n):
    return list(range(n))


def perm_order(p):
    n, seen, N = len(p), [False] * len(p), 1
    for i in range(n):
        if seen[i]:
            continue
        j, c = i, 0
        while not seen[j]:
            seen[j] = True
            j = p[j]
            c += 1
        N = N * c // math.gcd(N, c)
    return N


# ---------------------------------------------------------------- 分解
def is_prime(n: int) -> bool:
    """Miller–Rabin：< 2^64 用确定性基，更大用固定若干基（可接受的概率判据）"""
    if n < 2:
        return False
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for q in small:
        if n % q == 0:
            return n == q
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    bases = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] if n < 2**64 else small[:6]
    for a in bases:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def factor_small(N, bound=10**6):
    f, d = {}, 2
    while d * d <= N and d <= bound:
        while N % d == 0:
            f[d] = f.get(d, 0) + 1
            N //= d
        d += 1 if d == 2 else 2
    if N > 1:
        f[N] = f.get(N, 0) + 1
    return f


def _bsgs(base, target, Q, mul, pw, identity_of):
    """在阶为 Q 的子群里解 base^x = target（0<=x<Q），返回 x 或 None"""
    m = math.isqrt(Q) + 1
    table = {}
    cur = identity_of()
    for j in range(m):
        table.setdefault(cur if not isinstance(cur, list) else tuple(cur), j)
        cur = mul(cur, base)
    factor = pw(base, (Q - m) % Q)          # base^{-m}
    gamma = target
    for i in range(m + 1):
        key = gamma if not isinstance(gamma, list) else tuple(gamma)
        if key in table:
            return i * m + table[key]
        gamma = mul(gamma, factor)
    return None


def _eq(a, b):
    return a == b


def solve(g, h, order, mul, pw, factors=None, brute_cap=200_000, verify=True):
    """Pohlig–Hellman：order 光滑则逐素数幂求解 + CRT"""
    factors = factors or factor_small(order)
    composite = [q for q in factors if not is_prime(q)]
    if composite:
        return {"x": None, "backend": "none", "feasible": False, "factors": factors,
                "work": 0,
                "why": f"阶含未分解的合数因子 {composite[:2]}，需更强的整数分解（本工具不猜）"}
    Qmax = max(q ** e for q, e in factors.items())
    work = sum(q ** e for q, e in factors.items())
    res = {"x": None, "backend": "ph", "feasible": True, "factors": factors,
           "work": work, "why": ""}
    if Qmax > brute_cap ** 2 and len(factors) == 1:
        res.update(feasible=False, backend="none",
                   why=f"阶为大素数幂 {Qmax}，需 BSGS≈{math.isqrt(Qmax)} 步，超出预算")
        return res
    ident = perm_identity(len(g)) if isinstance(g, list) else 1
    x, mod = 0, 1
    for q, e in factors.items():
        Q = q ** e
        cof = order // Q
        gq = pw(g, cof)
        hq = pw(h, cof)
        xi = None
        if Q <= brute_cap:
            cur = ident
            for k in range(Q):
                if _eq(cur, hq):
                    xi = k
                    break
                cur = mul(cur, gq)
        else:
            xi = _bsgs(gq, hq, Q, mul, pw, lambda: ident)
        if xi is None:
            res.update(feasible=False, backend="none", why=f"子群 {Q} 无解（h 可能不在 <g> 中）")
            return res
        while x % Q != xi:
            x += mod
        mod *= Q
    x %= mod
    if verify and not _eq(pw(g, x), h):
        res.update(feasible=False, backend="ph", why="CRT 结果回代不符（阶估计错误？）")
        return res
    res.update(x=x, feasible=True, backend="brute" if Qmax <= brute_cap else "ph")
    return res


# ------------------------------------------------------------------ 自测
def selftest():
    print("[selftest] 抽象群离散对数（PH + BSGS）")
    ok = True
    # 1) 整数模 p，p-1 光滑
    rng = random.Random(20261104)
    primes = [2, 3, 5, 7, 11, 13]
    while True:
        p = 1 + 2 * math.prod(rng.choice(primes) for _ in range(rng.randint(4, 6)))
        if p > 10 and all(p % q for q in range(2, int(p ** 0.5) + 1)):
            break
    g = rng.randrange(2, p)
    order = (p - 1) // math.gcd(p - 1, 1)
    # 找 g 的真实阶
    o = p - 1
    for q in factor_small(p - 1):
        while o % q == 0 and pow(g, o // q, p) == 1:
            o //= q
    x_true = rng.randrange(o)
    h = pow(g, x_true, p)
    r = solve(g, h, o, int_mul(p), int_pw(p))
    good = r["feasible"] and r["x"] % o == x_true % o
    ok &= good
    print(f"  Z_p*: p={p} 阶={o} 因子={r['factors']} → {'PASS' if good else 'FAIL'} x={r['x']}（真 {x_true}）")

    # 2) 置换群（g-33 同构场景）：随机置换，小圈长 → 阶光滑
    base = list(range(40))
    rng.shuffle(base)
    o2 = perm_order(base)
    x2 = rng.randrange(o2)
    h2 = perm_pw(base, x2)
    r2 = solve(base, h2, o2, perm_mul, perm_pw)
    good = r2["feasible"] and r2["x"] % o2 == x2 % o2
    ok &= good
    print(f"  置换群: 阶={o2} 因子={sorted(r2['factors'])} → {'PASS' if good else 'FAIL'}")

    # 3) 不可行要如实报告：阶是大素数
    big_q = 2 ** 89 - 1                       # 大素数阶（不给任何小因子）
    assert is_prime(big_q)
    mod_p = big_q * 4 + 1
    g3 = 5
    r3 = solve(g3, pow(g3, 12345, mod_p), big_q, int_mul(mod_p), int_pw(mod_p),
               factors={big_q: 1})
    ok &= (not r3["feasible"]) and "BSGS" in r3["why"]
    print(f"  大素数阶 → feasible={r3['feasible']}（{r3['why'][:40]}…）")
    print("[selftest]", "全绿" if ok else "失败")
    return 0 if ok else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(); sys.exit(selftest())
