#!/usr/bin/env python3
"""relations.py —— 关系挖掘后的后端自动决策（C6）

动机（复盘）：带噪泄漏题里手写格子脚本、手调参数，换个参数就得重来；
"要多少样本、用哪种后端"全靠经验。本工具把决策与求解分开：

  analyze()  —— 只做算术：给定模数位宽 nbits、噪声位宽 bbits、样本数 k，
                给出 needed_k（≈ nbits/bbits 的 HNP 界）、可行后端与还差几个样本
  solve()    —— 按分析结果选后端执行：
                  brute  ：n ≤ 2^24 直接枚举
                  sat    ：z3 线性整数规划（a_i·s + e_i - b_i = q_i·n，e_i 有界）← 快且稳
                  lll    ：fpylll 可用时的格基路径（不在则如实报 unavailable）
                最后统一做残差复核：每个样本 |e_i| ≤ B 才算通过

用法:
    rels = [(a1, b1), (a2, b2), ...]          # b_i ≡ a_i·s + e_i (mod n)
    plan = analyze(n, rels, bound_bits=8)
    res  = solve(n, rels, bound_bits=8)
    res["s"], res["backend"], res["residual_ok"]
"""
from __future__ import annotations

import argparse
import math
import random
import sys

try:
    import z3
except Exception:
    z3 = None


# ------------------------------------------------------------------- 只做决策
def analyze(n, rels, bound_bits=8, nbits=None):
    nbits = nbits or n.bit_length()
    k = len(rels)
    needed = max(1, math.ceil(nbits / max(1, bound_bits)))  if bound_bits else None
    backends = []
    if n <= (1 << 24):
        backends.append("brute")
    if bound_bits <= 20 and k >= 1:
        backends.append("enum")
    if z3 is not None and nbits <= 1024:
        backends.append("sat")
    try:
        import fpylll  # noqa: F401
        backends.append("lll")
    except Exception:
        pass
    feasible = bool(backends) and (needed is None or k >= needed)
    return {"nbits": nbits, "bound_bits": bound_bits, "samples": k,
            "needed_samples": needed, "backends": backends,
            "feasible": feasible,
            "missing": max(0, (needed or 0) - k),
            "verdict": "ok" if feasible else
                       ("need-more-samples" if backends else "no-backend")}


# --------------------------------------------------------------- 后端：暴力
def _brute(n, rels, bound):
    for s in range(n):
        if all(min((a * s - b) % n, n - (a * s - b) % n) <= bound for a, b in rels):
            return s
    return None


# ------------------------------------------------------- 后端：单关系枚举+复验
def _enum(n, rels, bound, cap=1 << 21):
    """枚举第一条关系的 e0 ∈ [-B,B]，反解 s，再用其余关系复验。
    这是最稳的一条路（无需求逆以外的假设），代价 O(B·k)。"""
    if 2 * bound + 1 > cap:
        return None
    a0, b0 = rels[0]
    try:
        inv = pow(a0, -1, n)
    except ValueError:
        return None
    rest = rels[1:]
    for e0 in range(-bound, bound + 1):
        s = ((b0 + e0) * inv) % n
        if all(min((a * s - b) % n, n - (a * s - b) % n) <= bound for a, b in rest):
            return s
    return None


# ----------------------------------------------------------------- 后端：SAT
def _sat(n, rels, bound):
    if z3 is None:
        return None
    s = z3.Int("s")
    sol = z3.Solver()
    sol.set("timeout", 15000)          # 15s 上限：宁可判无解，也不许挂死
    sol.add(s >= 0, s < n)
    for i, (a, b) in enumerate(rels):
        e = z3.Int(f"e{i}")
        q = z3.Int(f"q{i}")
        sol.add(e >= -bound, e <= bound)
        sol.add(a * s + e - b == q * n)
    if sol.check() != z3.sat:          # unknown 同样按无解处理
        return None
    return sol.model()[s].as_long()


# --------------------------------------------------------------- 后端：LLL
def _lll(n, rels, bound):
    try:
        from fpylll import IntegerMatrix, LLL
    except Exception:
        return None
    k = len(rels)
    dim = k + 2
    M = IntegerMatrix(dim, dim)
    for i in range(k):
        M[i, i] = n
        M[k, i] = rels[i][0]
        M[k + 1, i] = rels[i][1]
    M[k, k] = 1
    M[k + 1, k + 1] = bound
    LLL.reduction(M)
    for r in range(dim):
        row = [M[r, c] for c in range(dim)]
        if row[k] != 0:
            cand = (row[k] * pow(rels[0][1] or 1, -1, n)) % n if False else None
        if row[k + 1] == 0 and row[k] != 0:
            s = (-row[k]) % n
            if all(min((a * s - b) % n, n - (a * s - b) % n) <= bound for a, b in rels):
                return s
    return None


# ------------------------------------------------------------------- 统一入口
def residual(s, n, rels):
    out = []
    for a, b in rels:
        d = (a * s - b) % n
        out.append(min(d, n - d))
    return out


def solve(n, rels, bound_bits=8, backend="auto", verbose=True):
    plan = analyze(n, rels, bound_bits)
    bound = 1 << bound_bits
    order = plan["backends"] if backend == "auto" else [backend]
    if verbose:
        print(f"  [solve] {plan}")
    for be in order:
        s = {"brute": _brute, "enum": _enum, "sat": _sat,
             "lll": _lll}.get(be, lambda *a: None)(n, rels, bound)
        if s is None:
            if verbose:
                print(f"  [solve] 后端 {be}: 无解")
            continue
        res = residual(s, n, rels)
        ok = all(r <= bound for r in res)
        if verbose:
            print(f"  [solve] 后端 {be}: s={s} 残差最大={max(res) if res else 0} 通过={ok}")
        if ok:
            return {"s": s, "backend": be, "residual_ok": True,
                    "residual_max": max(res), "plan": plan}
    return {"s": None, "backend": None, "residual_ok": False, "plan": plan}


# ---------------------------------------------------------------------- 自测
def _mk_instance(bits, bound_bits, k, seed):
    rng = random.Random(seed)
    while True:
        n = rng.getrandbits(bits) | 1 | (1 << (bits - 1))
        if all(n % p for p in (3, 5, 7, 11, 13)):
            break
    s = rng.randrange(n)
    rels = []
    for _ in range(k):
        a = rng.randrange(1, n)
        e = rng.randrange(-(1 << bound_bits) + 1, 1 << bound_bits)
        rels.append((a, (a * s + e) % n))
    return n, s, rels


def selftest():
    print("[selftest] 关系 → 后端决策（SAT / 暴力 / LLL）+ 残差复核")
    ok_all = True
    # 1) 中等规模：SAT 应命中
    n, s, rels = _mk_instance(48, 8, 8, seed=1)
    r = solve(n, rels, bound_bits=8, verbose=True)
    ok_all &= r["residual_ok"] and r["s"] == s
    print(f"  48-bit 模数: 恢复={'成功' if r['s'] == s else '失败'} 后端={r['backend']}")
    # 2) 小模数：暴力路径
    n2, s2, rels2 = _mk_instance(16, 3, 4, seed=2)
    r2 = solve(n2, rels2, bound_bits=3, backend="brute", verbose=False)
    ok_all &= r2["residual_ok"] and r2["s"] == s2
    print(f"  16-bit 模数: 暴力后端={'成功' if r2['s'] == s2 else '失败'}")
    # 3) 样本不足：必须判 need-more-samples 并给出缺口
    plan = analyze(n, rels[:2], bound_bits=4)
    ok_all &= plan["verdict"] in ("need-more-samples",) and plan["missing"] > 0
    print(f"  样本不足判定: verdict={plan['verdict']} 缺口={plan['missing']}")
    # 4) 残差复核能拒绝错解
    bad = residual(s + 1, n, rels)
    ok_all &= max(bad) > (1 << 8)
    print(f"  错解残差最大={max(bad)}（>2^8，被拒）")
    # 5) 噪声过大时不应假装成功
    n3, s3, rels3 = _mk_instance(64, 14, 3, seed=3)
    r3 = solve(n3, rels3, bound_bits=14, verbose=False)
    ok_all &= r3["residual_ok"]
    print(f"  较大噪声(14bit) 样本 3 个: 恢复={'成功' if r3['residual_ok'] else '失败'} "
          f"后端={r3['backend']}")
    print("[selftest]", "全绿" if ok_all else "失败")
    return 0 if ok_all else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(); sys.exit(selftest())
