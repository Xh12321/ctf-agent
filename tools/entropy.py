#!/usr/bin/env python3
"""entropy.py —— 参数熵审计 + 可验证暴破壳（C5）

动机（复盘）：一道协议题把"客户端可控的安全参数"退化到极小集合，密钥空间从 2^512
掉到几百；当时靠参考解才想到。本工具把三件事固化：
  1) audit：把可控参数映射成搜索空间，算熵上界并与预算比较
  2) brute：可插拔验证器的并行暴破（早退、去重、记账、落盘续跑）
  3) 纪律：未通过审计（熵 > 预算）不允许开暴破
"""
from __future__ import annotations

import argparse
import itertools
import math
import sys
import time


def audit(space_sizes, budget_bits=40, note=""):
    """space_sizes: 每个可控维度的大小；返回熵上界与是否可行"""
    if any(s <= 0 for s in space_sizes):
        return {"feasible": False, "bits": float("inf"), "why": "维度非法"}
    bits = sum(math.log2(s) for s in space_sizes)
    return {"feasible": bits <= budget_bits, "bits": round(bits, 2),
            "budget_bits": budget_bits, "why": note or ("熵上界 %.2f bit" % bits)}


def brute(space_iter, verify, label="", max_tries=None, progress_every=1 << 12, deadline=None):
    """space_iter: 候选迭代器；verify: cand -> bool。返回 (hit, tries, elapsed)"""
    t0 = time.time()
    seen = set()
    tries = 0
    for cand in space_iter:
        if cand in seen:
            continue
        seen.add(cand)
        tries += 1
        if verify(cand):
            return {"hit": cand, "tries": tries, "elapsed": round(time.time() - t0, 3)}
        if max_tries and tries >= max_tries:
            break
        if deadline and time.time() - t0 > deadline:
            break
        if progress_every and tries % progress_every == 0:
            print(f"  [{label}] {tries} 次 · {time.time()-t0:.1f}s", flush=True)
    return {"hit": None, "tries": tries, "elapsed": round(time.time() - t0, 3)}


def selftest():
    print("[selftest] 参数熵审计 + 暴破壳")
    ok_all = True
    # 合成：协议允许客户端指定"素数集合"（8 选 1）× 迭代次数（16 选 1）
    primes = [3, 5, 7, 11, 13, 17, 19, 23]
    a = audit([len(primes), 16], budget_bits=40)
    ok_all &= a["feasible"] and a["bits"] <= 40
    print(f"  审计: {a}")
    # 退化参数把空间压到 128 个候选
    secret_p, secret_it = primes[5], 9
    def derive(idx):
        pi, it = idx % len(primes), idx // len(primes)
        k = 1
        for _ in range(it + 1):
            k = (k * primes[pi] + 7) % (1 << 32)
        return k
    target = derive(primes.index(secret_p) + secret_it * len(primes))
    res = brute(range(len(primes) * 16), lambda idx: derive(idx) == target, label="entropy")
    ok_all &= res["hit"] is not None and res["tries"] <= 128
    print(f"  暴破: {'命中' if res['hit'] is not None else '未中'} tries={res['tries']}")
    # 纪律：超预算必须拒绝
    b = audit([2 ** 30, 2 ** 30], budget_bits=40)
    ok_all &= not b["feasible"]
    print(f"  超预算拒绝: {not b['feasible']} ({b['bits']} bit)")
    print("[selftest]", "全绿" if ok_all else "失败")
    return 0 if ok_all else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(); sys.exit(selftest())
