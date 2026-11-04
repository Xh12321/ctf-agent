#!/usr/bin/env python3
"""decomp.py —— 黑盒变换的结构分解（C4：可分离性 → 加法装配 → 查表求值）

动机（复盘）：一道黑盒分组密码题，我先扫周期性/逐字节多样性并判"无结构"，浪费数小时。
真正的第一步是**逐单元可分离性检验**：固定其余单元、枚举单个单元、看差异是否落在
固定子空间；再做加法性对拍。若 E(x) = c0 ^ ⊕_i T_i(x_i) 成立，就能在**不查询目标输入**
的前提下算出 E(目标) —— 这正是"输入被过滤/目标是 flag"时应走的路线。

用法:
    d = probe_additive(oracle.encrypt, n=16, wb=8)
    d.evaluate(target_bytes)      # 无需把 target 送给 oracle
退出码: 0 / 1；不可分解时返回 None 并给出判定理由（不算失败，交回调度器）
"""
from __future__ import annotations

import argparse
import random
import sys


def _xor(a, b):
    return [x ^ y for x, y in zip(a, b)]


class Additive:
    def __init__(self, c0, tabs, n, wb):
        self.c0, self.tabs, self.n, self.wb = c0, tabs, n, wb

    def evaluate(self, words):
        out = list(self.c0)
        for i, w in enumerate(words):
            out = _xor(out, self.tabs[i][w])
        return out

    def to_bytes(self, words):
        return bytes(self.evaluate(words))


def probe_additive(enc, n=16, wb=8, verify=8, rng=None, verbose=True):
    """检验 E 是否可写成 c0 ^ ⊕ T_i(x_i)；成立返回 Additive，否则 None"""
    rng = rng or random.Random(1)
    zero = [0] * n
    c0 = enc(zero)
    tabs = []
    for i in range(n):
        row = [None] * (1 << wb)
        row[0] = [0] * len(c0)
        for v in range(1, 1 << wb):
            p = [0] * n
            p[i] = v
            row[v] = _xor(enc(p), c0)
        tabs.append(row)
        if verbose:
            print(f"  [probe] 单元 {i}/{n} 表建好（{1 << wb} 次查询）")
    model = Additive(c0, tabs, n, wb)
    for _ in range(verify):
        x = [rng.randrange(1 << wb) for _ in range(n)]
        if model.evaluate(x) != enc(x):
            if verbose:
                print("  [probe] 加法性不成立 → 该结构不可分解（交回调度器换引擎）")
            return None
    if verbose:
        print(f"  [probe] 加法性对拍 {verify}/{verify} 通过 → 可离线求任意输入")
    return model


# ---------------------------------------------------------------------- 自测
def _rand_invertible(nbits, rng):
    M = [1 << i for i in range(nbits)]           # 行向量，单位阵
    for _ in range(4 * nbits):
        i, j = rng.randrange(nbits), rng.randrange(nbits)
        if i != j:
            M[i] ^= M[j]                          # 初等行变换，必可逆
    return M


def _apply(M, x):
    out = 0
    for i, row in enumerate(M):
        if bin(row & x).count("1") & 1:
            out |= 1 << i
    return out


def selftest():
    print("[selftest] 结构分解（可分离 + 线性外层）")
    ok_all = True
    rng = random.Random(7)
    n, wb = 8, 8
    # 逐字节非线性层 F（每个字节一个随机置换）
    F = []
    for _ in range(n):
        t = list(range(1 << wb))
        rng.shuffle(t)
        F.append(t)
    M = _rand_invertible(n * wb, rng)            # 128/64-bit 可逆线性层

    def true_enc_bytes(b):
        x = int.from_bytes(b, "big")
        y = 0
        for i in range(n):
            y = (y << wb) | F[i][(x >> (wb * (n - 1 - i))) & 0xFF]
        z = _apply(M, y)
        return z.to_bytes(n, "big")

    forbidden = b"flag"
    def enc(words):                               # 黑盒：拒绝含目标模式的输入
        b = bytes(words)
        assert forbidden not in b, "oracle 拒绝了含目标模式的输入"
        return list(true_enc_bytes(b))

    secret = b"flag\x01sec"                      # 8 字节（含禁止模式 "flag"）
    model = probe_additive(enc, n=n, wb=wb, verbose=False)
    ok_all &= model is not None
    got = model.to_bytes(list(secret)) if model else b""
    want = true_enc_bytes(secret)
    good = got == want
    ok_all &= good
    print(f"  目标含模式 'flag'、从不查询目标输入 → 装配求值一致={good}")
    # 反例：含混合层（不可分）必须被判不可分解
    _S = list(range(1 << wb)); random.Random(3).shuffle(_S)
    def mix_enc(b):                              # 单元间耦合：out0 = S(x0 ^ x1)，其余直通
        b = list(bytes(b))
        out = list(b)
        out[0] = _S[b[0] ^ b[1]]
        return out
    neg = probe_additive(mix_enc, n=n, wb=wb, verify=4, verbose=False)
    ok_all &= neg is None
    print(f"  不可分结构被正确判否={neg is None}")
    print("[selftest]", "全绿" if ok_all else "失败")
    return 0 if ok_all else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    sys.exit(selftest())
