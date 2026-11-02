#!/usr/bin/env python3
"""spn_break —— SPN 积分攻击通用执行器(spn_probe 判 integral 后的下一条命令)。

两段式工作流:
  彩排(--chall):自选随机密钥,用题目自己的 encrypt 本地生成 Λ-set
    密文,跑完整攻击链(逐块猜末轮密钥片 → 统计 XOR 和=0 命中 →
    argmax + 歧义回搜 → 逆密钥编排)并验证恢复 == 自选密钥。
    彩排通过 = 攻击参数(结构集/命中分布)对该题已验证,实弹只需把
    "采集密文"换成真服务器交互(菜单协议用 netclient 现场适配),
    统计部分用库函数原样重放。
  selftest:合成 SPN 全链路,**不依赖任何题目数据**。

假设末轮结构:ct = sbox(x_last) ⊕ k_last(与 spn_probe 的
integral_probe 同款;不符时先看 probe 报告确认末轮形态)。

库用法(实弹):
    from spn_break import gen_structures, attack_hits, key_schedule_invert
    from challload import load_chall, make_instance, detect_schedule_c
    # cts = [[...], ...]  ← 自备采集(netclient),与 gen_structures 对齐
    # hits = attack_hits(cts, sbox, nbox, bs); 逐块 argmax 得 k_last
"""
import argparse
import itertools
import random
import secrets
import sys
import tempfile
import time

try:
    import numpy as np
except ImportError:
    np = None

from challload import (load_chall, make_instance, make_sinv,
                       detect_schedule_c, synthetic_chall)


def gen_structures(nbox, bs, bases=1, doubles=None, rng=None):
    """Λ-set 列表:[(label, [plaintext...])]。

    单盒全活跃 ×nbox(每盒 bases 个随机基变体——保证平衡的块恒命中,
    收齐自由变量的块每次换基独立重采样,分离度随 bases 线性增长)
    + 双盒补覆盖(doubles,各 max(1, bases//2) 个基)。
    实弹注意:结构数 = 服务器查询预算,按 quota 调 bases。
    """
    if doubles is None:
        doubles = [(0, nbox // 2), (nbox // 4, (3 * nbox) // 4)]
    rng = rng or random.Random()
    block_bits = bs * nbox
    structs = []
    for b in range(nbox):
        hole = ((1 << bs) - 1) << (bs * b)
        for t in range(bases):
            base = 0 if t == 0 else rng.getrandbits(block_bits) & ~hole
            pts = [base | (v << (bs * b)) for v in range(1 << bs)]
            structs.append(("s%d.%d" % (b, t), pts))
    for b1, b2 in doubles:
        hole = ((((1 << bs) - 1) << (bs * b1))
                | (((1 << bs) - 1) << (bs * b2)))
        for t in range(max(1, bases // 2)):
            base = 0 if t == 0 else rng.getrandbits(block_bits) & ~hole
            pts = [base | (v1 << (bs * b1)) | (v2 << (bs * b2))
                   for v1 in range(1 << bs) for v2 in range(1 << bs)]
            structs.append(("d%d_%d.%d" % (b1, b2, t), pts))
    return structs


def attack_hits(ct_lists, sbox, nbox, bs):
    """积分统计:对每块每密钥片猜 k,数 XOR-sum of SINV(ct⊕k)==0 的结构数。

    ct_lists: 与 gen_structures 顺序对齐的密文列表的列表。
    返回 hits[nbox][2^bs]。
    """
    sinv = make_sinv(sbox)
    mask = (1 << bs) - 1
    hits = [[0] * (1 << bs) for _ in range(nbox)]
    for cts in ct_lists:
        for i in range(nbox):
            sh = bs * i
            blks = [(c >> sh) & mask for c in cts]
            if np is not None and len(blks) >= 256:
                arr = np.array(blks, dtype=np.int64)
                tbl = np.array(sinv, dtype=np.int64)
                ks = np.arange(1 << bs, dtype=np.int64)
                M = tbl[(arr[:, None] ^ ks[None, :])]
                sums = np.bitwise_xor.reduce(M, axis=0)
                row = (sums == 0).astype(int).tolist()
            else:
                row = [0] * (1 << bs)
                for k in range(1 << bs):
                    a = 0
                    for b in blks:
                        a ^= sinv[b ^ k]
                    if a == 0:
                        row[k] = 1
            hits[i] = [h + r for h, r in zip(hits[i], row)]
    return hits


def key_schedule_invert(k_last, sbox, c, block, times):
    """k_{r+1}=S(rotl(k_r,c)) 族的逆:从 k_last 逆推 times 层。"""
    sinv = make_sinv(sbox)
    bs = (len(sbox) - 1).bit_length()
    nbox = block // bs
    k = k_last
    for _ in range(times):
        v = 0
        for i in range(nbox):
            v |= sinv[(k >> (bs * i)) & ((1 << bs) - 1)] << (bs * i)
        k = ((v << (block - c)) | (v >> c)) & ((1 << block) - 1)
    return k


def drill(chall_path, rounds=None, class_name=None, verbose=True):
    """本地彩排:自选密钥全链路攻击。返回 (recovered_k0|None, own_key, klast)。"""
    mod, cls, sbox, pbox = load_chall(chall_path, class_name)
    bs = (len(sbox) - 1).bit_length()
    nbox = len(pbox) // bs
    block = len(pbox)
    key = secrets.randbits(block)
    spn = make_instance(cls, sbox, pbox, key, rounds or 5)
    R = spn.rounds
    c = detect_schedule_c(spn, bs, block)
    if verbose:
        print("[drill] block=%d bs=%d nbox=%d rounds=%d 自选密钥=%#x"
              % (block, bs, nbox, R, key))
        print("[drill] 密钥编排: %s"
              % ("识别 c=%d(可逆推主密钥)" % c if c
                 else "未识别——只恢复 k_last,主密钥需手工逆推"))
    structs = gen_structures(nbox, bs, bases=4)
    t0 = time.time()
    ct_lists, vps, vcs = [], [], []
    for label, pts in structs:
        cts = [spn.encrypt(p) for p in pts]
        ct_lists.append(cts)
        vps += [pts[0], pts[len(pts) // 2]]
        vcs += [cts[0], cts[len(cts) // 2]]
    if verbose:
        print("[drill] 本地采集 %d 结构共 %d 密文 [%.1fs]"
              % (len(structs), sum(len(x) for x in ct_lists), time.time() - t0))
    hits = attack_hits(ct_lists, sbox, nbox, bs)

    klast = 0
    alternates = {}
    for i in range(nbox):
        o = sorted(range(1 << bs), key=lambda k: -hits[i][k])
        klast |= o[0] << (bs * i)
        alternates[i] = o[:4]
        if verbose:
            print("  block %2d top: %s"
                  % (i, [(k, hits[i][k]) for k in o[:4]]))

    def try_klast(kl):
        if c is None:
            return None
        k0 = key_schedule_invert(kl, sbox, c, block, len(spn.round_keys) - 1)
        inst = make_instance(cls, sbox, pbox, k0, R)
        if all(inst.encrypt(p) == ct for p, ct in zip(vps, vcs)):
            return k0
        return None

    got = try_klast(klast)
    if got is None and c is not None:
        amb = [i for i in range(nbox)
               if hits[i][alternates[i][0]] == hits[i][alternates[i][1]]]
        if len(amb) > 8:
            if verbose:
                print("[drill] 歧义块过多(%d),截前 8 个回搜" % len(amb))
            amb = amb[:8]
        if verbose and amb:
            print("[drill] %d 个歧义块 %s,候选组合回搜" % (len(amb), amb))
        for r in range(1, 5):
            if got is not None:
                break
            for combo in itertools.combinations(amb, r):
                for choice in itertools.product((1, 2, 3), repeat=r):
                    cand = klast
                    for b, ci in zip(combo, choice):
                        cand ^= (alternates[b][0] ^ alternates[b][ci]) << (bs * b)
                    got = try_klast(cand)
                    if got is not None:
                        break
                if got is not None:
                    break
    if verbose:
        if got is not None:
            print("[drill] ✓ 恢复主密钥 k0 = %#x (验证通过)" % got)
        elif c is not None:
            print("[drill] ✗ 未能恢复(歧义回搜索尽)")
        else:
            print("[drill] ◐ k_last = %#x(编排未识别,主密钥手工逆推)" % klast)
    return got, key, klast


def selftest():
    td = tempfile.mkdtemp(prefix="spnbreak_")
    path = synthetic_chall(td)
    got, key, klast = drill(path)
    assert got is not None and got == key, ("恢复失败", got, key)
    print("spn_break selftest PASS(合成 SPN 5 轮:积分攻击全链路恢复自选密钥)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--chall", help="题目 chall.py 路径(本地彩排)")
    ap.add_argument("--rounds", type=int, default=None)
    ap.add_argument("--class", dest="cls", default=None)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        selftest()
    elif a.chall:
        drill(a.chall, a.rounds, a.cls)
    else:
        print(__doc__)
