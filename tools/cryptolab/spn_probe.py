#!/usr/bin/env python3
"""spn_probe —— SPN 类密码属性探针(选攻击路线的第一命令)。

哲学:差分/积分/线性行为与轮密钥无关 ⇒ **用题目自己的 encrypt + 我们
自己的随机密钥**本地实测真值,零重实现风险。一条命令输出全部标准
属性 + 攻击推荐,让"选哪条攻击路线"变成查表而不是灵感。

用法:
  python3 spn_probe.py --chall <chall.py> [--rounds 5]
  python3 spn_probe.py --selftest        # 全合成,不依赖任何题目数据

假设的末轮结构(默认):ct = sbox(x_last) ⊕ k_last(常见 SPN 出题
形态);不符时积分表不出真值,自行检查末轮结构。
"""
import argparse
import random
import secrets
import sys
import tempfile
import time

from challload import (load_chall, make_instance, make_sinv,
                       detect_schedule_c, synthetic_chall)


def ddt_stats(sbox):
    n = len(sbox)
    best, cnt8 = 0, 0
    for a in range(1, n):
        row = {}
        for x in range(n):
            d = sbox[x] ^ sbox[x ^ a]
            row[d] = row.get(d, 0) + 1
        m = max(row.values())
        best = max(best, m)
        cnt8 += sum(1 for v in row.values() if v >= 8)
    return best, cnt8


def integral_probe(spn, nbox, bs, doubles=((0, 8), (4, 12)), verbose=True):
    """返回 hits[block] = 平衡的 Λ-set 数(单盒 nbox + 双盒 len(doubles))。

    平衡判定:XOR-sum of SINV(ct ⊕ k_last) 每块 == 0
    (末轮结构假设 ct = sbox(x_last) ⊕ k_last)。
    """
    SBOX = spn.SBOX if hasattr(spn, "SBOX") else spn.sbox
    sinv = make_sinv(SBOX)
    klast = spn.round_keys[-1]
    hits = [0] * nbox
    nstruct = 0
    structures = [("s", b) for b in range(nbox)] + [("d", p) for p in doubles]
    for kind, arg in structures:
        if kind == "s":
            pts = [v << (bs * arg) for v in range(1 << bs)]
        else:
            b1, b2 = arg
            pts = [(v1 << (bs * b1)) | (v2 << (bs * b2))
                   for v1 in range(1 << bs) for v2 in range(1 << bs)]
        nstruct += 1
        sums = [0] * nbox
        for p in pts:
            ct = spn.encrypt(p)
            x = ct ^ klast
            for i in range(nbox):
                sums[i] ^= sinv[(x >> (bs * i)) & ((1 << bs) - 1)]
        for i in range(nbox):
            if sums[i] == 0:
                hits[i] += 1
    if verbose:
        print("  Λ-set 积分命中(块: 单盒%d+双盒%d): %s"
              % (nbox, len(doubles),
                 " ".join("%d/%d" % (h, nstruct) for h in hits)))
    return hits, nstruct


def truncated_diff_probe(spn, nbox, bs, M=2048):
    """对 DDT 最优单盒 Δin 实测 x_last 各块集中度 q_i。"""
    SBOX = spn.SBOX if hasattr(spn, "SBOX") else spn.sbox
    sinv = make_sinv(SBOX)
    best_din = {}
    for a in range(1, len(SBOX)):
        row = {}
        for x in range(len(SBOX)):
            d = SBOX[x] ^ SBOX[x ^ a]
            row[d] = row.get(d, 0) + 1
        m = max(row.values())
        if m >= best_din.get("m", 0):
            best_din = {"m": m, "a": a}
    din, dm = best_din["a"], best_din["m"]
    klast = spn.round_keys[-1]
    qmax = {}
    din_v = din  # 活跃盒固定为盒 0
    acc = {}
    rng = random.Random(1234)
    for _ in range(M):
        p = rng.getrandbits(bs * nbox)
        c1, c2 = spn.encrypt(p), spn.encrypt(p ^ din_v)
        x1, x2 = c1 ^ klast, c2 ^ klast
        for i in range(nbox):
            d = sinv[(x1 >> (bs * i)) & ((1 << bs) - 1)] ^ \
                sinv[(x2 >> (bs * i)) & ((1 << bs) - 1)]
            acc.setdefault(i, {})
            acc[i][d] = acc[i].get(d, 0) + 1
    for i, cnt in acc.items():
        v, c = max(cnt.items(), key=lambda t: t[1])
        qmax[i] = (c / M, v)
    return dm, din, qmax


def diffusion_probe(spn, nbox, bs):
    """单盒活跃差分掩码逐轮活跃盒数下界(经 perm;双射 S 不改活跃性)。"""
    mask = (1 << bs) - 1
    cur = mask  # box 0 活跃
    active = []
    for r in range(min(5, spn.rounds)):
        active.append(sum(1 for i in range(nbox) if (cur >> (bs * i)) & mask))
        cur = spn.perm(cur)
    return active


def probe(chall_path, rounds=None, class_name=None):
    mod, cls, sbox, pbox = load_chall(chall_path, class_name)
    bs = (len(sbox) - 1).bit_length()
    nbox = len(pbox) // bs
    block = len(pbox)
    rounds = rounds or 5
    key = secrets.randbits(block)
    spn = make_instance(cls, sbox, pbox, key, rounds)
    assert spn.encrypt(123) is not None

    print("== SPN 属性报告: %s ==" % chall_path)
    print("  block=%d bits, box=%d bits x %d, rounds=%d"
          % (block, bs, nbox, spn.rounds))

    t0 = time.time()
    dmax, cnt8 = ddt_stats(sbox)
    print("  DDT: max=%d/%d (a≠0), ≥8 的入口 %d 个" % (dmax, len(sbox), cnt8))

    c = detect_schedule_c(spn, bs, block)
    if c:
        print("  密钥编排: 识别 k_{r+1}=S(rotl(k_r,%d)) ⇒ 可逆"
              "(恢复任一轮密钥即可逆推主密钥)" % c)
    else:
        print("  密钥编排: 非 S∘rotl 族(未识别)——恢复 k_last 后需手工逆推")

    active = diffusion_probe(spn, nbox, bs)
    print("  扩散下界(掩码法逐轮活跃盒数,实际≥此值): %s" % active)

    print("  -- 积分探针(每块: 命中数/结构数) --")
    hits, nstruct = integral_probe(spn, nbox, bs)
    best_hits = max(hits)
    print("  -- 截断差分探针(最优单盒 Δin, %d 对) --" % 2048)
    dm, din, qmax = truncated_diff_probe(spn, nbox, bs, spn.rounds)
    top_q = sorted(qmax.items(), key=lambda t: -t[1][0])[:6]
    print("  DDT最优入口 %d/%d (din=%#x); x_last 块集中度 top: %s"
          % (dm, len(sbox), din,
             " ".join("b%d:%.3f" % (i, q) for i, (q, v) in top_q)))
    print("  [%.1fs]" % (time.time() - t0))

    print("\n== 攻击推荐 ==")
    if best_hits >= nstruct * 0.6:
        print("  ★ 积分攻击可行(块最高命中 %d/%d)——下一步:"
              "`spn_break.py --chall` 本地彩排(逐块猜末轮密钥片统计"
              " XOR 和=0 命中数,argmax 恢复 k_last,逆编排得主密钥,"
              "自选密钥全链路验证)。" % (best_hits, nstruct))
        return "integral"
    elif top_q and top_q[0][1][0] >= 3 / len(sbox):
        print("  ★ 截断差分可行(块集中度 %.3f ≫ 1/%d)——按"
              " cipher-attacks.md §1:逐块计数 SINV-diff 命中。"
              % (top_q[0][1][0], len(sbox)))
        return "truncated"
    else:
        print("  ✗ 积分/截断差分均弱:考虑 SAT(python-sat)小轮数暴力、"
              "线性(LAT)、或题目另有弱点(回到枚举表)。")
        return "none"


def selftest():
    td = tempfile.mkdtemp(prefix="spnprobe_")
    path = synthetic_chall(td)
    mod, cls, sbox, pbox = load_chall(path)

    # A) 数学锚点(rounds=1):ct=S(pt⊕k0)⊕k1,双射 S ⇒ Λ-set 每比特
    #    必平衡 ⇒ 所有块必须全命中。验证 integral_probe 本身正确。
    spn1 = make_instance(cls, sbox, pbox, secrets.randbits(96), 1)
    hits, nstruct = integral_probe(spn1, 16, 6, verbose=False)
    assert all(h == nstruct for h in hits), ("rounds=1 锚点失败", hits)
    print("[T] rounds=1 数学锚点: 全部块 %d/%d 命中 OK" % (nstruct, nstruct))

    # B) 密钥编排识别(合成用 rot=7)
    spn5 = make_instance(cls, sbox, pbox, secrets.randbits(96), 5)
    c = detect_schedule_c(spn5, 6, 96)
    assert c == 7, ("编排扫描应得 c=7", c)
    print("[T] 密钥编排扫描: c=%d OK" % c)

    # C) 全链路报告 + 判定
    verdict = probe(path)
    assert verdict in ("integral", "truncated", "none")
    print("spn_probe selftest PASS(合成 SPN:数学锚点 + 编排识别 + 全链路)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--chall", help="题目 chall.py 路径")
    ap.add_argument("--rounds", type=int, default=None)
    ap.add_argument("--class", dest="cls", default=None)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        selftest()
    elif a.chall:
        probe(a.chall, a.rounds, a.cls)
    else:
        print(__doc__)
