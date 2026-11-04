#!/usr/bin/env python3
"""integral.py — 积分/平方攻击：末轮子密钥逐块恢复

适用形态：随机 S 盒 + 位置换 P 的 SPN（例：6-bit 盒 × 16 块 = 96-bit 分组、5 轮），
可加密任意明文，最后要提交主密钥（800 分档）。
失败原因很典型：看到 96-bit 密钥就默认"要爆"，没有先问"**积分特性在第几轮成立、
需要多少结构**"。参考路线是一句话：把搜索空间从 2^96 压到 16 个 6-bit 子密钥。

## 模型

5 轮 SPN：AK0 → [S · P · AK]×4 → S → AK5。把某个 6-bit 块遍历 0..63、其余固定，
得到 64 个明文的**结构**。4 轮后每个块都是平衡的（异或和为 0）。于是：猜测末轮
子密钥该块的 6 bit，算 inv_sbox(c_block ^ g)，若 g 正确则结构内异或和为 0。

- 正确 g：命中率实测 80–92%（随机 S 盒下会浮动）
- 错误 g：命中率 18–32%（结构间共享固定块，错误猜测也能蹭到部分平衡）
- 判据要用**比例 + 分离度 ≥2.5×**，不要写死"≥13 命中"这类绝对阈值（会抖成假失败）
- 总代价：32 结构 × 64 = **2048 block**（16 结构=1024 也常够，但判据更抖）

拿到 rk5 后**必须逆密钥编排**（`k_i = rot_right(S⁻¹(k_{i+1}), bs+1)`），这才是
"最后一块拼图"：末轮子密钥不等于主密钥。

用法:
  integral.py --selftest          # 内置等价靶：随机 S 盒 + 随机主密钥，端到端恢复
  integral.py keysched --sbox 0,1,... --rounds 5      # 只验证密钥编排可逆
退出码: 0 攻击成功且用恢复的关键字重加密完全一致 / 1 失败
"""
from __future__ import annotations

import argparse
import os
import sys


# --------------------------------------------------------------- SPN 小工具
def gen_pbox(s: int, n: int) -> list[int]:
    return [(s * i + j) % (n * s) for j in range(s) for i in range(n)]


def sub(inp: int, box: list[int], bs: int, nb: int) -> int:
    out = 0
    for i in range(nb):
        out |= box[(inp >> (i * bs)) & ((1 << bs) - 1)] << (bs * i)
    return out


def rot_left(v: int, sh: int, mod: int) -> int:
    sh %= mod
    return (v << sh | v >> (mod - sh)) & ((1 << mod) - 1)


def rot_right(v: int, sh: int, mod: int) -> int:
    return rot_left(v, -sh, mod)


def expand_key(key: int, sbox: list[int], bs: int, nb: int, rounds: int) -> list[int]:
    keys = [key & ((1 << (bs * nb)) - 1)]
    for _ in range(rounds):
        keys.append(sub(rot_left(keys[-1], bs + 1, bs * nb), sbox, bs, nb))
    return keys


def reverse_key(rk: int, inv_sbox: list[int], bs: int, nb: int, rounds: int) -> int:
    """由末轮子密钥反推主密钥：k_i = rot_right(S⁻¹(k_{i+1}), bs+1)。"""
    k = rk
    for _ in range(rounds):
        k = rot_right(sub(k, inv_sbox, bs, nb), bs + 1, bs * nb)
    return k


class RefSPN:
    """内置等价靶：与目标同形的 SPN（AK → [S·P·AK]×(r-1) → S → AK）。

    这样 selftest 不依赖任何外部题目文件；实战时把 `attack()` 的 encrypt_many
    换成远程 socket 包装即可（接口只有一个 callable）。
    """

    def __init__(self, sbox: list[int], pbox: list[int], key: int, rounds: int,
                 bs: int = 6, nb: int = 16):
        self.sbox, self.pbox = sbox, pbox
        self.sin, self.pin = [sbox.index(i) for i in range(len(sbox))], \
            [pbox.index(i) for i in range(len(pbox))]
        self.bs, self.nb, self.rounds = bs, nb, rounds
        self.round_keys = expand_key(key, sbox, bs, nb, rounds)

    def perm(self, inp: int) -> int:
        out = 0
        n = self.bs * self.nb
        for i, v in enumerate(self.pbox):
            out |= (inp >> (n - 1 - i) & 1) << (n - 1 - v)
        return out

    def encrypt(self, pt: int) -> int:
        ct = pt ^ self.round_keys[0]
        for rk in self.round_keys[1:-1]:
            ct = self.perm(sub(ct, self.sbox, self.bs, self.nb))
            ct ^= rk
        ct = sub(ct, self.sbox, self.bs, self.nb)
        return ct ^ self.round_keys[-1]


def gen_sbox_balanced(bs: int, seed_rng) -> list[int]:
    """随机双射 S 盒（任意双射都满足积分攻击所需的平衡性前提）。"""
    perm = list(range(1 << bs))
    seed_rng.shuffle(perm)
    return perm


# ------------------------------------------------------------------ 结构构造
def make_structures(nb: int, bs: int, active: int | None = None,
                    n_struct: int | None = None, seed: int = 0) -> list[list[int]]:
    """每个结构：active 块遍历 0..2^bs-1，其余块固定（随机固定值）。"""
    import random
    rng = random.Random(seed)
    active = active if active is not None else nb
    n_struct = n_struct if n_struct is not None else 2 * nb   # 32 结构 → 判据更稳
    out = []
    for s in range(n_struct):
        base = rng.getrandbits(bs * nb)
        pos = s % nb if active == nb else active
        mask = ((1 << bs) - 1) << (pos * bs)
        base &= ~mask
        out.append([base | (v << (pos * bs)) for v in range(1 << bs)])
    return out


# ------------------------------------------------------------------ 攻击本体
def probe(sbox: list[int], pbox: list[int], bs: int = 6, nb: int = 16,
          rounds: int = 5, n_struct: int = 16, n_blocks: int = 4,
          seed: int = 0) -> dict:
    """**开打前**判断本形态是否落在积分攻击的适用域内。

    用一个**模拟密钥**（平衡性质与密钥无关）跑小规模实验：对前 n_blocks 个块，
    比较"正确猜测"与"最强错误猜测"的结构命中数，据比例分三档：

      usable      正确 60–95%、错误 ≤45%  → 可按末轮密钥攻击
      ambiguous   正确≈错误≈100%          → 结构内每块取遍全部值，任何猜测都得 0
                                            （轮数偏少，需联合猜测末两轮或换区分器）
      no-property 正确很少                → 第 rounds-1 轮平衡性质不成立（轮数偏多）

    域外必须拒答：静默返回一个错密钥比失败更糟。
    """
    import random as _random
    rng = _random.Random(seed)
    spn = RefSPN(sbox, pbox, rng.getrandbits(bs * nb), rounds, bs, nb)
    inv = [sbox.index(i) for i in range(len(sbox))]
    mask = (1 << bs) - 1
    structs = make_structures(nb, bs, n_struct=n_struct, seed=seed)
    cts = [[spn.encrypt(p) for p in ab] for ab in structs]

    def hits(b: int, g: int) -> int:
        cnt = 0
        for ab in cts:
            acc = 0
            for c in ab:
                acc ^= inv[((c >> (b * bs)) & mask) ^ g]
            cnt += (acc == 0)
        return cnt

    corr = wrong = 0
    for b in range(min(n_blocks, nb)):
        truth = (spn.round_keys[-1] >> (b * bs)) & mask
        corr += hits(b, truth)
        wrong += max(hits(b, g) for g in range(1 << bs) if g != truth)
    c_rate = corr / (n_struct * min(n_blocks, nb))
    w_rate = wrong / (n_struct * min(n_blocks, nb))

    if c_rate >= 0.95 and w_rate >= 0.9:
        regime = "ambiguous"
    elif c_rate >= 0.6 and w_rate <= 0.45 and c_rate >= 2 * w_rate:
        regime = "usable"
    else:
        regime = "no-property"
    return {"regime": regime, "correct_rate": round(c_rate, 3),
            "wrong_rate": round(w_rate, 3), "n_struct": n_struct,
            "spak_rounds": rounds - 1,
            "why": {"usable": "平衡性质成立，且与错误猜测可分（正确≥60%、错误≤45%）",
                    "ambiguous": "结构内每块取遍全部值 → 任何猜测都得 0（轮数偏少）",
                    "no-property": "第 rounds-1 轮平衡性质不成立（轮数偏多，需更深结构）"}[regime]}


def attack(encrypt_many, sbox: list[int], nb: int = 16, bs: int = 6,
           rounds: int = 5, structures: list [list[int]] | None = None,
           verbose: bool = False, pbox: list[int] | None = None,
           domain_check: bool = True) -> dict:
    """encrypt_many(list[int]) -> list[int]：本地直接调 SPN，远程走 socket 包装。"""
    inv = [sbox.index(i) for i in range(len(sbox))]
    if domain_check:
        pr = probe(sbox, pbox if pbox is not None else gen_pbox(bs, nb),
                   bs, nb, rounds)
        if pr["regime"] != "usable":
            return {"ok": False, "regime": pr["regime"], "why": pr["why"],
                    "probe": pr, "master": None, "rk5": None, "scores": [],
                    "blocks_used": 0}
    structs = structures if structures is not None else make_structures(nb, bs)
    blocks_used = sum(len(s) for s in structs)

    cts = [encrypt_many(s) for s in structs]
    mask = (1 << bs) - 1
    rk_blocks = [0] * nb
    scores = []
    for b in range(nb):
        best, best_cnt, dist = None, -1, {}
        for g in range(1 << bs):
            cnt = 0
            for st_cts in cts:
                acc = 0
                for c in st_cts:
                    acc ^= inv[((c >> (b * bs)) & mask) ^ g]
                if acc == 0:
                    cnt += 1
            dist[g] = cnt
            if cnt > best_cnt:
                best, best_cnt = g, cnt
        rk_blocks[b] = best
        wrong = max((c for g, c in dist.items() if g != best), default=0)
        scores.append((best, best_cnt, len(structs), wrong))
        if verbose:
            top = sorted(dist.items(), key=lambda kv: -kv[1])[:3]
            print(f"    block {b:2}: rk={best:2} 命中 {best_cnt}/{len(structs)}  top3={top}")
    rk5 = 0
    for b in range(nb):
        rk5 |= rk_blocks[b] << (b * bs)
    master = reverse_key(rk5, inv, bs, nb, rounds)
    return {"ok": True, "regime": "usable", "rk5": rk5, "master": master,
            "scores": scores, "blocks_used": blocks_used}


# ------------------------------------------------------------------ selftest
def selftest() -> int:
    import random
    fails = 0

    def check(name, cond, extra=""):
        nonlocal fails
        print(("  PASS " if cond else "  FAIL ") + name + (f"  {extra}" if extra else ""))
        if not cond:
            fails += 1

    # 1) 密钥编排可逆（纯公式，不依赖 chall.py）
    import random
    rng = random.Random(20261103)
    sbox = list(range(64))
    rng.shuffle(sbox)
    inv = [sbox.index(i) for i in range(64)]
    k0 = rng.getrandbits(96)
    ks = expand_key(k0, sbox, 6, 16, 5)
    check("密钥编排 5 轮后可逆回主密钥",
          reverse_key(ks[-1], inv, 6, 16, 5) == k0, hex(k0)[:12])

    # 2) 端到端：内置等价靶（随机双射 S 盒 + 随机 96-bit 主密钥，5 轮）
    bs, nb, rounds = 6, 16, 5
    pbox = gen_pbox(bs, nb)
    sb = gen_sbox_balanced(bs, rng)
    key = rng.getrandbits(bs * nb)
    spn = RefSPN(sb, pbox, key, rounds, bs, nb)

    structs = make_structures(nb, bs, seed=7)          # 32 结构 × 64 = 2048 block
    res = attack(lambda pts: [spn.encrypt(p) for p in pts], sb, nb, bs, rounds, structs,
                 pbox=pbox)
    check("端到端：恢复主密钥 == 真密钥", res["master"] == key,
          f"{res['master']:#x} vs {key:#x}")
    spn2 = RefSPN(sb, pbox, res["master"], rounds, bs, nb)
    ok_rt = all(spn2.encrypt(p) == spn.encrypt(p)
                for p in [rng.getrandbits(bs * nb) for _ in range(20)])
    check("恢复的密钥重加密 20 组完全一致", ok_rt)
    hits = [(h, w) for _, h, _, w in res["scores"]]
    margins = [h - w for h, w in hits]
    n_s = len(structs)
    mean_c = sum(h for h, _ in hits) / len(hits)
    mean_w = sum(w for _, w in hits) / len(hits)
    check("每个块：正确猜测都压过最强错误猜测", min(margins) > 0, f"min margin={min(margins)}")
    check(f"平均命中率 正确 {mean_c/n_s:.0%} vs 错误 {mean_w/n_s:.0%}（≥2.5x 分离）",
          mean_c >= 0.6 * n_s and mean_c >= 2.5 * max(mean_w, 0.1),
          f"{mean_c:.1f}/{mean_w:.1f} of {n_s}")
    check("配额只用 <6%（2048/50000）", res["blocks_used"] * 100 // 50000 < 6,
          f"{res['blocks_used']} blocks")

    # 3) 换一组随机 S 盒/密钥再打一次：防止"只对某个实例有效"
    rng2 = random.Random(99)
    sb2 = gen_sbox_balanced(bs, rng2)
    key2 = rng2.getrandbits(bs * nb)
    spn3 = RefSPN(sb2, pbox, key2, rounds, bs, nb)
    res3 = attack(lambda pts: [spn3.encrypt(p) for p in pts], sb2, nb, bs, rounds,
                  make_structures(nb, bs, seed=13), pbox=pbox)
    check("第二个独立实例也恢复成功", res3["master"] == key2, hex(key2)[:12])

    # 4) 负向对照：只给 1 个结构（64 block）时必须恢复不出来
    thin = make_structures(nb, bs, n_struct=1, seed=11)
    res_thin = attack(lambda pts: [spn.encrypt(p) for p in pts], sb, nb, bs, rounds, thin,
                      pbox=pbox, domain_check=False)
    check("1 个结构不足以恢复密钥（负向对照）", res_thin["master"] != key,
          "错 = 预期；说明结构数带来判据分离")

    # 5) 域外必须拒答（而不是静默返回错密钥）
    for bad_rounds, want in ((4, "ambiguous"), (6, "no-property")):
        pr = probe(sb, pbox, bs, nb, bad_rounds)
        check(f"{bad_rounds} 轮 → 判定 {want}", pr["regime"] == want,
              f"{pr['regime']} 正确率{pr['correct_rate']:.2f}/错误率{pr['wrong_rate']:.2f}")
        spn_b = RefSPN(sb, pbox, key, bad_rounds, bs, nb)
        rb = attack(lambda pts: [spn_b.encrypt(p) for p in pts], sb, nb, bs, bad_rounds,
                    pbox=pbox)
        check(f"{bad_rounds} 轮攻击被拒（不返回假密钥）",
              (not rb.get("ok")) and rb.get("master") is None, str(rb.get("why"))[:24])

    print("[selftest] 全绿" if fails == 0 else f"[selftest] {fails} 项失败")
    return 0 if fails == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="SPN 积分攻击")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    k = sub.add_parser("keysched")
    k.add_argument("--sbox", required=True, help="逗号分隔的 S 盒")
    k.add_argument("--rounds", type=int, default=5)
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.cmd == "keysched":
        sb = [int(x) for x in a.sbox.split(",")]
        bs = len(sb).bit_length() - 1
        nb = 96 // bs
        inv = [sb.index(i) for i in range(len(sb))]
        import random
        k0 = random.getrandbits(bs * nb)
        rk = expand_key(k0, sb, bs, nb, a.rounds)[-1]
        print(f"  主密钥 {k0:#x} → 末轮 {rk:#x} → 还原 {reverse_key(rk, inv, bs, nb, a.rounds):#x}")
        return 0
    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
