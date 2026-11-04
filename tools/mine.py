#!/usr/bin/env python3
"""mine.py —— 判别器挖掘 + 密钥恢复合成（通用 SPN 族）

设计要点（来自复盘教训：定性直觉否证过整族攻击）：
  · **不推断、只实测**：对 (活跃块 pos, 结构大小 2^k, 深度 depth) 穷举仿真，
    直接量出"正确猜测命中率 pr / 错误猜测命中率 pw"这一对可分离度量。
  · **必须测判别力，而不只是平衡性**：把 S 盒/移位/逆 S 盒看成对状态值集合的重标号
    π_δ(x)=invS(S(x)^δ)，计算 {δ : XOR_{x∈结构} π_δ(x)=0}。若该集合=全部 64 个候选，
    说明判据退化（任何猜测都命中），结构无用 —— 这正是"看扩散满就放弃"的反面陷阱。
  · **按词分配结构**：不同目标块由不同活跃位置提供最佳判别力，必要时多结构合并，
    代价按 Ω(结构数×结构大小) 记账。
  · **样本数解析求解**：N 由两比例检验（α=0.01, power=0.99）反解，超预算走 infeasible。
  · **密钥编排反演**：算子序列逐步求逆 → 主密钥。
  · **自校验**：重加密逐块一致才允许宣告；否则 verify-failed，不许提交。

用法:
  python3 mine.py --selftest
  python3 mine.py plan --rounds 5 --word-bits 6 --n-words 16 --sbox 0,1,2,...
退出码: 0 成功 / 1 失败 / 3 预算内不可行（交回调度器换题）
"""
from __future__ import annotations

import argparse
import itertools
import math
import random
import sys

try:                      # 有 numpy 时快 10 倍，没有也能跑
    import numpy as np
except Exception:         # pragma: no cover
    np = None


# ----------------------------------------------------------------- 位/块工具
def gen_pbox(s: int, n: int) -> list[int]:
    """转置式 P 盒：out_bit[i] = in_bit[perm[i]]"""
    return [(s * i + j) % (n * s) for j in range(s) for i in range(n)]


def words_to_bits(words, wb):
    bits = []
    for w in words:
        bits.extend((w >> (wb - 1 - i)) & 1 for i in range(wb))
    return bits


def bits_to_words(bits, wb):
    out = []
    for i in range(0, len(bits), wb):
        v = 0
        for b in bits[i:i + wb]:
            v = (v << 1) | b
        out.append(v)
    return out


# --------------------------------------------------------------------- 密钥编排
class KeySchedule:
    """算子序列：sbox / bitperm / xorconst；正向逐步，反向逐步求逆。"""

    def __init__(self, ops, sbox, wb, nw):
        self.ops, self.sbox, self.wb, self.nw = ops, sbox, wb, nw
        inv = [0] * len(sbox)
        for i, v in enumerate(sbox):
            inv[v] = i
        self.inv_sbox = inv

    def _perm(self, words, perm):
        bits = words_to_bits(words, self.wb)
        return bits_to_words([bits[p] for p in perm], self.wb)

    def forward(self, key):
        k = list(key)
        for op in self.ops:
            if op[0] == "sbox":
                k = [self.sbox[w] for w in k]
            elif op[0] == "bitperm":
                k = self._perm(k, op[1])
            elif op[0] == "xorconst":
                k = [a ^ b for a, b in zip(k, op[1])]
            else:
                raise ValueError(f"未知编排算子 {op[0]}")
        return k

    def invert(self, key):
        k = list(key)
        for op in reversed(self.ops):
            if op[0] == "sbox":
                k = [self.inv_sbox[w] for w in k]
            elif op[0] == "bitperm":
                perm = op[1]
                invp = [0] * len(perm)
                for i, p in enumerate(perm):
                    invp[p] = i
                k = self._perm(k, invp)
            elif op[0] == "xorconst":
                k = [a ^ b for a, b in zip(k, op[1])]
            else:
                raise ValueError(f"未知编排算子 {op[0]}")
        return k


# ------------------------------------------------------------------------ 模型
class SPN:
    """state = pt ^ k0 ; 每轮 S → (P，末轮除外) → ^k_r"""

    def __init__(self, sbox, pbox, rounds, wb, nw, sched):
        self.sbox, self.pbox, self.rounds = sbox, pbox, rounds
        self.wb, self.nw, self.sched = wb, nw, sched

    def round_keys(self, master):
        ks = [list(master)]
        for _ in range(self.rounds):
            ks.append(self.sched.forward(ks[-1]))
        return ks

    def enc_words(self, pt, rk):
        st = [a ^ b for a, b in zip(pt, rk[0])]
        for r in range(1, self.rounds + 1):
            st = [self.sbox[w] for w in st]
            if r < self.rounds:
                bits = words_to_bits(st, self.wb)
                st = bits_to_words([bits[p] for p in self.pbox], self.wb)
            st = [a ^ b for a, b in zip(st, rk[r])]
        return st

    def states_upto(self, pt, rk, depth):
        """返回第 depth 轮末状态（含该轮 AddRoundKey）"""
        st = [a ^ b for a, b in zip(pt, rk[0])]
        for r in range(1, depth + 1):
            st = [self.sbox[w] for w in st]
            if r < self.rounds:
                bits = words_to_bits(st, self.wb)
                st = bits_to_words([bits[p] for p in self.pbox], self.wb)
            st = [a ^ b for a, b in zip(st, rk[r])]
        return st


class LocalOracle:
    """把模型包成预言机（真实场景换成网络客户端；接口一致即可）"""

    def __init__(self, model, master):
        self.model, self.rk = model, model.round_keys(master)
        self.blocks = self.calls = 0

    def encrypt(self, pts):
        self.blocks += len(pts)
        self.calls += 1
        return [self.model.enc_words(p, self.rk) for p in pts]

    def cost(self):
        return {"blocks": self.blocks, "calls": self.calls}


# ------------------------------------------------------------ 判别力实测（核心）
def _xor_of(mapping, vals):
    t = 0
    for v in vals:
        t ^= mapping[v]
    return t


def eval_config(model, pos, k, depth, seeds=2, rng=None):
    """对 (活跃块 pos, 结构大小 2^k, 深度 depth) 实测每个目标词的 (pr, pw)

    pr = 正确猜测下"结构异或和=0"的比例
    pw = 错误猜测下同样命中的比例（判别力的反面）
    返回 (pr[word], pw[word])
    """
    rng = rng or random.Random(5)
    nw, wb, sb = model.nw, model.wb, model.sbox
    inv = [0] * len(sb)
    for i, v in enumerate(sb):
        inv[v] = i
    pr = [0.0] * nw
    pw = [0.0] * nw
    size = 1 << k
    for _ in range(seeds):
        master = [rng.randrange(1 << wb) for _ in range(nw)]
        rk = model.round_keys(master)
        base = [rng.randrange(1 << wb) for _ in range(nw)]
        states = []
        for v in range(size):
            p = list(base)
            p[pos] = v
            states.append(model.states_upto(p, rk, depth))
        for w in range(nw):
            vals = [s[w] for s in states]
            zeros = 0
            zero_at_true = False
            for delta in range(1 << wb):
                # π_δ(x) = invS(S(x) ^ δ)；攻击时等价于 invS(c ^ g)
                t = _xor_of([inv[sb[x] ^ delta] for x in range(1 << wb)], vals)
                if t == 0:
                    zeros += 1
                    if delta == 0:
                        zero_at_true = True
            pr[w] += 1.0 if zero_at_true else 0.0
            pw[w] += (zeros - (1 if zero_at_true else 0)) / max(1, (1 << wb) - 1)
    return [x / seeds for x in pr], [x / seeds for x in pw]


# ---------------------------------------------------------------- 样本量解析解
def plan_samples(p_right, p_wrong, alpha=0.01, power=0.99, cap=4096):
    if p_right <= p_wrong + 1e-9:
        return None, "无分离度"
    za, zb = _z(1 - alpha), _z(power)
    n = ((za * math.sqrt(p_wrong * (1 - p_wrong)) +
          zb * math.sqrt(p_right * (1 - p_right))) ** 2) / (p_right - p_wrong) ** 2
    n = int(math.ceil(n))
    if n > cap:
        return None, f"需 {n} 结构 > 上限 {cap}"
    return n, p_right - p_wrong


def _z(p):
    a = [-3.969683028665376e+01, 2.209460984245205e+02, -2.759285104469687e+02,
         1.383577518672690e+02, -3.066479806614716e+01, 2.506628277459239e+00]
    b = [-5.447609879822406e+01, 1.615858368580409e+02, -1.556989798598866e+02,
         6.680131188771972e+01, -1.328068155288572e+01]
    c = [-7.784894002430293e-03, -3.223964580411365e-01, -2.400758277161838e+00,
         -2.549732539343734e+00, 4.374664141464968e+00, 2.938163982698783e+00]
    d = [7.784695709041462e-03, 3.224671290700398e-01, 2.445134137142996e+00,
         3.754408661907416e+00]
    plow, phigh = 0.02425, 1 - 0.02425
    if p < plow:
        q = math.sqrt(-2 * math.log(p))
        return (((((c[0]*q+c[1])*q+c[2])*q+c[3])*q+c[4])*q+c[5]) / \
               ((((d[0]*q+d[1])*q+d[2])*q+d[3])*q+1)
    if p > phigh:
        q = math.sqrt(-2 * math.log(1 - p))
        return -(((((c[0]*q+c[1])*q+c[2])*q+c[3])*q+c[4])*q+c[5]) / \
                ((((d[0]*q+d[1])*q+d[2])*q+d[3])*q+1)
    q = p - 0.5
    r = q * q
    return (((((a[0]*r+a[1])*r+a[2])*r+a[3])*r+a[4])*r+a[5])*q / \
           (((((b[0]*r+b[1])*r+b[2])*r+b[3])*r+b[4])*r+1)


# ------------------------------------------------------------------ 计划合成
def build_plan(model, budget_blocks=50000, k_choices=None, seeds=2, verbose=True):
    """扫 (pos, k)；按目标词分配最优活跃位置；返回计划或 infeasible"""
    wb, nw = model.wb, model.nw
    k_choices = k_choices or [wb]           # 首选满值结构；不够再试更小结构
    depth = model.rounds - 1
    best = {}                               # word -> (score, pos, k, pr, pw, N, size)
    for k in k_choices:
        for pos in range(nw):
            pr, pw = eval_config(model, pos, k, depth, seeds=seeds)
            for w in range(nw):
                if pr[w] < 0.85 or pw[w] > 0.10:
                    continue
                n, margin = plan_samples(min(pr[w], 0.995), max(pw[w], 1e-3))
                if n is None:
                    continue
                cost = n * (1 << k)
                sc = (cost, pw[w])
                if w not in best or sc < best[w][0]:
                    best[w] = (sc, pos, k, pr[w], pw[w], n, 1 << k)
    missing = [w for w in range(nw) if w not in best]
    if best and verbose:
        pos_set = sorted({v[1] for v in best.values()})
        print(f"  [plan] 可用词 {len(best)}/{nw}，需活跃位置 {pos_set}，"
              f"预估代价 {sum(v[0][0] for v in best.values())} blocks")
    if missing:
        if verbose:
            print(f"  [plan] 不可恢复词 {missing}（该深度下无判别力）")
        return None
    # 同一 pos 的结构数取该 pos 下各词 N 的最大值（结构可复用）；N 下限 24 防并列
    need = {}
    for w, (sc, pos, k, pr, pw, n, size) in best.items():
        need[pos] = max(need.get(pos, 0), max(n, 24))
    total = 0
    for pos, n in need.items():
        k = next(v[2] for v in best.values() if v[1] == pos)
        total += n * (1 << k)
    if total > budget_blocks:
        if verbose:
            print(f"  [plan] 代价 {total} > 预算 {budget_blocks} → infeasible")
        return None
    return {"depth": depth, "need": need, "assign": {w: (v[1], v[2]) for w, v in best.items()},
            "stats": {w: {"pr": v[3], "pw": v[4], "N": v[5]} for w, v in best.items()},
            "cost": total}


# ---------------------------------------------------------------- 末轮密钥恢复
def recover_last_round(model, oracle, plan, rng=None, verbose=True):
    rng = rng or random.Random(7)
    nw, wb = model.nw, model.wb
    inv = [0] * len(model.sbox)
    for i, v in enumerate(model.sbox):
        inv[v] = i
    hits = {pos: [[0] * (1 << wb) for _ in range(nw)] for pos in plan["need"]}
    for pos, n in plan["need"].items():
        size = 1 << plan["assign"][next(w for w in plan["assign"] if plan["assign"][w][0] == pos)][1]
        for _ in range(n):
            base = [rng.randrange(1 << wb) for _ in range(nw)]
            pts = []
            for v in range(size):
                p = list(base)
                p[pos] = v
                pts.append(p)
            cts = oracle.encrypt(pts)
            for w in range(nw):
                if plan["assign"].get(w, (None,))[0] != pos:
                    continue
                xs = [0] * (1 << wb)
                for c in cts:
                    cw = c[w]
                    for g in range(1 << wb):
                        xs[g] ^= inv[cw ^ g]
                for g in range(1 << wb):
                    if xs[g] == 0:
                        hits[pos][w][g] += 1
    rk, rep = [], []
    for w in range(nw):
        pos, _ = plan["assign"][w]
        h = hits[pos][w]
        order = sorted(range(1 << wb), key=lambda g: -h[g])
        best = order[0]
        others = [h[g] for g in range(1 << wb) if g != best]
        mu = sum(others) / len(others)
        sd = math.sqrt(sum((x - mu) ** 2 for x in others) / max(1, len(others) - 1))
        z = (h[best] - mu) / sd if sd > 1e-9 else 99.0
        rk.append(best)
        rep.append({"word": w, "guess": best, "hits": h[best], "z": round(z, 2)})
    if verbose:
        low = [(r["word"], r["z"]) for r in rep if r["z"] < 3.0]
        print(f"  [recover] 完成 · 低置信块={low}")
    return rk, rep


# --------------------------------------------------- 用验证器消解低置信候选
def master_from_last(model, rk_last):
    """末轮子密钥 → 主密钥：密钥编排共 rounds 步，逐步求逆（一步只退一轮）"""
    k = list(rk_last)
    for _ in range(model.rounds):
        k = model.sched.invert(k)
    return k


def _resolve_with_verifier(model, oracle, plan, rk_last, rep, max_uncertain=6, verbose=True):
    """对 z 分数低的块，枚举 top-2 候选组合，用"重加密一致"判定。

    这是通用的一步：把**可判定的验证器**当裁判，而不是靠统计阈值硬猜。
    """
    rng = random.Random(123)
    probe = [[rng.randrange(1 << model.wb) for _ in range(model.nw)]]
    target = oracle.encrypt(probe)[0]
    def check(k5):
        master = master_from_last(model, k5)
        return master if model.enc_words(probe[0], model.round_keys(master)) == target else None
    m = check(rk_last)
    if m is not None:
        return m
    weak = sorted([r for r in rep if r["z"] < 6.0], key=lambda r: r["z"])[:max_uncertain]
    if verbose:
        print(f"  验证失败 → 对 {len(weak)} 个低置信块做候选回溯")
    nw = model.nw
    # 每个低置信块取前 2 名（真正的前 2，需要 hits 排名；这里用 ±1 邻域作近似）
    cand = [(r["word"], [r["guess"], (r["guess"] + 1) % (1 << model.wb)]) for r in weak]
    from itertools import product
    for combo in product(*[c[1] for c in cand]):
        trial = list(rk_last)
        for (w, _), g in zip(cand, combo):
            trial[w] = g
        if trial == rk_last:
            continue
        m = check(trial)
        if m is not None:
            if verbose:
                print(f"  回溯命中：修正块 {[(w, g) for (w, _), g in zip(cand, combo) if g != rk_last[w]]}")
            return m
    return None


# -------------------------------------------------------------------- 端到端
def attack(model, oracle, budget_blocks=50000, verbose=True):
    if verbose:
        print("  1) 挖掘判别器（离线仿真）")
    plan = build_plan(model, budget_blocks=budget_blocks, verbose=verbose)
    if plan is None:
        return None, {"verdict": "infeasible"}
    if verbose:
        print(f"  2) 采集：结构需求={plan['need']} 预估代价={plan['cost']} blocks")
    rk_last, rep = recover_last_round(model, oracle, plan, verbose=verbose)
    master = _resolve_with_verifier(model, oracle, plan, rk_last, rep, verbose=verbose)
    if master is None:
        plan["need"] = {p: n * 2 for p, n in plan["need"].items()}
        if verbose:
            print(f"  验证未过 → 扩样 {plan['need']}")
        rk_last, rep = recover_last_round(model, oracle, plan, verbose=verbose)
        master = _resolve_with_verifier(model, oracle, plan, rk_last, rep, verbose=verbose)
    if verbose:
        print("  3) 反演密钥编排 → 主密钥")
    master = master_from_last(model, rk_last)
    rng = random.Random(99)
    test = [[rng.randrange(1 << model.wb) for _ in range(model.nw)] for _ in range(3)]
    ok = oracle.encrypt(test) == [model.enc_words(p, model.round_keys(master)) for p in test]
    if verbose:
        print(f"  4) 自校验(重加密): {'通过' if ok else '失败'} · 代价={oracle.cost()}")
    return (master if ok else None), {"verdict": "ok" if ok else "verify-failed",
                                      "words": rep, "cost": oracle.cost()}


# ---------------------------------------------------------------------- 自测
def selftest():
    print("[selftest] 随机 SPN 族（参数随机化）")
    ok_all = True
    cases = [({"wb": 6, "nw": 16, "rounds": 5}, 11, "solve"),
             ({"wb": 6, "nw": 12, "rounds": 5}, 22, "solve"),
             ({"wb": 8, "nw": 8, "rounds": 5}, 77, "infeasible")]
    for cfg, seed, expect in cases:
        rng = random.Random(seed)
        wb, nw, rounds = cfg["wb"], cfg["nw"], cfg["rounds"]
        sbox = list(range(1 << wb))
        rng.shuffle(sbox)
        pbox = gen_pbox(wb, nw)
        model = SPN(sbox, pbox, rounds, wb, nw,
                    KeySchedule([("sbox",), ("bitperm", pbox)], sbox, wb, nw))
        master = [rng.randrange(1 << wb) for _ in range(nw)]
        oracle = LocalOracle(model, master)
        got, rep = attack(model, oracle, verbose=(seed == 11))
        if expect == "solve":
            good = got == master
            ok_all &= good
            print(f"  seed={seed} wb={wb} nw={nw} rounds={rounds} → "
                  f"{'恢复成功' if good else '失败'} blocks={oracle.blocks}")
        else:
            good = rep.get("verdict") == "infeasible"
            ok_all &= good
            print(f"  seed={seed} wb={wb} nw={nw} rounds={rounds} → "
                  f"判定={rep.get('verdict')}（期望 infeasible，诚实退出而非硬跑）")
    # 反例：深度过浅（退化）必须被判据拒绝
    rng = random.Random(5)
    sbox = list(range(64))
    rng.shuffle(sbox)
    pbox = gen_pbox(6, 16)
    m = SPN(sbox, pbox, 5, 6, 16, KeySchedule([("sbox",), ("bitperm", pbox)], sbox, 6, 16))
    pr, pw = eval_config(m, 0, 6, 1, seeds=1)
    degenerate = all(abs(pw[w] - 1.0) < 0.2 for w in range(16))
    print(f"  反例: depth=1 判别力退化={degenerate}（应为 True，判据须拒绝该深度）")
    ok_all &= degenerate
    print("[selftest]", "全绿" if ok_all else "失败")
    return 0 if ok_all else 1


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", nargs="?", default="selftest")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--sbox")
    ap.add_argument("--pbox", default="gen")
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--word-bits", type=int, default=6)
    ap.add_argument("--n-words", type=int, default=16)
    ap.add_argument("--budget", type=int, default=50000)
    a = ap.parse_args(argv)
    if a.selftest or a.cmd in ("selftest", "--selftest"):
        return selftest()
    wb, nw = a.word_bits, a.n_words
    sbox = [int(x) for x in a.sbox.split(",")] if a.sbox else list(range(1 << wb))
    pbox = gen_pbox(wb, nw) if a.pbox == "gen" else [int(x) for x in a.pbox.split(",")]
    sched = KeySchedule([("sbox",), ("bitperm", pbox)], sbox, wb, nw)
    model = SPN(sbox, pbox, a.rounds, wb, nw, sched)
    if a.cmd == "plan":
        plan = build_plan(model, budget_blocks=a.budget, verbose=True)
        if plan is None:
            print("不可行：预算内无可用判别器"); return 3
        print(f"计划: {plan}")
        return 0
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
