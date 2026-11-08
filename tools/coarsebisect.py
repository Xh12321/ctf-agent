#!/usr/bin/env python3
"""coarsebisect.py —— 值域粗粒度预言机：无回绕标定二分（把"读数量级"变成"比大小"）

【触发条件（只看运行时观察）】
  · RSA 型服务：拿到 n、e 和目标密文 ct = m^e mod n，且能提交任意 ct·f^e mod n；
  · 服务解出来的只是 v = m·f mod n 的一个**值域函数**，不是 v 本身，例如
      - bitlen(v) 的奇偶                    （"落第几个二进制数量级"）
      - ceil(bitlen(v)/2) 的奇偶            （== 走位终点 x+y 的奇偶：总步数 = ceil(bitlen/2)）
      - 精确 bitlen(v)
  · 判定依据：把同一个 f 的响应与 v 的真实值域函数对齐，能复现 ≥99% 才算建模成立。

【核心点（也是最容易踩空的 2 小时）】
  **必须避开模 n 回绕**：只有当 v = m·f < n 时，bitlen(v) 才是 m 与阈值的大小比较。
  用 2^k / 4^k 之类"会回绕"的乘子去凑结构，会把干净的比较信号搅成伪随机量——
  此时任何统计/周期/仿射分析都只会得到"看起来随机"的结论，**不代表题不可做**。

【算法（可被 pow(m,e,n)==ct 零成本自证）】
  1) 选 K、乘子 f = floor(2^K / T)（T 为想测的阈值），要求 m_max·f < n；
  2) 真实分割点 T' = ceil(2^K / f)（整除误差使 T' 略大于 T，工具精确计算，不做近似）；
  3) 谓词在 bitlen ∈ {K, K+1} 上必须可区分：
       bitlen 奇偶            → K 任意（相邻整数奇偶必不同）
       ceil(bitlen/2) 奇偶    → K 必须为偶数
  4) 二分：lo ≤ m < hi，测试点取中点；只要 hi/lo ≤ 3，中点判定就落在可靠窗口
     （m ≥ T'/2 时 bitlen(v) 恰为 K 或 K+1，不会误读）；
  5) 区间宽度 ≤ 1 后**用 pow(m,e,n)==ct 自证**：不过就平移初始区间重试
     （明文位宽 b 未知时，b±1..±3 各试一遍，最坏多花几倍查询）。
退出码: 0 成功 / 3 预言机与模型不符 / 1 参数错误
"""
from __future__ import annotations

import argparse
import json
import sys

# ---------------- 谓词（都是 v 的值域函数，v 本身不可见） ----------------
def bitlen(v: int) -> int:
    return v.bit_length()


def pred_bitlen_parity(v: int) -> int:
    return bitlen(v) & 1


def pred_ceilhalf_parity(v: int) -> int:
    """ceil(bitlen/2) 的奇偶 == 走位类坐标和 (x+y) 的奇偶（总步数奇偶）"""
    return ((bitlen(v) + 1) // 2) & 1


def pred_exact_bitlen(v: int) -> int:
    return bitlen(v)


PREDS = {
    "bitlen_parity": pred_bitlen_parity,
    "ceilhalf_parity": pred_ceilhalf_parity,
    "exact_bitlen": pred_exact_bitlen,
}


def need_k_even(pred: str) -> bool:
    """ceil(bitlen/2) 奇偶在 K、K+1 上不同 ⟺ K 偶数（其它谓词无此约束）"""
    return pred == "ceilhalf_parity"


# ---------------- 规划：选 K / 估算查询数 ----------------
def plan(nbits: int, pt_bits: int, pred: str = "ceilhalf_parity", t: int = 24) -> dict:
    """K 的双重约束（缺一不可）：
       ① 无回绕：K <= nbits-3；
       ② 分割点分辨率：可达阈值阶梯步长 ≈ T/f = T^2/2^K，要 <=1 需 K >= 2*pt_bits。
          （只满足 ①、把 K 取成 pt_bits+t，会卡在 ~pt_bits-24 位宽度上永远收不拢。）
    """
    b = pt_bits
    k = min(nbits - 3, 2 * b + t)
    if need_k_even(pred) and (k & 1):
        k -= 1
    feasible = (2 * b <= nbits - 3) and k >= 2 * b and k + 1 < nbits
    return {"K": k, "queries": b + 2, "feasible": feasible,
            "resolution_bits": max(0, 2 * b - k),
            "why": f"需 2*pt_bits <= nbits-3（{2*b} vs {nbits-3}）；K={k} 同时满足无回绕与分辨率",
            "retries_hint": "明文位宽未知时按 b±3 各试一遍（每次约 pt_bits 次查询）"}


# ---------------- 比较原语 ----------------
def compare_lt(m_oracle, threshold: int, nbits: int, pt_bits: int,
               pred: str = "ceilhalf_parity") -> tuple[bool, dict]:
    """返回 (m < threshold?, 调试信息)。f 的选择保证无回绕，T' 精确计算。"""
    b = max(threshold.bit_length(), 1)
    t = 24
    # K 取 min(nbits-3, 2b+t)：前者保"无回绕"，后者保"分割点分辨率<=1"
    k = min(nbits - 3, 2 * b + t)
    if need_k_even(pred) and (k & 1):
        k -= 1
    if k < 2 * b or k + 1 >= nbits:
        return False, {"error": f"K 无解：需 2*pt_bits({2*b}) <= nbits-3({nbits-3})"}
    f = max(1, (1 << k) // threshold)
    tprime = -(-(1 << k) // f)          # ceil(2^K / f) = 真实分割点
    v = m_oracle(f)                     # 服务端返回的粗粒度观测量
    p = PREDS[pred](v)
    p_ge = PREDS[pred](1 << k)          # m >= T' 时 bitlen == K+1
    p_lt = PREDS[pred]((1 << k) - 1)    # m <  T' 时 bitlen <= K（可靠窗口内恰为 K）
    if p_ge == p_lt:
        return False, {"error": f"谓词在 K={k} 上不可区分，换 K 奇偶"}
    return (p == p_lt), {"K": k, "f": f, "T": threshold, "T_prime": tprime,
                         "obs": p, "p_lt": p_lt, "p_ge": p_ge}


def recover(n: int, e: int, ct: int, oracle, pred: str = "ceilhalf_parity",
            bits: int | None = None, bits_guess_range: int = 3,
            ctr_hint: int = 0) -> dict:
    """oracle(f) -> 粗粒度观测量（内部负责 ct*f^e mod n 的盲化）。
    bits: 明文位宽（已知就填；未知则按 bits_guess_range 内试）。
    """
    nbits = n.bit_length()
    pred_fn = PREDS[pred]

    def blind(f: int) -> int:
        # 服务端解密 enc*f^e 即得 m*f mod n；这里把盲化留在调用方
        return oracle(pow(f, e, n))

    def raw(f: int) -> int:
        return oracle(f)

    attempts = []
    if bits:
        guesses = [bits] + [bits + d for d in (-1, 1, -2, 2, -3, 3)][:bits_guess_range * 2]
    else:
        # 未给位宽：从常见的「路径整数」量级往上扫，靠 pow 自证收口
        guesses = list(range(16, min(nbits - 2, 512)))

    for b in guesses:
        if b < 2 or b >= nbits - 1:
            continue
        lo, hi = 1 << (b - 1), 1 << b
        q = 0
        tpri = None
        while hi - lo > 1:
            mid = (lo + hi) // 2
            less, dbg = compare_lt(raw, mid, nbits, b, pred)
            q += 1
            if "error" in dbg:
                break
            tpri = dbg.get("T_prime", mid)
            # 用真实分割点收敛（比 mid 更准，避免整除误差拖慢）
            split = max(lo + 1, min(tpri, hi - 1))
            if less:
                hi = split
            else:
                lo = split - 1 if split - 1 >= lo else lo
                lo = max(lo, split)
        attempts.append({"bits": b, "queries": q, "lo": lo, "hi": hi})
        # 自证：只在区间已收敛时扫描候选（避免对 2^b 区间做爆炸式枚举）
        if hi - lo > 8:
            continue
        for cand in range(max(1, lo), hi + 2):
            if pow(cand, e, n) == ct:
                return {"ok": True, "m": cand, "bits": b, "queries": q,
                        "attempts": attempts}
    return {"ok": False, "attempts": attempts,
            "why": "pow(m,e,n)!=ct：预言机与「值域粗粒度 + 无回绕」模型不符（换建模）"}


# ---------------- 自测：合成同类服务（无任何题目标识） ----------------
def _synth(nbits: int = 1024, pt_bits: int = 128, seed: int = 5):
    import random
    rng = random.Random(seed)
    n = (1 << (nbits - 1)) | rng.getrandbits(nbits - 1) | 1
    m = (1 << (pt_bits - 1)) | rng.getrandbits(pt_bits - 1)
    e = 65537
    ct = pow(m, e, n)
    return n, e, ct, m


def walk_parity(v: int) -> int:
    """走位模型桥接：明文按 2 bit 一组(MSB-first)映射为 (左/右/上/下)，
    返回终点坐标和 (x+y) 的奇偶。用于把"服务回显坐标"这类接口规约到本工具的谓词。
    0=(-1,0) 1=(+1,0) 2=(0,+1) 3=(0,-1)；v=0 按 1 个 '0' 位处理(边界约定)。"""
    b = max(v.bit_length(), 1)
    b += b & 1
    bits = format(v, f"0{b}b")
    x = y = 0
    for i in range(0, b, 2):
        d = int(bits[i:i + 2], 2)
        if d == 0:
            x -= 1
        elif d == 1:
            x += 1
        elif d == 2:
            y += 1
        else:
            y -= 1
    return (x + y) & 1


def selftest() -> int:
    ok = True

    def check(name, cond, extra=""):
        nonlocal ok
        print(f"  [{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        ok = ok and cond

    n, e, ct, m = _synth()
    nbits = n.bit_length()

    # 建模桥接：若服务回显的是「走位终点坐标」，(x+y) 奇偶必须等价于 ceil(bitlen/2) 奇偶
    import random as _r
    _rng = _r.Random(77)
    bridge_ok = True
    for _ in range(200):
        v = _rng.randrange(1, 1 << 300)
        if walk_parity(v) != pred_ceilhalf_parity(v):
            bridge_ok = False
            break
    check("坐标行走奇偶 == ceil(bitlen/2) 奇偶（v>0）", bridge_ok)

    for pred in ("ceilhalf_parity", "bitlen_parity"):
        # 观测量 = 对 m*f mod n 的值域函数（这就是服务的真实行为）
        obs = lambda f, p=pred: PREDS[p]((m * f) % n)
        r = recover(n, e, ct, obs, pred=pred, bits=128)
        check(f"{pred}: 128 bit 明文精确复原", r["ok"] and r["m"] == m,
              f"queries={r.get('queries')}")

    # 位宽未知（按 ±3 试）仍能收口
    obs = lambda f: pred_ceilhalf_parity((m * f) % n)
    r = recover(n, e, ct, obs, pred="ceilhalf_parity", bits=None)
    check("位宽未知也能自证收口", r["ok"] and r["m"] == m,
          f"bits={r.get('bits')} queries={r.get('queries')}")

    # 反例检验 1：制造回绕（f = 2^K, K 过大）→ 谓词与真值不一致，必须能被量化检出
    kbad = nbits - 1        # m*2^kbad 必然 mod n 回绕
    match = 0
    trials = 40
    for i in range(trials):
        thr = (1 << 126) + i * (1 << 118)
        f = 1 << kbad
        v = (m * f) % n
        truth = m < thr
        obs_ge = pred_bitlen_parity(1 << kbad)     # 无回绕时的"m>=thr"应答
        obs_lt = pred_bitlen_parity((1 << kbad) - 1)
        if obs_ge == obs_lt:
            continue
        got = (pred_bitlen_parity(v) == obs_lt)
        match += int(got == truth)
    check("回绕乘子(2^K, K>=nbits-1)的判定显著失效", match < 0.9 * trials,
          f"与真值一致 {match}/{trials}")

    # 反例检验 2：把 4^k 倍增当万能钥匙 → 观测与 m 的大小比较无关（相关性≈0）
    import statistics
    xs, ys = [], []
    for i in range(200):
        thr = (1 << 127) + i * (1 << 119)
        k = 40
        v = (m * pow(4, k, n)) % n      # 强回绕
        xs.append(1 if m < thr else 0)
        ys.append(pred_ceilhalf_parity(v))
    if len(set(xs)) > 1 and len(set(ys)) > 1:
        try:
            corr = statistics.correlation(xs, ys)
        except Exception:
            corr = 0.0
    else:
        corr = 0.0
    check("强回绕下观测与判定无相关性", abs(corr) < 0.2, f"|corr|={abs(corr):.3f}")

    p = plan(1024, 128, "ceilhalf_parity")
    check("预算规划可行且查询数 ≈ 明文位宽", p["feasible"] and p["queries"] <= 132,
          str(p))

    print("\ncoarsebisect selftest", "OK" if ok else "FAILED")
    return 0 if ok else 1


# ---------------- CLI ----------------
def main() -> int:
    ap = argparse.ArgumentParser(description="值域粗粒度预言机：无回绕标定二分")
    sub = ap.add_subparsers(dest="cmd")
    pl = sub.add_parser("plan")
    pl.add_argument("--nbits", type=int, required=True)
    pl.add_argument("--pt-bits", type=int, required=True)
    pl.add_argument("--pred", default="ceilhalf_parity", choices=sorted(PREDS))
    rn = sub.add_parser("run")
    rn.add_argument("--adapter", required=True, help="python 文件：定义 oracle(f)->观测量")
    rn.add_argument("--n", help="模数（适配器实现 boot() 时可省略）")
    rn.add_argument("--e", type=int, default=65537)
    rn.add_argument("--ct", help="目标密文（适配器实现 boot() 时可省略）")
    rn.add_argument("--pred", default="ceilhalf_parity", choices=sorted(PREDS))
    rn.add_argument("--bits", type=int)
    rn.add_argument("--submit", help="可选：定义 submit(m) 的函数名，成功后调用")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()

    if a.selftest or not a.cmd:
        return selftest() if a.selftest else (ap.print_help() or 1)

    if a.cmd == "plan":
        r = plan(a.nbits, a.pt_bits, a.pred)
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0 if r["feasible"] else 3

    # run: 从适配器加载 oracle（盲化由适配器负责 ct*f^e mod n 的提交）
    import importlib.util
    spec = importlib.util.spec_from_file_location("coarse_adapter", a.adapter)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    n = int(a.n) if a.n else None
    ct = int(a.ct, 16) if a.ct else None
    if hasattr(mod, "boot"):                      # 适配器可自己抓 n/e/ct（同一连接内）
        bn, be, bct = mod.boot()
        n, ct = (n or bn), (ct or bct)
        if a.e == 65537 and be:
            a.e = be
    if not n or not ct:
        print("[!] 需要 --n/--ct，或适配器实现 boot() 返回 (n, e, ct)", file=sys.stderr)
        return 1
    res = recover(n, a.e, ct, mod.oracle, pred=a.pred, bits=a.bits)
    print(json.dumps({k: res[k] for k in res if k != "attempts"}, ensure_ascii=False, indent=2))
    if res["ok"] and a.submit and hasattr(mod, a.submit):
        print("[submit]", getattr(mod, a.submit)(res["m"]))
    return 0 if res["ok"] else 3


if __name__ == "__main__":
    sys.exit(main())
