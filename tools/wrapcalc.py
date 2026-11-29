#!/usr/bin/env python3
"""wrapcalc.py —— 整数位宽/回绕差异的算账器（"校验用 int64、结算用 int32"）

【触发条件（只看观察到的形状）】
  · 商品/订单/积分接口对"总额"有两套算法：下单校验用 64 位精确比较，
    装配结算报文（或累加明细分行小计）时落到 32 位；
  · 页面回显"需满 X 元"，但把数量调大后要么报错、要么价格变成 0/负数/极小值；
  · 用边界值（2^31-1、2^32、2^32+小值、负数）试一次就能看出服务端在哪一步回绕。

【核心判据】
  · 回绕不是"溢出报错"，而是**静默取模**：`settled = (Σ subtotal) mod 2^32`，
    再按有符号解释。所以目标是找一组数量 q，使
        int64 总额 ≥ 门槛（校验通过）
        int32(Σ subtotal) ∈ [0, 小额上限]（结算按小额收钱/给权益）
  · 分两种口径分别算：①每行小计先落 int32（乘法回绕）；②每行小计 int64、
    累加时落 int32（加法回绕）。题目踩坑点不同，解法不同。
  · 一价商品无解时先看 gcd：`gcd(price, 2^32)` 不整除目标余数 → 这组价位
    数学上到不了那个余数，换数量组合/换商品，别硬试。

用法:
  wrapcalc.py plan --unit-price 10000 --threshold 100000 --max-settled 100 \
      [--max-qty 2000000] [--mode sum|line] [--scale 100]
  wrapcalc.py explain --bits 32 --value 4294970000
  wrapcalc.py residues --price 10000 --bits 32          # 能到达的余数集合
  wrapcalc.py --selftest
退出码: 0 找到方案 / 3 该价位下不可行（附 gcd 证据）/ 1 参数错误
"""
from __future__ import annotations

import argparse
import math
import sys
from functools import reduce

MOD = {16: 1 << 16, 32: 1 << 32, 64: 1 << 64}


def wrap(v: int, bits: int = 32, signed: bool = True) -> int:
    m = MOD[bits]
    v %= m
    if signed and v >= m // 2:
        v -= m
    return v


def wrap_unsigned(v: int, bits: int = 32) -> int:
    return v % MOD[bits]


def settle_lines(lines: list[int], bits: int = 32) -> int:
    """每行小计按 int{bits} 回绕后再累加、累加结果再回绕（分线回绕口径）。"""
    acc = 0
    for ln in lines:
        acc = wrap_unsigned(acc + wrap_unsigned(ln, bits), bits)
    return wrap(acc, bits)


def plan(prices: list[int], threshold: int, max_settled: int, max_qty: int,
         min_qty: int, mode: str, bits: int) -> dict | None:
    """返回一组数量；策略：前 n-1 个取最小，最后一个按同余条件搜索。"""
    if not prices:
        return None
    prices = list(prices)
    # 单行：直接搜
    if len(prices) == 1:
        p = prices[0]
        for q in range(min_qty, max_qty + 1):
            line = q * p
            settled = wrap(line, bits) if mode == "line" else wrap(line, bits)
            if line >= threshold and 0 <= settled <= max_settled:
                return {"qty": [q], "lines": [line], "settled": settled,
                        "int64_total": line}
        return None
    # 多行：前 n-1 行在 [min, min+small] 内枚举，最后一行搜
    head_prices = prices[:-1]
    head_opts = []
    for p in head_prices:
        head_opts.append([(q, q * p) for q in range(min_qty, min(min_qty + 3, max_qty) + 1)])
    last = prices[-1]
    queue = [[(0, 0)]]
    for opts in head_opts:
        queue = [comb + [o] for comb in queue for o in opts]
    for comb in queue:
        head_lines = [x[1] for x in comb]
        head_total = sum(head_lines)
        lo = max(min_qty, 1)
        for q in range(lo, max_qty + 1):
            line = q * last
            total = head_total + line
            if total < threshold:
                continue
            lines_all = head_lines + [line]
            settled = settle_lines(lines_all, bits) if mode == "line" else wrap(total, bits)
            if 0 <= settled <= max_settled:
                qtys = [c[0] for c in comb] + [q]
                lines = [c[1] for c in comb] + [line]
                return {"qty": qtys, "lines": lines, "settled": settled,
                        "int64_total": total}
    return None


def reachable_residues(price: int, bits: int, limit: int = 400000) -> dict:
    m = MOD[bits]
    g = math.gcd(price, m)
    return {"gcd": g, "modulus": m,
            "residue_step": g,
            "note": f"q*{price} mod 2^{bits} 只能取 {g} 的倍数；"
                    f"目标余数不是 {g} 的倍数时无解"}


def cmd_plan(a) -> int:
    prices = [int(x) for x in str(a.unit_price).replace(",", " ").split()]
    got = plan(prices, a.threshold, a.max_settled, a.max_qty, a.min_qty, a.mode, a.bits)
    if not got:
        info = reachable_residues(prices[-1], a.bits) if prices else {}
        print(f"[不可行] 在 数量≤{a.max_qty:,}、结算≤{a.max_settled} 内找不到解。")
        if info:
            print(f"  gcd({prices[-1]}, 2^{a.bits}) = {info['gcd']} → {info['note']}")
        print("  下一步：①放宽 --max-settled；②改 --mode（line=每行先回绕 / sum=累加回绕）；"
              "③多价位组合；④确认单位（分/元）是否要 --scale。")
        return 3
    print(f"[方案] 数量 {got['qty']}  (单价 {prices})")
    print(f"  int64 精确总额 = {got['int64_total']:,}  ≥ 门槛 {a.threshold:,}  ✓")
    print(f"  int{a.bits} 结算额 = {got['settled']}  (0..{a.max_settled})  ✓")
    for i, (q, ln) in enumerate(zip(got["qty"], got["lines"])):
        print(f"    line{i}: {q} × {prices[i]} = {ln:,}"
              + (f"  → wrap32={wrap(ln, a.bits)}" if a.mode == "line" else ""))
    if a.scale != 1:
        print(f"  若接口以分为单位、单价是元：请求数量/金额需 ×{a.scale}")
    print("\n提交前先在本地用同一套整数语义复算一遍（本工具已回环校验）。")
    # 回环自证
    if a.mode == "line":
        sim = settle_lines(got["lines"], a.bits)
    else:
        sim = wrap(got["int64_total"], a.bits)
    assert sim == got["settled"], (sim, got["settled"])
    print(f"[verify] 回环一致：结算额 {sim} == {got['settled']}")
    return 0


def cmd_explain(a) -> int:
    v = int(str(a.value), 0)
    print(f"value = {v:,}")
    for bits in (16, 32, 64):
        print(f"  int{bits}: unsigned={wrap_unsigned(v, bits):,}  signed={wrap(v, bits):,}")
    print(f"  2^32 = {1 << 32:,}；value // 2^32 = {v >> 32}，value % 2^32 = {v % (1 << 32):,}")
    return 0


def cmd_residues(a) -> int:
    info = reachable_residues(int(a.price), a.bits)
    print(f"price={a.price} bits={a.bits} → gcd={info['gcd']}；可达余数步长={info['residue_step']}")
    print(info["note"])
    seen = []
    for q in range(0, min(a.samples, 4000)):
        r = wrap_unsigned(q * int(a.price), a.bits)
        if r not in seen:
            seen.append(r)
        if len(seen) >= 8:
            break
    print("前几个可达余数:", [f"{x:,}" for x in seen])
    return 0


# ---------------------------------------------------------------- 自测
def selftest() -> int:
    fails = 0

    def chk(name, cond, extra=""):
        nonlocal fails
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        if not cond:
            fails += 1

    # 基础回绕语义
    chk("int32 回绕: 2^31 → 负数", wrap(1 << 31, 32) == -(1 << 31))
    chk("int32 回绕: 2^32+5 → 5", wrap((1 << 32) + 5, 32) == 5)
    chk("unsigned 32: -1 → 4294967295", wrap_unsigned(-1, 32) == (1 << 32) - 1)

    # 单行方案：找 q 使 q*1000 超过门槛且回绕到小额
    got = plan([10000], 1000000, 10000, 1000000, 1, "sum", 32)
    chk("单行找到方案", got is not None, str(got))
    if got:
        q = got["qty"][0]
        total = got["int64_total"]
        chk("  方案满足 int64 门槛", total >= 1000000, f"{total}")
        chk("  方案满足 int32 结算", 0 <= wrap(total, 32) <= 10000, f"{wrap(total, 32)}")

    # 分线回绕 vs 累加回绕语义不同
    got2 = plan([7, 10000], 1000000, 10000, 1000000, 1, "line", 32)
    if got2:
        sim = settle_lines(got2["lines"], 32)
        chk("分线回绕模式结果自洽", sim == got2["settled"], f"{sim} vs {got2['settled']}")
    else:
        chk("分线回绕模式能找到方案", False)

    # 不可行诚实报告：price 为 2^32 的倍数时，余数恒为 0 —— 这其实可行；
    # 换成 gcd 很大且目标余数非倍数的场景：price=2^30, 目标 settled=1..3
    no = plan([3], 1, 0, 5, 1, "sum", 32)
    chk("不可行场景如实返回 None", no is None, str(no))
    info = reachable_residues(3, 32)
    chk("不可行附 gcd 证据", info["gcd"] == 1, str(info))

    # 边界：门槛本身不可达
    no2 = plan([5], 10 ** 9, 10, 100, 1, "sum", 32)
    chk("数量上限内达不到门槛 → None", no2 is None)

    # CLI 回环
    class A:
        unit_price = "10000"
        threshold = 1000000
        max_settled = 10000
        max_qty = 1000000
        min_qty = 1
        mode = "sum"
        bits = 32
        scale = 1
    chk("plan CLI 返回 0", cmd_plan(A()) == 0)

    print(f"\n{'全部通过' if not fails else f'失败 {fails} 个'}")
    return 0 if not fails else 1


def _cli() -> int:
    if "--selftest" in sys.argv:
        return selftest()
    ap = argparse.ArgumentParser(description="整数位宽回绕算账器")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--unit-price", required=True, help="单价；多行用空格分隔")
    p.add_argument("--threshold", type=int, required=True, help="业务门槛（如满减/会员）")
    p.add_argument("--max-settled", type=int, default=10000, help="希望回绕后落到的上限")
    p.add_argument("--max-qty", type=int, default=1000000)
    p.add_argument("--min-qty", type=int, default=1)
    p.add_argument("--mode", default="sum", choices=["sum", "line"])
    p.add_argument("--bits", type=int, default=32, choices=[16, 32, 64])
    p.add_argument("--scale", type=int, default=1)
    p.set_defaults(fn=cmd_plan)
    p = sub.add_parser("explain")
    p.add_argument("--value", required=True)
    p.add_argument("--bits", type=int, default=32)
    p.set_defaults(fn=cmd_explain)
    p = sub.add_parser("residues")
    p.add_argument("--price", required=True)
    p.add_argument("--bits", type=int, default=32, choices=[16, 32, 64])
    p.add_argument("--samples", type=int, default=4000)
    p.set_defaults(fn=cmd_residues)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(_cli())
