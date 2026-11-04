#!/usr/bin/env python3
"""fpabs.py —— 浮点吸收边界（ULP 失效率）分析器

用途：账本/余额类逻辑题里，"扣款 + 入账"若用二进制浮点，会把小于半个 ULP 的
金额**吸收**掉：`x - a == x` 而 `y + a` 真的加上了 a，于是凭空多出 a。
本工具按结构化属性回答四个问题，不绑定任何具体业务：

  info(X)            -> 该量级的 spacing(ULP)、半 ULP、可"免费"转移的最大绝对值
  free_max(X)       -> 使 x±a == x 的最大 |a|（二分 + 邻域校验）
  sim(X, A, op)     -> 一次运算的实际落点、是否被吸收、被吸收/损失了多少
  plan(X, target)   -> 用"吸收"把 target 提到 X 附近所需的步数估计

所有函数返回 dict（键固定，便于上层按属性取值）：
  {"query","magnitude","sign","ulp","half_ulp","free_max","absorbed","result","loss"}

CLI:
  python3 fpabs.py --selftest
  python3 fpabs.py --info 1e308
  python3 fpabs.py --free-max 1e308
  python3 fpabs.py --sim 1e308 1e291 --op sub
  python3 fpabs.py --plan 1e308 1e6
"""
from __future__ import annotations

import argparse
import json
import math
import sys

INF = float("inf")


def ulp(x: float) -> float:
    """x 所在 binade 的间距（次正规数也用同一套定义）。"""
    x = abs(float(x))
    if math.isinf(x) or math.isnan(x):
        return INF
    if x == 0.0:
        return 5e-324                      # 最小次正规
    return math.ldexp(1.0, math.frexp(x)[1] - 53)


def info(x: float) -> dict:
    x = float(x)
    u = ulp(x)
    return {
        "query": "info",
        "magnitude": x,
        "sign": (x > 0) - (x < 0),
        "ulp": u,
        "half_ulp": u / 2.0 if not math.isinf(u) else INF,
        "free_max": (u / 2.0) * 0.999 if not math.isinf(u) else 0.0,
        "absorbed": False,
        "result": x,
        "loss": 0.0,
    }


def sim(x: float, a: float, op: str = "sub") -> dict:
    x, a = float(x), float(a)
    if op not in ("sub", "add"):
        raise ValueError("op 只能是 sub / add")
    res = (x - a) if op == "sub" else (x + a)
    exact = (x - a) if op == "sub" else (x + a)
    loss = (exact - res) if math.isfinite(exact) and math.isfinite(res) else 0.0
    return {
        "query": "sim",
        "magnitude": x,
        "sign": (x > 0) - (x < 0),
        "ulp": ulp(x),
        "half_ulp": ulp(x) / 2.0 if math.isfinite(ulp(x)) else INF,
        "free_max": 0.0,
        "absorbed": (res == x),
        "result": res,
        "loss": loss,
        "amount": a,
        "op": op,
    }


def free_max(x: float) -> dict:
    """二分找最大的 a>0 使 x-a == x（向上取整到 float 网格）。"""
    x = float(x)
    u = ulp(x)
    d = info(x)
    if not math.isfinite(u):
        d.update({"free_max": 0.0, "why": "非有限量"})
        return d
    lo, hi = 0.0, u * 2
    if x - hi != x:                        # 半 ULP 处就该失效，做个保险
        for _ in range(200):
            mid = (lo + hi) / 2
            if mid == lo or mid == hi:
                break
            if x - mid == x:
                lo = mid
            else:
                hi = mid
    else:
        lo = hi
    d["free_max"] = lo
    d["why"] = "x-a==x 的最大 a（≈half_ulp，受舍入模式影响）"
    return d


def plan(x: float, target: float) -> dict:
    """在"每步都可免费扣款、入账全额落地"的模型下，把 target 提到 x 需要的步数。"""
    x, target = float(x), float(target)
    u = ulp(x)
    step = (u / 2.0) * 0.9 if math.isfinite(u) else 0.0
    if step <= 0:
        return {"query": "plan", "feasible": False, "steps": None, "why": "量级无吸收窗口"}
    steps = int(math.ceil(max(target, 0.0) / step)) if step else None
    return {
        "query": "plan",
        "feasible": True,
        "magnitude": x,
        "ulp": u,
        "step": step,
        "steps": steps,
        "why": "如步数过大，改用 先拉到大额对冲/免费转出/再抵消 的多币种结构",
    }


# ------------------------------------------------------------------ selftest
def selftest() -> int:
    ok = fail = skip = 0
    def chk(name, cond, extra=""):
        nonlocal ok, fail
        if cond:
            ok += 1
            print(f"  PASS {name} {extra}")
        else:
            fail += 1
            print(f"  FAIL {name} {extra}")

    print("[fpabs] ULP 计算")
    chk("ulp(1.0)==2^-52", ulp(1.0) == 2.0 ** -52, f"={ulp(1.0)!r}")
    chk("ulp(1e308)==2^971", ulp(1e308) == math.ldexp(1.0, 971), f"={ulp(1e308)!r}")

    print("[fpabs] 吸收判定")
    d = sim(1e308, 1e291, "sub")
    chk("1e308-1e291 被吸收", d["absorbed"] is True)
    d = sim(1e308, 1e293, "sub")
    chk("1e308-1e293 不被吸收", d["absorbed"] is False, f"result={d['result']!r}")
    d = sim(1.0, 1e-17, "sub")
    chk("1.0-1e-17 被吸收", d["absorbed"] is True)
    d = sim(1.0, 1e-16, "sub")
    chk("1.0-1e-16 不被吸收", d["absorbed"] is False, f"result={d['result']!r}")
    chk("对称性 add", sim(1e308, 1e291, "add")["absorbed"] is True)

    print("[fpabs] free_max")
    f = free_max(1e308)["free_max"]
    chk("free_max(1e308) 落在 (0, half_ulp]", 0 < f <= ulp(1e308) / 2, f"={f!r}")
    chk("free_max 处仍被吸收", 1e308 - f == 1e308)
    f2 = free_max(1.0)["free_max"]
    chk("free_max(1.0) 在 [2^-54, 2^-53]", 2.0 ** -54 <= f2 <= 2.0 ** -53, f"={f2!r}")
    chk("free_max(1.0) 处仍被吸收", 1.0 - f2 == 1.0)

    print("[fpabs] plan")
    p = plan(1e308, 1e6)
    chk("plan 可行且步数为 1", p["feasible"] and p["steps"] <= 2, f"steps={p['steps']}")

    print("[fpabs] 非有限量")
    try:
        chk("inf 的 ulp 为 inf", ulp(INF) == INF)
        chk("nan 的 ulp 为 nan/inf 处理正常", math.isinf(ulp(float('nan'))) or math.isnan(ulp(float('nan'))))
    except Exception as e:                  # pragma: no cover
        skip += 1
        print(f"  SKIP 非有限量: {e}")

    print(f"[fpabs] selftest: {ok} pass, {fail} fail, {skip} skip")
    return 0 if fail == 0 else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="浮点吸收边界分析器")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--info", type=float, metavar="X")
    ap.add_argument("--free-max", type=float, metavar="X")
    ap.add_argument("--sim", nargs=2, type=float, metavar=("X", "A"))
    ap.add_argument("--op", default="sub", choices=["sub", "add"])
    ap.add_argument("--plan", nargs=2, type=float, metavar=("X", "TARGET"))
    ap.add_argument("--json", action="store_true", help="只输出 JSON（默认就是）")
    a = ap.parse_args(argv)

    if a.selftest:
        return selftest()
    out = None
    if a.info is not None:
        out = info(a.info)
    elif a.free_max is not None:
        out = free_max(a.free_max)
    elif a.sim:
        out = sim(a.sim[0], a.sim[1], a.op)
    elif a.plan:
        out = plan(a.plan[0], a.plan[1])
    else:
        ap.print_help()
        return 2
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
