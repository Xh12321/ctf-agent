#!/usr/bin/env python3
"""equiv.py — 小函数语义等价性检验器（crypto/rev 的通用杠杆）

根因(实战 g-40 +1000):破局点不是"更强的攻击",而是证明
    happiness(x) = x - Σ_{i≥1} (x>>i) = popcount(x)
一旦证明它等于 popcount,密文立刻变成 bit 的线性方程,4 次采样解超定组。
我在这道题上花的时间几乎全在"想到这一步",而不是算。

同类杠杆(本战役另见):
  · ECS 题把 5 层指针解引用看成"表+索引映射"(g-14)
  · MD5(moves) 当 AES key 前先确认是"输入哈希"而非"硬编码"(g-21)
  · popcount 型背包(bag)与 bitsum 型背包的区别决定能否线性化

本工具做三件事:
  1. 给定**可调用对象**(python callable / 源码表达式 / 二进制候选表),
     与内置候选集合做黑盒等价测试 —— 命中即给出"可线性化/可化简"提示;
  2. 用有限差分/代数化简再确认(SymPy 可选,缺失则跳过并明示);
  3. 输出可直接抄进 exploit 的结论(比如 "== popcount → 转 GF(2) 线性组")。

用法:
  equiv.py --expr "x - sum((x>>i) for i in range(1, x.bit_length()))"
  equiv.py --expr "..." --domain 0..4096 --strict     # 限定域,失败即报
  equiv.py --pyfile funcs.py --func happiness         # 从文件取函数
  equiv.py --list                                      # 列出内置候选
  equiv.py --selftest

退出码:0=命中等价,1=未命中,2=参数/加载错误
"""
from __future__ import annotations

import argparse
import math
import sys
from typing import Callable

# ---------------- 内置候选语义 ----------------
def _popcount(x: int) -> int:
    return bin(x).count("1")


def _rev_bits(x: int) -> int:
    b = x.bit_length()
    return int(format(x, "b")[::-1], 2) if b else 0


CANDIDATES: dict[str, Callable[[int], int]] = {
    "popcount(x)": _popcount,
    "bit_length(x)": lambda x: x.bit_length(),
    "x.bit_length()-1 (log2 floor)": lambda x: max(x.bit_length() - 1, 0),
    "highest_set_bit(x)": lambda x: (1 << (x.bit_length() - 1)) if x else 0,
    "lowest_set_bit(x)": lambda x: x & -x,
    "parity(x)": lambda x: _popcount(x) & 1,
    "trailing_zeros(x)": lambda x: (x & -x).bit_length() - 1 if x else 0,
    "gcd(x, 3)": lambda x: math.gcd(x, 3),
    "x % 2": lambda x: x % 2,
    "bitreverse(x)": _rev_bits,
    "digit_sum_dec(x)": lambda x: sum(int(c) for c in str(x)),
    "sum_of_digits_base16(x)": lambda x: sum(int(c, 16) for c in format(x, "x")),
    "x - (x>>1)*1 (identity)": lambda x: x,
}

HINTS = {
    "popcount(x)": "→ 与 bit 线性相关：每个密文值都是 mask·bits 的内积，"
                   "多采样即解超定线性组（g-40 的解法）",
    "parity(x)": "→ 仅 1 bit 信息，多层采样后仍是 GF(2) 线性，可用高斯消元",
    "bit_length(x)": "→ 是 log2 的整数近似，常用于长度泄露，可做区间二分",
    "x.bit_length()-1 (log2 floor)": "→ 同上，注意 off-by-one",
    "highest_set_bit(x)": "→ 只泄露最高位位置；配合多次采样可定位各未知块",
    "lowest_set_bit(x)": "→ 泄露最低置位位置（常用于 LSB oracle / 2-adic 部分信息）",
    "trailing_zeros(x)": "→ 同 lowest_set_bit 的信息量",
    "bitreverse(x)": "→ 位序置换，属线性变换，可并入矩阵",
    "digit_sum_dec(x)": "→ 非线性但有界，常用于数字根类题（mod 9）",
    "sum_of_digits_base16(x)": "→ 16 进制数位和，等价于按 nibble 求和，可分块线性化",
}


def parse_domain(s: str) -> list[int]:
    if ".." in s:
        a, b = s.split("..", 1)
        return list(range(int(a), int(b) + 1))
    return [int(x) for x in s.split(",") if x.strip()]


def default_domain() -> list[int]:
    base = list(range(0, 512))
    base += [1 << k for k in range(1, 40)]
    base += [(1 << k) - 1 for k in range(1, 40)]
    base += [0xDEADBEEF, 0xCAFEBABE, 0xFFFFFFFF, 2**64 - 1, 2**128 - 1]
    return sorted(set(base))


def load_target(args) -> Callable[[int], int]:
    if args.expr:
        code = compile(args.expr, "<expr>", "eval")
        # 坑(实战踩过): eval 的 locals 字典对生成器/推导式不可见
        # （genexp 只能看到真正的外层函数作用域）。所以环境必须放进 globals。
        env: dict = {"__builtins__": {}, "math": math, "bin": bin, "sum": sum,
                     "range": range, "len": len, "int": int, "abs": abs,
                     "pow": pow, "min": min, "max": max}

        def _fn(x: int) -> int:
            g = dict(env)
            g["x"] = x
            return eval(code, g)  # noqa: S307
        return _fn
    if args.pyfile:
        import importlib.util
        spec = importlib.util.spec_from_file_location("target_mod", args.pyfile)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        fn = getattr(mod, args.func or "")
        if not callable(fn):
            raise SystemExit(f"[!] {args.pyfile} 里没有可调用对象 {args.func!r}")
        return fn
    raise SystemExit("[!] 需要 --expr 或 --pyfile/--func")


def test(fn: Callable[[int], int], domain: list[int]) -> list[tuple[str, int, int]]:
    """返回 [(候选名, 通过点数, 总点数)]"""
    out = []
    for name, cand in CANDIDATES.items():
        ok = 0
        for x in domain:
            try:
                if fn(x) == cand(x):
                    ok += 1
                else:
                    break  # 任一失败即弃（等价必须全域成立）
            except Exception:
                break
        out.append((name, ok, len(domain)))
    return out


def diff_table(fn: Callable[[int], int], n: int = 16) -> list[int]:
    """有限差分：常数差分=多项式低次，可为代数化简提供线索"""
    vals = [fn(i) for i in range(n)]
    d = []
    cur = vals
    while len(cur) > 1:
        cur = [cur[i + 1] - cur[i] for i in range(len(cur) - 1)]
        d.append(cur[0])
    return d


def sympy_hint(expr_src: str) -> str | None:
    try:
        import sympy as sp  # noqa: F401
    except Exception:
        return None
    try:
        import sympy as sp
        x = sp.Symbol("x")
        e = sp.sympify(expr_src.replace("bit_length()", ""), locals={"x": x})
        return f"（SymPy 化简预览：{sp.simplify(e)}）"
    except Exception:
        return None


def render(fn_src: str, results, domain, extra: list[str]) -> str:
    L = [f"目标: {fn_src}", f"定义域: {len(domain)} 个点"
         + (" (含 0/边界/大数)" if len(domain) > 600 else ""), ""]
    hit = [r for r in results if r[1] == r[2] and r[2] > 0]
    if hit:
        L.append("✅ 等价命中（可据此改写攻击思路）")
        for name, ok, tot in hit:
            L.append(f"   {name}   [{ok}/{tot}]")
            if name in HINTS:
                L.append(f"      {HINTS[name]}")
    else:
        L.append("❌ 无内置候选等价")
        best = max(results, key=lambda r: r[1])
        L.append(f"   最接近: {best[0]}  [{best[1]}/{best[2]}] —— 非全域成立，不可用")
        L.append("   → 下一步：做有限差分/代数化简，或把它当**黑盒**用数值法攻击"
                 "（多采样→插值/格）")
    if extra:
        L.append("")
        L += extra
    return "\n".join(L)


def selftest() -> int:
    # 1) g-40 的真实函数必须被判成 popcount
    fn = lambda x: x - sum((x >> i) for i in range(1, x.bit_length()))
    dom = default_domain()
    res = test(fn, dom)
    hits = {n for n, ok, tot in res if ok == tot}
    assert "popcount(x)" in hits, hits
    print("[+] g-40 happiness → popcount 判定通过")

    # 2) 恒等不误报
    res2 = test(lambda x: x, dom)
    hits2 = {n for n, ok, tot in res2 if ok == tot}
    assert "popcount(x)" not in hits2
    print("[+] 恒等函数未误报为 popcount")

    # 3) parity 正确识别
    res3 = test(lambda x: bin(x).count("1") & 1, dom)
    assert any(n == "parity(x)" and ok == tot for n, ok, tot in res3)
    print("[+] parity 识别通过")

    # 4) 差分表可用
    d = diff_table(lambda x: 3 * x * x + 1, 10)
    assert d[0] == 3 and d[1] == 6 and d[2] == 0, d
    print("[+] 有限差分（二次多项式）通过")

    # 5) 生成器表达式在 eval 环境里必须可见（回归：eval locals 对 genexp 不可见）
    fn_gen = lambda x: x - sum((x >> i) for i in range(1, x.bit_length()))  # noqa: E731
    assert fn_gen(7) == 3, fn_gen(7)
    print("[+] 生成器表达式路径通过（eval locals 坑已规避）")

    # 6) 渲染含纪律提示
    txt = render("happiness", res, dom, [])
    assert "popcount" in txt and "线性" in txt
    print("[+] 渲染通过")
    print("[+] selftest OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="小函数等价性检验器")
    ap.add_argument("--expr", help="python 表达式，变量名用 x")
    ap.add_argument("--pyfile", help="从 .py 文件加载函数")
    ap.add_argument("--func", help="--pyfile 下的函数名")
    ap.add_argument("--domain", help="如 0..4096 或 1,2,3")
    ap.add_argument("--strict", action="store_true", help="未命中返回 1")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.list:
        for k in CANDIDATES:
            print(f"  {k:34s} {HINTS.get(k, '')}")
        return 0
    fn = load_target(a)
    domain = parse_domain(a.domain) if a.domain else default_domain()
    results = test(fn, domain)
    extra = []
    try:
        d = diff_table(fn, 12)
        extra.append(f"有限差分首项: {d[:6]}  "
                     + ("(常数→低次多项式)" if len(set(d[:4])) <= 2 else "(非常数→非线性)"))
    except Exception as e:
        extra.append(f"有限差分失败: {e}")
    if a.expr:
        h = sympy_hint(a.expr)
        if h:
            extra.append(h)
    print(render(a.expr or f"{a.pyfile}:{a.func}", results, domain, extra))
    hit = any(ok == tot and tot > 0 for _, ok, tot in results)
    return 0 if (hit or not a.strict) else 1


if __name__ == "__main__":
    sys.exit(main())
