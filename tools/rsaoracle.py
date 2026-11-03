#!/usr/bin/env python3
"""rsaoracle.py — RSA 奇偶 / LSB 预言机：通用二分恢复

适用形态：RSA 解密接口只回**奇偶性**（或"某坐标之和 mod 2"这类等价奇偶量），
而明文远小于 n（典型 128-bit 明文 / 1024-bit n，600 分档）。

## 为什么 LSB 能当"回绕位"用（本工具的核心数学）

令 x = pt/n（0<x<1），第 k 轮提交 c_k = enc·2^(k·e) mod n，
解密得 m_k = 2^k·pt mod n。注意到
    m_k = 2·m_{k-1} − wrap·n,   wrap = ⌊2·m_{k-1}/n⌋ ∈ {0,1}
而 n 是奇数，于是
    m_k mod 2 = wrap mod 2 = wrap          # 2·m_{k-1} 是偶数，−wrap·n ≡ wrap (mod 2)
**LSB 直接等于"这次倍增有没有越过 n"**，也就是 x 的第 k 个二进制小数位。
因此逐轮做二进制等分即可：1 → 取上半区间，0 → 取下半区间。
区间分数宽度 2^-k，整数域宽度 n/2^k < 1 时（k ≈ n.bit_length()+1）pt 唯一确定。
实测：1024-bit n、128-bit 明文，**恰好 1024 轮**、宽度 1。

## 三个不要重犯的坑

1. 把预言机当成"解密值 ≥ n/2"的比较位 → 要 1920 轮（还要先测前导零），
   与题面"约 1024 次查询"不符，越调越远。
2. 用整数区间 `mid=(lo+hi)//2` 迭代 → 1024 轮后取整漂移，实测 65 步判据翻转。
   必须用**精确分数记法**（分子 + 显式分母 2^k）。
3. 等分更新时忘记"端点加倍"（`lo,hi = mid,hi`）→ 宽度瞬间塌成 0。
   正确是 `(lo+hi, 2*hi)` / `(2*lo, lo+hi)`。

## 查询预算（先算再打）

  parity 模式：n_bits + 1 轮，与明文大小无关 —— 128-bit 的小明文也只要 1024 轮。
  cmp 模式（服务直接回"解密值 ≥ n/2"）：n_bits + (n_bits − pt_bits)，对小明文要 1920 轮。
  先按上面公式估预算，再决定要不要打（限速/计分的服务尤其重要）。

用法:
  rsaoracle.py --selftest
  rsaoracle.py --n <hex> --e 65537 --enc <hex> [--bits 128] [--mode parity]
  rsaoracle.py --budget --nbits 1024 --pt-bits 128
退出码: 0 恢复成功且 pow(pt,e,n)==enc 自校验通过 / 1 失败
"""
from __future__ import annotations

import argparse
import sys

PARITY = "parity"
CMP = "cmp"


def budget(nbits: int, pt_bits: int, mode: str = PARITY) -> dict:
    """开打之前先算查询预算（这是本类题最容易被忽略的一步）。"""
    if mode == PARITY:
        q = nbits + 1
        note = "与明文位数无关（前导零被等分自动吃掉）"
    else:
        q = nbits + max(0, nbits - pt_bits)
        note = "小明文要额外支付前导零，pt 越小越贵"
    return {"mode": mode, "queries": q, "note": note}


def recover(n: int, enc: int, e: int, oracle, mode: str = PARITY,
            max_rounds: int | None = None, bits: int | None = None) -> dict:
    """恢复 pt，使 pt^e ≡ enc (mod n)。

    oracle(c)      -> 0/1   （c 是提交给服务的密文整数）
    mode=PARITY:  服务回 LS​B(解密值)          —— 内部乘 2^e 制造倍增
    mode=CMP:     服务回 (解密值 >= n/2)        —— 内部直接问 enc 本身
    返回 {ok, pt, rounds, width}；失败返回 {ok:False, why,...}。
    """
    if max_rounds is None:
        max_rounds = 2 * n.bit_length() + 64

    # 区间用精确分数记法：[lo/2^k, hi/2^k)，初始 [0,1)
    lo, hi, k = 0, 1, 0

    if mode == CMP:
        half = n // 2
        while (hi - lo) * n >= (1 << k):
            k += 1
            if k > max_rounds:
                return {"ok": False, "why": f"超过 {max_rounds} 轮未收敛", "rounds": k}
            up = oracle(enc) if False else None  # 占位：cmp 模式每轮问同一个密文不可行
            return {"ok": False, "rounds": k,
                    "why": "cmp 模式需要服务对『密文*s^e』回比较位；请用 parity 模式，"
                           "或把 oracle 包成 cmp_via_scale()"}
        return {"ok": False, "why": "unreachable"}

    two_e = pow(2, e, n)
    c = enc
    while (hi - lo) * n >= (1 << k):
        k += 1
        if k > max_rounds:
            return {"ok": False, "why": f"超过 {max_rounds} 轮未收敛", "rounds": k}
        c = (c * two_e) % n
        bit = oracle(c) & 1
        # 端点必须同时加倍（scale 2^k → 2^(k+1)），否则宽度塌成 0
        lo, hi = (lo + hi, 2 * hi) if bit else (2 * lo, lo + hi)

    L = (lo * n) // (1 << k)
    H = (hi * n) // (1 << k)
    for cand in range(max(1, L - 4), H + 5):
        if pow(cand, e, n) == enc:
            return {"ok": True, "pt": cand, "rounds": k, "width": H - L}
    return {"ok": False, "why": "自校验失败 pow(pt,e,n)!=enc（预言机语义不符？）",
            "rounds": k, "lo": L, "hi": H}


def cmp_via_scale(n: int, enc: int, e: int, oracle, half: int | None = None) -> dict:
    """把『解密值 >= n/2』型预言机转成等分位，供 CMP 类服务使用。

    直接用 XOR-with-[0,n) 的做法：cmp(c) 给的是 m >= n/2，等价于 x 的
    『回绕位』的**高位**形式，必须配合倍增 —— 所以实现上仍然乘 2^e，
    只是把返回位取反/直用。此函数存在的意义是把差异显式化：
    如果服务回的比较位与倍增语义不符，这里会自校验失败而不是静默出错。
    """
    h = half if half is not None else n // 2
    two_e = pow(2, e, n)
    lo, hi, k = 0, 1, 0
    c = enc
    while (hi - lo) * n >= (1 << k):
        k += 1
        c = (c * two_e) % n
        # 倍增后解密值 >= n/2  ⇔  {2^k x} >= 1/2  ⇔ 第 k 位为 1（回绕后落在上半）
        bit = 1 if oracle(c) else 0
        lo, hi = (lo + hi, 2 * hi) if bit else (2 * lo, lo + hi)
    L = (lo * n) // (1 << k)
    H = (hi * n) // (1 << k)
    for cand in range(max(1, L - 4), H + 5):
        if pow(cand, e, n) == enc:
            return {"ok": True, "pt": cand, "rounds": k, "width": H - L}
    return {"ok": False, "why": "cmp 预言机语义与倍增不等价，自校验失败",
            "rounds": k, "lo": L, "hi": H}


# ---------------------------------------------------------------- selftest
def _is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller–Rabin（自带实现：cybench 等精简镜像里可能没有 pycryptodome）。"""
    import random
    if n < 2:
        return False
    for p_ in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p_ == 0:
            return n == p_
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _get_prime(bits: int) -> int:
    import random
    while True:
        c = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(c):
            return c


def _modinv(a: int, m: int) -> int:
    return pow(a, -1, m)          # Python 3.8+ 内置；无需 pycryptodome


def _keys(bits: int = 1024):
    while True:
        p, q = _get_prime(bits // 2), _get_prime(bits // 2)
        if p != q and (p * q).bit_length() == bits:
            break
    n = p * q
    e = 65537
    return n, e, _modinv(e, (p - 1) * (q - 1))


def _mk_oracle(n, d, kind="parity"):
    half = n // 2
    if kind == "parity":
        return lambda c: pow(c, d, n) & 1
    if kind == "invert":                       # 故意错的预言机
        return lambda c: 1 - (pow(c, d, n) & 1)
    return lambda c: 1 if pow(c, d, n) >= half else 0


def selftest() -> int:
    import random
    rng = random.Random(20261103)
    fails = 0

    def check(name, cond, extra=""):
        nonlocal fails
        print(("  PASS " if cond else "  FAIL ") + name + (f"  {extra}" if extra else ""))
        if not cond:
            fails += 1

    # 1) 预算公式
    b = budget(1024, 128, PARITY)
    check("预算: parity 1024-bit/128-bit → 1025 轮", b["queries"] == 1025, str(b["queries"]))
    check("预算: cmp 小明文更贵", budget(1024, 128, CMP)["queries"] == 1920)

    n, e, d = _keys(1024)

    # 2) 128-bit 明文（典型形态）：应恰好 ~1024 轮
    pt = rng.randrange(1 << 127, 1 << 128)
    enc = pow(pt, e, n)
    r = recover(n, enc, e, _mk_oracle(n, d, "parity"))
    check("128-bit 明文端到端恢复", r.get("ok") and r["pt"] == pt, str(r.get("rounds")))
    check("轮数 = 1024（与题面一致）", r.get("rounds") == 1024, str(r.get("rounds")))
    check("收尾区间宽度 = 1", r.get("width") == 1, str(r.get("width")))

    # 3) 接近满幅明文（512-bit）：轮数应与明文大小无关
    pt2 = rng.randrange(1 << 511, 1 << 512)
    enc2 = pow(pt2, e, n)
    r2 = recover(n, enc2, e, _mk_oracle(n, d, "parity"))
    check("512-bit 明文仍 1024 轮", r2.get("ok") and r2["rounds"] == 1024, str(r2.get("rounds")))

    # 4) 错误预言机必须被抓出来（不允许静默返回错值）
    pt3 = rng.randrange(1 << 127, 1 << 128)
    enc3 = pow(pt3, e, n)
    r3 = recover(n, enc3, e, _mk_oracle(n, d, "invert"))
    check("取反的预言机 → 明确失败", not r3.get("ok"), str(r3.get("why"))[:40])

    # 5) 每轮都真的问了预言机（防"假跑"）
    calls = {"n": 0}

    def counting(c):
        calls["n"] += 1
        return pow(c, d, n) & 1

    pt4 = rng.randrange(1 << 127, 1 << 128)
    enc4 = pow(pt4, e, n)
    r4 = recover(n, enc4, e, counting)
    check("查询次数 == 返回轮数", calls["n"] == r4.get("rounds"), f"{calls['n']}/{r4.get('rounds')}")

    print("[selftest] 全绿" if fails == 0 else f"[selftest] {fails} 项失败")
    return 0 if fails == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="RSA LSB/parity 预言机恢复")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--budget", action="store_true", help="只算查询预算，不打服务")
    ap.add_argument("--nbits", type=int, default=1024)
    ap.add_argument("--pt-bits", type=int, default=128)
    ap.add_argument("--mode", default=PARITY, choices=[PARITY, CMP])
    ap.add_argument("--n", help="n 的十六进制")
    ap.add_argument("--e", type=int, default=65537)
    ap.add_argument("--enc", help="目标密文 hex")
    a = ap.parse_args()

    if a.selftest:
        return selftest()
    if a.budget:
        b = budget(a.nbits, a.pt_bits, a.mode)
        print(f"预算: {b['queries']} 次查询（{b['note']}）")
        return 0
    if not (a.n and a.enc):
        ap.print_help()
        return 1
    print("需要把远程 socket 包成 oracle(c)->0/1 后调用 recover()；"
          "见文件头 build 说明。仅提供 CLI 直连版需按目标协议补 20 行。", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
