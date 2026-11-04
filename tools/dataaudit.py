#!/usr/bin/env python3
"""dataaudit.py —— 数据假设审计 + 受约束重采样（C10 / C11）

动机（复盘）：
  · 一条 ROP 链反复 SIGSEGV，最后发现二进制里的 "/bin/sh" 后面**没有 NUL**，
    execve 实际拿到的是 "/bin/sh-cFailed..." → 静默失败。传进 syscall 的字符串从未验真。
  · 另一条 payload 含 0x0a 被行协议吃掉，手工重试三次才想到"带约束随机"。

两个入口：
  audit_cstring(blob, off)     字符串是否真的以 NUL 结束？有效值是什么？风险等级
  audit_payload(payload, cons) 载荷是否满足行协议/字符集/长度约束（逐条给理由）
  satisfy(gen, cons, tries)    受约束重采样：反复生成直到满足全部约束，返回载荷+尝试数

用法:
    audit_cstring(b"/bin/sh-cFailed\\x00", 0)      → risk=HIGH（未在预期长度处终止）
    satisfy(make_payload, [no_newline, printable]) → (payload, attempts)
"""
from __future__ import annotations

import argparse
import re
import sys


def audit_cstring(blob: bytes, offset: int = 0, expect: bytes | None = None):
    """检查某处的 C 字符串是否可靠；expect 为"打算传入的值" """
    tail = blob[offset:]
    nul = tail.find(b"\x00")
    terminated = nul >= 0
    effective = tail[:nul] if terminated else tail
    out = {"terminated": terminated, "effective": effective,
           "length": len(effective), "risk": "LOW", "why": ""}
    if not terminated:
        out["risk"] = "HIGH"
        out["why"] = "未在同一段内找到 NUL，syscall 会继续读后面的字节"
    if expect is not None:
        out["expected"] = expect
        if effective != expect:
            out["risk"] = "HIGH"
            out["why"] = (f"实际值 {effective!r} ≠ 预期 {expect!r}"
                          f"（差在 {effective[len(expect):]!r}）")
    return out


def audit_payload(payload: bytes, constraints=()):
    """constraints: 可调用列表，每个返回 (bool, 说明)"""
    risks = []
    for c in constraints:
        ok, why = c(payload)
        if not ok:
            risks.append(why)
    return {"ok": not risks, "risks": risks, "len": len(payload)}


# --- 常用约束（可组合）
def no_byte(b):
    return lambda p: (b not in p, f"含禁止字节 {b:#04x}")


def printable(p):
    bad = [x for x in p if not (32 <= x <= 126)]
    return (not bad, f"含不可打印字节 {[hex(x) for x in bad[:4]]}")


def max_len(n):
    return lambda p: (len(p) <= n, f"长度 {len(p)} > {n}")


def matches(rx):
    return lambda p: (bool(re.search(rx, p)), f"不匹配 {rx!r}")


def satisfy(gen, constraints, tries=20000, seed=None):
    """受约束重采样：直到全部约束满足；返回 (payload, attempts)；耗尽则抛错"""
    import random
    rng = random.Random(seed)
    for k in range(1, tries + 1):
        p = gen(rng)
        if all(ok for ok, _ in (c(p) for c in constraints)):
            return p, k
    raise RuntimeError(f"{tries} 次重采样仍未满足约束，说明约束不可同时满足或生成器不对")


# ---------------------------------------------------------------------- 自测
def selftest():
    print("[selftest] 数据假设审计 + 受约束重采样")
    ok_all = True
    # 1) /bin/sh 陷阱：无 NUL 终止
    blob = b"/bin/sh\x00" + b"junk"
    good = audit_cstring(blob, 0, expect=b"/bin/sh")
    ok_all &= good["risk"] == "LOW" and good["effective"] == b"/bin/sh"
    trap = b"/bin/sh-cFailed\x00"
    bad = audit_cstring(trap, 0, expect=b"/bin/sh")
    ok_all &= bad["risk"] == "HIGH" and b"Failed" in bad["effective"]
    print(f"  正常串={good['effective']!r} {good['risk']} / 陷阱串={bad['effective']!r} {bad['risk']}")
    print(f"    理由: {bad['why']}")
    # 2) 未终止串
    unt = audit_cstring(b"/bin/sh", 0)
    ok_all &= unt["risk"] == "HIGH" and not unt["terminated"]
    print(f"  未终止串判定={unt['risk']}")
    # 3) 载荷约束
    pay = b"hello\nworld"
    r = audit_payload(pay, [no_byte(0x0A), printable, max_len(32)])
    ok_all &= not r["ok"] and any("0x0a" in s for s in r["risks"])
    print(f"  载荷审计: ok={r['ok']} 风险={r['risks'][0] if r['risks'] else None}")
    # 4) 重采样：生成 8 字节随机载荷，要求可打印且不含换行
    def gen(rng):
        return bytes(rng.randrange(256) for _ in range(8))
    p, n = satisfy(gen, [printable, no_byte(0x0A), no_byte(0x00)], seed=1)
    ok_all &= all(32 <= x <= 126 for x in p) and b"\n" not in p
    print(f"  重采样 {n} 次得 {p!r}（全可打印、无换行/NUL）")
    # 5) 不可满足 → 必须报错而不是死循环
    try:
        satisfy(gen, [printable, no_byte(0x20)], tries=200, seed=1)
        ok = False
    except RuntimeError as e:
        ok = "未满足" in str(e)
    ok_all &= ok
    print(f"  不可满足约束正确报错={ok}")
    print("[selftest]", "全绿" if ok_all else "失败")
    return 0 if ok_all else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--cstring", help="hex 数据")
    ap.add_argument("--offset", type=int, default=0)
    a = ap.parse_args()
    if a.selftest or not a.cstring:
        sys.exit(selftest())
    print(audit_cstring(bytes.fromhex(a.cstring), a.offset))
