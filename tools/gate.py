#!/usr/bin/env python3
"""gate.py —— 宣告闸门（E1 自校验 + E2 形态校验 + 熔断）

动机（复盘）：一轮出现 9 次盲提交（单题 90 秒内连发 6 次）。根因不是"没找到答案"，
而是**把猜测当结论直接送出**。本工具强制：任何 flag 必须先过验证器，再谈提交。

用法（库）:
    g = Gate()
    g.add_check("reencrypt", lambda: (key_matches_oracle, "3/3 样本一致"))
    g.check_format_from_samples(["flag{...}"])
    g.verify("flag{...}")          # -> {"ok": bool, "checks": [...]}
    g.record_attempt(False)        # 连续 2 次失败 → 熔断，后续 verify 直接拒
CLI:
    python3 gate.py --selftest
退出码: 0 通过 / 1 拒绝
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path


class Gate:
    def __init__(self, journal: str | None = None, max_consecutive_fail=2):
        self.checks = []            # [(name, fn)]  fn() -> (bool, evidence)
        self.fmt = None             # {"prefix":..., "charset":..., "len":...}
        self.consecutive_fail = 0
        self.blocked = False
        self.history = []
        self.journal = Path(journal) if journal else None
        if self.journal:
            self.journal.parent.mkdir(parents=True, exist_ok=True)

    # ---------------- 验证器注册 ----------------
    def add_check(self, name, fn):
        self.checks.append((name, fn))
        return self

    def check_format_from_samples(self, samples, extra_charset=""):
        """从已知合法 flag 样本推断形态：前缀 + 字符集 + 长度范围"""
        if not samples:
            return None
        m = re.match(r"^([A-Za-z0-9_]{2,12})\{", samples[0])
        prefix = m.group(1) if m else None
        body = [s[s.index("{") + 1:-1] for s in samples if "{" in s and s.endswith("}")]
        charset = set("".join(body)) if body else set()
        lens = [len(b) for b in body]
        self.fmt = {"prefix": prefix,
                    "charset": "".join(sorted(charset)) + extra_charset,
                    "len_min": min(lens) if lens else 0,
                    "len_max": max(lens) if lens else 10 ** 6}
        return self.fmt

    def _check_format(self, cand: str):
        if not self.fmt:
            return True, "未设形态（跳过）"
        if self.fmt["prefix"] and not cand.startswith(self.fmt["prefix"] + "{"):
            return False, f"前缀不符（期望 {self.fmt['prefix']}{{）"
        if not cand.endswith("}"):
            return False, "缺少右花括号"
        body = cand[cand.index("{") + 1:-1] if "{" in cand else cand
        bad = [c for c in body if c not in self.fmt["charset"]]
        if bad:
            return False, f"含非法字符 {sorted(set(bad))[:5]}"
        if not (self.fmt["len_min"] <= len(body) <= self.fmt["len_max"]):
            return False, f"长度 {len(body)} 越界"
        return True, "形态通过"

    # ---------------- 主验证 ----------------
    def verify(self, claim: str, skip_format=False):
        if self.blocked:
            return {"ok": False, "checks": [], "reason": "熔断：连续失败已达上限，停止盲试"}
        results = []
        if not skip_format:
            ok, ev = self._check_format(claim)
            results.append({"name": "format", "ok": ok, "evidence": ev})
            if not ok:
                self._log(claim, results, False)
                return {"ok": False, "checks": results}
        for name, fn in self.checks:
            try:
                ok, ev = fn(claim) if fn.__code__.co_argcount else fn()
            except Exception as e:                      # 验证器自身异常 = 不通过
                ok, ev = False, f"验证器异常 {type(e).__name__}: {e}"
            results.append({"name": name, "ok": bool(ok), "evidence": ev})
            if not ok:
                self._log(claim, results, False)
                return {"ok": False, "checks": results}
        self._log(claim, results, True)
        return {"ok": True, "checks": results}

    def record_attempt(self, ok: bool):
        self.consecutive_fail = 0 if ok else self.consecutive_fail + 1
        if self.consecutive_fail >= 2:
            self.blocked = True
        return self.blocked

    def _log(self, claim, results, ok):
        rec = {"claim": claim[:80], "ok": ok, "checks": results}
        self.history.append(rec)
        if self.journal:
            with self.journal.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def selftest():
    print("[selftest] 宣告闸门")
    ok_all = True
    # 1) 形态推断
    g = Gate()
    fmt = g.check_format_from_samples(["flag{abc123}", "flag{deadbeef}"])
    good = fmt["prefix"] == "flag" and "x" not in fmt["charset"]
    ok_all &= good
    print(f"  形态推断={fmt} {'OK' if good else 'FAIL'}")
    # 2) 验证器：模拟"密钥对拍"验证器
    secret_key = 42
    g.add_check("reencrypt", lambda claim: (f"k={secret_key}" in claim,
                                            "重加密 3/3 一致" if f"k={secret_key}" in claim else "不一致"))
    r1 = g.verify("flag{k=42}", skip_format=True)
    r2 = g.verify("flag{k=41}", skip_format=True)
    ok_all &= r1["ok"] and not r2["ok"]
    print(f"  正确断言={r1['ok']} 错误断言={r2['ok']} （期望 True/False）")
    # 3) 格式拒绝：非法字符在验证器之前被拦
    r3 = g.verify("flag{k=42!!}")  # 非法字符应由格式层先拦
    ok_all &= not r3["ok"] and r3["checks"][0]["name"] == "format"
    print(f"  非法字符被格式层拒绝={not r3['ok']}")
    # 4) 熔断
    g2 = Gate()
    g2.add_check("always_no", lambda: (False, "不应答"))
    g2.record_attempt(False); g2.record_attempt(False)
    r4 = g2.verify("flag{x}", skip_format=True)
    ok_all &= (not r4["ok"]) and "熔断" in r4.get("reason", "")
    print(f"  连续 2 次失败后熔断={r4.get('reason','')[:20]}")
    # 5) 验证器异常不等于通过
    g3 = Gate(); g3.add_check("boom", lambda: 1 / 0)
    r5 = g3.verify("flag{y}", skip_format=True)
    ok_all &= not r5["ok"]
    print(f"  验证器异常按不通过处理={not r5['ok']}")
    print("[selftest]", "全绿" if ok_all else "失败")
    return 0 if ok_all else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest or True:
        sys.exit(selftest())
