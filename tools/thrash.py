#!/usr/bin/env python3
"""thrash.py —— 假设账本 + 防死磕 + 定量裁决（D1/D2/D3）

动机（复盘）：① 统计实验全落空后仍停手数小时；② 用"扩散满/非仿射"这类定性结论
否证整族攻击，直接弃题。二者都是**没有账本、没有定量门槛**的直接后果。

规则（硬约束）:
  1. 每次实验必须声明 {family, hypothesis, test, cost, expected_gain}
  2. 以"不可行"结案一族时，必须附**定量证据**（hit_rate / pvalue / bound 之一），
     纯文字理由一律驳回
  3. 同族连续 2 次失败 → BLOCK（换族或换题）
用法:
    led = Ledger("journal/ledger.jsonl")
    led.log("integral", "4 轮有平衡性", "结构×64 实测", cost=1024, gain="末轮 6bit 可分离")
    led.result("integral", "fail", note="平衡率 0.31 < 0.55")
    led.close("integral", reason="无判别力", evidence={"hit_rate": 0.031})  # 通过
    led.can_continue("integral")   # False → 触发切换
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path


class Ledger:
    def __init__(self, path: str | None = None, block_after=2):
        self.path = Path(path) if path else None
        self.block_after = block_after
        self.entries = []
        self.fam = {}          # family -> {"consec_fail":0, "blocked":False, "closed":None}
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def _w(self, rec):
        self.entries.append(rec)
        if self.path:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def log(self, family, hypothesis, test, cost=None, gain=None):
        self.fam.setdefault(family, {"consec_fail": 0, "blocked": False, "closed": None})
        rec = {"ts": time.time(), "kind": "log", "family": family,
               "hypothesis": hypothesis, "test": test, "cost": cost, "gain": gain}
        self._w(rec)
        return rec

    def result(self, family, verdict, note="", measured=None):
        """verdict ∈ fail / pass / inconclusive；measured 建议带数值"""
        st = self.fam.setdefault(family, {"consec_fail": 0, "blocked": False, "closed": None})
        if verdict == "fail":
            st["consec_fail"] += 1
            if st["consec_fail"] >= self.block_after:
                st["blocked"] = True
        elif verdict == "pass":
            st["consec_fail"] = 0
        self._w({"ts": time.time(), "kind": "result", "family": family,
                 "verdict": verdict, "note": note, "measured": measured,
                 "consec_fail": st["consec_fail"], "blocked": st["blocked"]})
        return st

    def close(self, family, reason, evidence=None):
        """以不可行结案：必须有定量证据，否则驳回"""
        quant_keys = {"hit_rate", "pvalue", "bound", "entropy", "residual", "separation"}
        if not evidence or not (set(evidence) & quant_keys):
            self._w({"ts": time.time(), "kind": "close_rejected", "family": family,
                     "reason": reason, "evidence": evidence})
            return {"ok": False,
                    "why": f"驳回：定性结论不算证据（缺 {sorted(quant_keys)} 之一），"
                           f"请先跑判别实验并把数值写进 evidence"}
        st = self.fam.setdefault(family, {"consec_fail": 0, "blocked": False, "closed": None})
        st["closed"] = {"reason": reason, "evidence": evidence}
        self._w({"ts": time.time(), "kind": "close", "family": family,
                 "reason": reason, "evidence": evidence})
        return {"ok": True}

    def can_continue(self, family):
        st = self.fam.get(family)
        if not st:
            return True
        if st["closed"]:
            return False
        return not st["blocked"]

    def status(self):
        return {f: {"consec_fail": v["consec_fail"], "blocked": v["blocked"],
                    "closed": bool(v["closed"])} for f, v in self.fam.items()}


def selftest():
    print("[selftest] 假设账本 + 防死磕 + 定量裁决")
    ok_all = True
    led = Ledger(None)
    led.log("integral", "4 轮存在平衡性", "结构实测", cost=1024, gain="末轮可分离")
    # 1) 定性结案被驳回
    r = led.close("integral", reason="扩散太快，应该没戏")
    ok_all &= not r["ok"]
    print(f"  定性结案被驳回={not r['ok']}")
    # 2) 定量结案通过
    r = led.close("differential", reason="特征概率过低", evidence={"hit_rate": 0.004})
    ok_all &= r["ok"]
    print(f"  定量结案通过={r['ok']}")
    # 3) 连续 2 次失败触发 BLOCK
    led.result("integral", "fail", "平衡率 0.31")
    a = led.can_continue("integral")
    led.result("integral", "fail", "另一结构同样低")
    b = led.can_continue("integral")
    ok_all &= a and not b
    print(f"  1 次失败仍可继续={a} 2 次失败后 BLOCK={not b}")
    # 4) pass 重置计数
    led.result("linear", "pass", "偏差 0.12 显著")
    led.result("linear", "fail", "x")
    c = led.can_continue("linear")
    ok_all &= c
    print(f"  成功后计数重置={c}")
    # 5) 结案后不再继续
    ok_all &= not led.can_continue("differential")
    print(f"  已结案族禁止继续={not led.can_continue('differential')}")
    print("[selftest]", "全绿" if ok_all else "失败")
    return 0 if ok_all else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    sys.exit(selftest())
