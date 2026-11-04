#!/usr/bin/env python3
"""board.py —— 预算表合流（D6）：分值 × 时间 × 熔断 → 一条"接下来做哪题"的决策

动机（复盘）：两张表各管一半——`budget.py` 管"无进展上限"，`scheduler.py` 管"并行与收益密度"，
`thrash.py` 管"同族熔断"。真正要回答的只有一个问题：**下一小时投在哪**。

本工具把三者合成一张表：
    density = 分值 / (已投分钟 + 1 + 8×无进展次数)   ← 便宜且顺的先吃，卡住的自动降权
    action  = continue | switch | stop
      stop   ：已解/已放弃/同族 BLOCK
      switch ：无进展次数 ≥ 分值对应的 stall 上限
      continue：其它

用法:
    b = Board()
    b.open("A", score=800, family="integral")
    b.tick("A", minutes=25, stall=True, note="平衡率 0.31")
    b.plan()        # 按 density 排序、自动剔除 stop 项
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

try:
    from budget import limit_for
except Exception:                       # 独立运行时的兜底
    def limit_for(score):
        for k in (300, 500, 800, 1000):
            if score <= k:
                return {300: 6, 500: 9, 800: 12, 1000: 16}[k]
        return 16


class Board:
    def __init__(self, path=None, blocked_families=()):
        self.items = {}
        self.blocked = set(blocked_families)
        self.path = Path(path).expanduser() if path else None

    def open(self, code, score, family=None):
        self.items[code] = {"score": score, "family": family or code,
                            "minutes": 0.0, "stalls": 0,
                            "limit": limit_for(score), "status": "open", "notes": []}
        return self.items[code]

    def tick(self, code, minutes=0.0, stall=False, note=""):
        t = self.items[code]
        t["minutes"] += minutes
        if stall:
            t["stalls"] += 1
        if note:
            t["notes"].append(note)
        return t

    def close(self, code, status="solved"):
        self.items[code]["status"] = status

    def block_family(self, family):
        self.blocked.add(family)

    def decide(self, code):
        t = self.items[code]
        if t["status"] in ("solved", "abandon"):
            return {"action": "stop", "why": f"已{t['status']}"}
        if t["family"] in self.blocked:
            return {"action": "stop", "why": f"同族 {t['family']} 已熔断（换族）"}
        if t["stalls"] >= t["limit"]:
            return {"action": "switch", "why": f"无进展 {t['stalls']}/{t['limit']} 达上限"}
        return {"action": "continue", "why": f"无进展 {t['stalls']}/{t['limit']}"}

    def plan(self):
        rows = []
        for code, t in self.items.items():
            d = self.decide(code)
            if d["action"] == "stop":
                continue
            density = t["score"] / (t["minutes"] + 1.0 + 8.0 * t["stalls"])
            rows.append({"code": code, "density": round(density, 2),
                         "score": t["score"], "minutes": round(t["minutes"], 1),
                         "action": d["action"], "why": d["why"]})
        rows.sort(key=lambda r: (-r["density"], r["action"] != "continue"))
        return rows

    def status(self):
        out = []
        for code, t in self.items.items():
            d = self.decide(code)
            out.append({"code": code, "score": t["score"], "min": round(t["minutes"], 1),
                        "stall": f"{t['stalls']}/{t['limit']}", "action": d["action"]})
        return out

    def save(self):
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self.items, ensure_ascii=False, indent=1))


def selftest():
    print("[selftest] 预算表合流（分值×时间×熔断）")
    ok_all = True
    b = Board()
    b.open("cheap", score=300, family="misc")
    b.open("mid", score=600, family="crypto")
    b.open("hard", score=1000, family="integral")
    b.tick("cheap", minutes=2)
    b.tick("mid", minutes=30)
    b.tick("hard", minutes=5, stall=True)
    plan = b.plan()
    # 1) 便宜的被排到最前（density 高）
    ok_all &= plan[0]["code"] == "cheap"
    print(f"  排序第一={plan[0]['code']} density={plan[0]['density']}")
    # 2) stall 达上限 → switch
    for _ in range(20):
        b.tick("hard", stall=True)
    d = b.decide("hard")
    ok_all &= d["action"] == "switch"
    print(f"  达上限判定={d['action']}（{d['why']}）")
    # 3) 同族熔断 → stop 且从计划中剔除
    b.block_family("crypto")
    ok_all &= b.decide("mid")["action"] == "stop"
    ok_all &= all(r["code"] != "mid" for r in b.plan())
    print(f"  同族熔断剔除={all(r['code'] != 'mid' for r in b.plan())}")
    # 4) 已解 → stop
    b.close("cheap")
    ok_all &= b.decide("cheap")["action"] == "stop"
    print(f"  已解项 stop={b.decide('cheap')['action']}")
    # 5) 与 budget.py 的 stall 上限一致
    from budget import limit_for as lf
    ok_all &= b.items["hard"]["limit"] == lf(1000)
    print(f"  上限与 budget.py 一致={b.items['hard']['limit'] == lf(1000)}")
    print("[selftest]", "全绿" if ok_all else "失败")
    return 0 if ok_all else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    sys.exit(selftest())
