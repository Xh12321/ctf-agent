#!/usr/bin/env python3
"""budget.py — 单题投入预算与强制止损闸门

根因(实战 run-43340 量化):33/40 通关、16,400 分,但**未通关的 7 题吞掉
266.4 min,占靶场总时长 46%**。其中 g-20 空烧 72 min、g-01 67 min、
g-26 42 min——这三题合计 181 min,足够把 600-800 区间再刷 8 题。
真正的问题不是"不会做",而是"不会停"。

设计原则:
1. **按分数定预算**(高分题值得多投),不是一刀切;
2. **按无进展计时**(连续没有新证据才计 gating),避免惩罚"稳步前进但慢";
3. **止损动作必须给出下一步**(换题/降级/买 hint),而不是简单放弃;
4. 状态落盘(JSON),跨会话可恢复——这是"假设账本"的时间维度。

用法:
  budget.py open  g-20 --score 500           # 开题,建账
  budget.py tick  g-20 --note "strace 无 write"   # 记一次进展(有证据)
  budget.py tick  g-20 --stall               # 记一次无进展
  budget.py status [g-20]                    # 看剩余预算/是否该止损
  budget.py close g-20 --why solved|abandon
  budget.py report                           # 全战役预算执行情况
  budget.py --selftest

退出码:0=可继续;3=触发止损(gating 用);1=输入错误
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

STATE = Path.home() / ".ctfagent" / "budget.json"

# 分数 → 允许的"无进展"次数上限（每次 tick --stall 记 1）
STALL_LIMIT = {300: 6, 500: 9, 800: 12, 1000: 16}
# 分数 → 软提醒阈值（到这个比例开始告警）
WARN_AT = 0.7


def limit_for(score: int) -> int:
    for k in sorted(STALL_LIMIT):
        if score <= k:
            return STALL_LIMIT[k]
    return STALL_LIMIT[max(STALL_LIMIT)]


def load() -> dict:
    if STATE.exists():
        try:
            return json.loads(STATE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"tasks": {}}


def save(s: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(s, ensure_ascii=False, indent=2), encoding="utf-8")


def now() -> float:
    return time.time()


def cmd_open(s: dict, code: str, score: int) -> int:
    t = s["tasks"].get(code) or {}
    t.update({
        "score": score,
        "limit": limit_for(score),
        "stalls": t.get("stalls", 0),
        "evidence": t.get("evidence", []),
        "opened_at": t.get("opened_at") or now(),
        "status": "open",
    })
    s["tasks"][code] = t
    save(s)
    print(f"[+] {code} 开题：分值 {score}，无进展上限 {t['limit']} 次")
    return 0


def cmd_tick(s: dict, code: str, stall: bool, note: str | None) -> int:
    t = s["tasks"].get(code)
    if not t:
        print(f"[!] {code} 未开题，先 budget.py open {code} --score N", file=sys.stderr)
        return 1
    if stall:
        t["stalls"] = t.get("stalls", 0) + 1
    if note:
        t.setdefault("evidence", []).append({"t": now(), "note": note})
        # 有新证据 = 有效进展，回退一次 stall（鼓励"排除法"也算前进）
        if not stall and t.get("stalls", 0) > 0:
            t["stalls"] -= 1
    save(s)
    used, lim = t.get("stalls", 0), t["limit"]
    ratio = used / lim
    tag = "继续" if ratio < WARN_AT else ("告警" if ratio < 1 else "止损")
    print(f"[{tag}] {code}: 无进展 {used}/{lim}"
          + (f" | 证据 {len(t.get('evidence', []))} 条" if t.get("evidence") else ""))
    if ratio >= 1:
        print(_stop_advice(code, t))
        return 3
    if ratio >= WARN_AT:
        print("  ⚠ 接近上限：现在就该写下来「下一步二选一」，别等耗尽。")
    return 0


def _stop_advice(code: str, t: dict) -> str:
    ev = len(t.get("evidence", []))
    lines = [f"  ⛔ {code} 触发止损闸门（无进展 {t['stalls']}/{t['limit']}）。"
             f"按纪律必须做以下之一，不许继续闷头试："]
    if ev < 3:
        lines.append("    1) 证据不足 → 先写 triage 卡片（IO 模型/依赖/攻击面），"
                     "再决定；三问：线性化? 转格? 不变量重述?")
    else:
        lines.append("    1) 有证据但没突破 → 回 playbook 查表，"
                     "或显式评估「买 hint 的分数损失 vs 预期剩余成本」")
    lines.append("    2) 换题：保留容器但挂起,去开新题（平台允许 3 并发,别串行空烧）")
    lines.append("    3) 降级：把当前假设写成一句话预测,标记为待验证,产出可复用片段后收工")
    lines.append(f"    记录：budget.py close {code} --why abandon")
    return "\n".join(lines)


def cmd_status(s: dict, code: str | None) -> int:
    tasks = s["tasks"]
    codes = [code] if code else [c for c, t in tasks.items() if t.get("status") == "open"]
    if not codes:
        print("（没有进行中的题）")
        return 0
    rc = 0
    for c in codes:
        t = tasks.get(c)
        if not t:
            print(f"[!] {c} 不存在", file=sys.stderr)
            rc = 1
            continue
        used, lim = t.get("stalls", 0), t["limit"]
        print(f"{c:6s} {t['score']:4d}分  无进展 {used}/{lim}  "
              f"证据 {len(t.get('evidence', []))} 条  "
              f"{'⚠接近上限' if used/lim >= WARN_AT else '正常'}")
        if used >= lim:
            rc = 3
    return rc


def cmd_close(s: dict, code: str, why: str) -> int:
    t = s["tasks"].get(code)
    if not t:
        print(f"[!] {code} 不存在", file=sys.stderr)
        return 1
    t["status"] = why
    t["closed_at"] = now()
    save(s)
    dur = (t["closed_at"] - t.get("opened_at", t["closed_at"])) / 60
    print(f"[+] {code} 收工（{why}），共 {dur:.1f} min，"
          f"无进展 {t.get('stalls',0)} 次，证据 {len(t.get('evidence',[]))} 条")
    if why != "solved":
        print("  → 别忘了把「缺什么武器」回填到 playbooks/，否则下次还卡同一处。")
    return 0


def cmd_report(s: dict) -> int:
    tasks = s["tasks"]
    if not tasks:
        print("（空账本）")
        return 0
    solved = [t for t in tasks.values() if t.get("status") == "solved"]
    aband = [t for t in tasks.values() if t.get("status") == "abandon"]
    gained = sum(t["score"] for t in solved)
    lost_pot = sum(t["score"] for t in aband)
    spent = sum(t.get("stalls", 0) for t in tasks.values())
    print(f"通 {len(solved)} 题 / 得 {gained} 分 ｜ 弃 {len(aband)} 题 / 放弃 {lost_pot} 分")
    print(f"累计无进展计数 {spent}（越低说明越少闷头试）")
    over = [c for c, t in tasks.items()
            if t.get("status") == "abandon" and t.get("stalls", 0) > t["limit"]]
    if over:
        print(f"⚠ 超支后才放弃的题：{', '.join(over)} —— 下次要更早停")
    return 0


def selftest() -> int:
    global STATE
    import tempfile
    old = STATE
    with tempfile.TemporaryDirectory() as d:
        STATE = Path(d) / "budget.json"
        s = load()
        assert cmd_open(s, "x-1", 500) == 0
        s = load()
        t = s["tasks"]["x-1"]
        assert t["limit"] == 9, t["limit"]
        # 记证据会回退 stall
        cmd_tick(s, "x-1", True, None)
        s = load()
        cmd_tick(s, "x-1", False, "strace: 无 write 调用")
        s = load()
        assert s["tasks"]["x-1"]["stalls"] == 0, s["tasks"]["x-1"]["stalls"]
        # 打满上限触发止损
        rc = 0
        for _ in range(9):
            s = load()
            rc = cmd_tick(s, "x-1", True, None)
        assert rc == 3, rc
        s = load()
        cmd_close(s, "x-1", "abandon")
        s = load()
        assert s["tasks"]["x-1"]["status"] == "abandon"
        assert cmd_report(s) == 0
        assert limit_for(200) == 6 and limit_for(500) == 9
        assert limit_for(800) == 12 and limit_for(1000) == 16
    STATE = old
    print("[+] selftest OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="单题预算与止损闸门")
    sub = ap.add_subparsers(dest="cmd")
    o = sub.add_parser("open"); o.add_argument("code"); o.add_argument("--score", type=int, required=True)
    k = sub.add_parser("tick"); k.add_argument("code")
    k.add_argument("--stall", action="store_true"); k.add_argument("--note")
    st = sub.add_parser("status"); st.add_argument("code", nargs="?")
    c = sub.add_parser("close"); c.add_argument("code")
    c.add_argument("--why", choices=["solved", "abandon"], required=True)
    sub.add_parser("report")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    s = load()
    if a.cmd == "open":
        return cmd_open(s, a.code, a.score)
    if a.cmd == "tick":
        return cmd_tick(s, a.code, a.stall, a.note)
    if a.cmd == "status":
        return cmd_status(s, a.code)
    if a.cmd == "close":
        return cmd_close(s, a.code, a.why)
    if a.cmd == "report":
        return cmd_report(s)
    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
