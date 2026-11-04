#!/usr/bin/env python3
"""budget.py — 单题投入预算与强制止损闸门

根因(实战 run-43340 量化):33/40 通关、16,400 分,但**未通关的 7 题吞掉
266.4 min,占靶场总时长 46%**。其中三题分别空烧 72 / 67 / 42 min——合计 181 min,
足够把 600-800 区间再刷 8 题。
真正的问题不是"不会做",而是"不会停"。

设计原则:
1. **按分数定预算**(高分题值得多投),不是一刀切;
2. **按无进展计时**(连续没有新证据才计 gating),避免惩罚"稳步前进但慢";
3. **止损动作必须给出下一步**(换题/降级/买 hint),而不是简单放弃;
4. 状态落盘(JSON),跨会话可恢复——这是"假设账本"的时间维度。

用法:
  budget.py open  <任务名> --score 500       # 开题,建账
  budget.py tick  <任务名> --note "strace 无 write"   # 记一次进展(有证据)
  budget.py tick  <任务名> --stall           # 记一次无进展
  budget.py status [任务名]                  # 看剩余预算/是否该止损
  budget.py close <任务名> --why solved|abandon
  budget.py report                           # 全战役预算执行情况
  budget.py hint --score 700 --stall-rounds 22 --rejected 3 --p-solve 0.25
                                             # P5:hint 权衡闸门(4=该买,0=继续自己解)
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



# ---------------- P5: hint 权衡闸门 ----------------
# 触发条件(硬门槛): 3 个假设被否 或 20+ 轮无进展 —— 不到这个点不许买。
HINT_TRIGGER_ROUNDS = 20
HINT_TRIGGER_REJECTED = 3
# 买 hint 后把握的上限/加成(经验值,可按平台反馈调)
P_AFTER_BONUS = 0.45
P_AFTER_CAP = 0.95
# hint 修复通常要额外花的轮次(读提示 + 重设实验)
HINT_EXTRA_ROUNDS = 0.5


def hint_eval(score: int, stall_rounds: int, rejected: int, p_solve: float,
              cycle_min: float, hint_penalty: float, open_rate: float,
              p_after: float | None = None) -> dict:
    """比较「继续硬解」与「买 hint」的期望值(单位统一为分)。

    EV_cont = p_solve * score - (1/p_solve) * cycle_min * open_rate
    EV_hint = p_after * score * (1 - hint_penalty)
              - HINT_EXTRA_ROUNDS * cycle_min * open_rate
    其中 (1/p_solve)*cycle_min 是「还要几轮」的几何期望换算成的分钟数,
    open_rate(分/分钟)把「这段时间本可以开新题赚的分」折算成机会成本。
    """
    p_solve = max(min(p_solve, 0.99), 0.01)
    pa = p_after if p_after is not None else min(P_AFTER_CAP, p_solve + P_AFTER_BONUS)
    exp_rounds = 1.0 / p_solve
    exp_min = exp_rounds * cycle_min
    ev_cont = p_solve * score - exp_min * open_rate
    ev_hint = pa * score * (1.0 - hint_penalty) - HINT_EXTRA_ROUNDS * cycle_min * open_rate
    triggered = (stall_rounds >= HINT_TRIGGER_ROUNDS) or (rejected >= HINT_TRIGGER_REJECTED)
    return {
        "triggered": triggered, "exp_rounds": exp_rounds, "exp_min": exp_min,
        "ev_cont": ev_cont, "ev_hint": ev_hint, "delta": ev_hint - ev_cont,
        "p_after": pa, "buy": triggered and ev_hint > ev_cont,
    }


def cmd_hint(a) -> int:
    r = hint_eval(a.score, a.stall_rounds, a.rejected, a.p_solve,
                  a.cycle_min, a.hint_penalty, a.open_rate,
                  getattr(a, "p_after", None))
    print(f"  门槛：无进展 {a.stall_rounds} 轮(需 ≥{HINT_TRIGGER_ROUNDS}) / "
          f"已否假设 {a.rejected} 个(需 ≥{HINT_TRIGGER_REJECTED}) → "
          f"{'已触发' if r['triggered'] else '未触发，继续自己解'}")
    print(f"  继续硬解：期望还要 {r['exp_rounds']:.1f} 轮 ≈ {r['exp_min']:.0f} min，"
          f"EV_cont = {a.p_solve:.2f}×{a.score} - {r['exp_min']:.0f}×{a.open_rate:.0f}"
          f" = {r['ev_cont']:+.0f} 分")
    print(f"  买 hint ：把握升到 {r['p_after']:.2f}，扣分 {a.hint_penalty*100:.0f}%"
          f"(={a.score*a.hint_penalty:.0f} 分)，"
          f"EV_hint = {r['p_after']:.2f}×{a.score}×{1-a.hint_penalty:.2f}"
          f" - {HINT_EXTRA_ROUNDS*a.cycle_min*a.open_rate:.0f} = {r['ev_hint']:+.0f} 分")
    print(f"  Δ = {r['delta']:+.0f} 分")
    if r["buy"]:
        print("  ⇒ 该买：Δ>0 且已过门槛。买完立刻写下「提示改变了哪个假设」。")
        return 4
    if r["triggered"]:
        print("  ⇒ 别买：Δ≤0。买 hint 的分数损失大于继续解/换题的期望收益，"
              "按止损闸门走「换题/降级」。")
    else:
        print("  ⇒ 别买：还没到门槛，先把第 3 个假设做完再问。")
    return 0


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
        # P5: hint 闸门三态
        r = hint_eval(700, 2, 0, 0.6, 8, 0.2, 25)          # 没到门槛
        assert not r["triggered"] and not r["buy"], r
        r = hint_eval(700, 25, 1, 0.05, 8, 0.2, 25)        # 卡死 → 该买
        assert r["triggered"] and r["buy"] and r["delta"] > 0, r
        r = hint_eval(700, 25, 1, 0.80, 8, 0.50, 25)       # 已很有把握+扣分重 → 别买
        assert r["triggered"] and not r["buy"], r
        import types
        ns = types.SimpleNamespace(score=700, stall_rounds=25, rejected=1, p_solve=0.05,
                                   cycle_min=8, hint_penalty=0.2, open_rate=25,
                                   p_after=None)
        assert cmd_hint(ns) == 4
        print("[+] hint 闸门：未触发/该买/扣分过高不该买 三态一致")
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
    h = sub.add_parser("hint", help="P5:hint 权衡闸门(rc=4 表示该买)")
    h.add_argument("--score", type=int, required=True)
    h.add_argument("--stall-rounds", type=int, default=0, dest="stall_rounds")
    h.add_argument("--rejected", type=int, default=0, help="已被否掉的假设个数")
    h.add_argument("--p-solve", type=float, default=0.12, dest="p_solve",
                   help="每轮突破概率(默认 0.12)")
    h.add_argument("--cycle-min", type=float, default=8.0, dest="cycle_min",
                   help="单轮实验成本(分钟)")
    h.add_argument("--hint-penalty", type=float, default=0.2, dest="hint_penalty",
                   help="买 hint 的扣分比例(0.2=20%%)")
    h.add_argument("--open-rate", type=float, default=25.0, dest="open_rate",
                   help="开新题的机会成本(分/分钟)")
    h.add_argument("--p-after", type=float, default=None, dest="p_after")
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
    if a.cmd == "hint":
        return cmd_hint(a)
    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
