#!/usr/bin/env python3
"""一条命令验证「六行读数」的接线没坏（真靶场前后各跑一次）。

## 为什么需要它

这几行读数（`拒绝` / `状态` / `图形码` / `lead 重活` / `对账`）都是**运行时打点**。
一旦哪天有人重构工具包装器、或者某行静默消失，真靶场读数就会"看起来没有异常"——
那会把"读数坏了"错读成"机制没问题"。这个脚本用 5 个已有剧本把每一行**真撞出来**再断言。

不联网、不要真靶场、约 1 分钟。**失败就是接线坏了，不是机制变了**。

用法：
    python3 tools/local_range/verify_readings.py            # 全部
    python3 tools/local_range/verify_readings.py 图形码      # 只跑名字匹配的
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

E2E = REPO / "tools/local_range/e2e_demo.py"
SCEN = REPO / "tools/local_range/scenarios"
KEEP_RE = re.compile(r"\[keep\] 目录保留在 (\S+)")


def _messages(db: Path) -> list[tuple[float, str, str]]:
    """(ts, type, 一行文本)。带时间戳与类型，是为了判"扣扳机在先还是在后"。"""
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        out = []
        for ts, typ, raw in conn.execute(
            "SELECT ts, type, payload FROM events WHERE type IN ('log','tool','tool_result') "
            "ORDER BY ts, id"
        ):
            try:
                payload = json.loads(raw or "{}")
            except json.JSONDecodeError:
                continue
            out.append((float(ts or 0), str(typ), json.dumps(payload, ensure_ascii=False)))
        return out
    finally:
        conn.close()


def _run(scenario: str) -> tuple[Path, str, int]:
    env = dict(os.environ)
    env.setdefault("PYTHONPATH", f"{REPO / 'backend'}:{REPO}")
    proc = subprocess.run(
        [sys.executable, str(E2E), "--keep", "--timeout", "120", "--script", str(SCEN / scenario)],
        cwd=str(REPO), env=env, capture_output=True, text=True, timeout=300,
    )
    out = proc.stdout + proc.stderr
    m = KEEP_RE.search(out)
    if not m:
        print(out[-2000:])
        raise SystemExit(f"没拿到保留目录（{scenario} 起不来）")
    return Path(m.group(1)), out, proc.returncode


def _check(name: str, scenario: str, asserts) -> bool:
    print(f"\n== {name}（{scenario}）")
    keep, out, code = _run(scenario)
    msgs = _messages(keep / "data/ctfagent.db")
    ok = code == 0
    if not ok:
        print("   ✗ e2e 自检没过（先看上面输出；剧本第一发必须是 entry_probe）")
    for label, fn in asserts:
        try:
            good, detail = fn(msgs, keep)
        except Exception as exc:                      # noqa: BLE001
            good, detail = False, f"断言抛错：{exc!r}"
        print(f"   {'✓' if good else '✗'} {label}{('：' + detail) if detail else ''}")
        ok = ok and good
    return ok


def _has(pattern: str, note: str = ""):
    rx = re.compile(pattern)

    def _fn(msgs, _keep):
        hits = [t for _ts, _ty, t in msgs if rx.search(t)]
        return bool(hits), (hits[0][:160] if hits else note or "没找到这一行")
    return _fn


def _captcha_used_gt_zero(msgs, _keep):
    for _ts, _ty, m in msgs:
        if "图形码读数" in m:
            n = int(re.search(r"用了现成工具 (\d+) 次", m).group(1))
            return n > 0, m[:160]
    return False, "没有图形码读数这一行"


def _deny_guard_gt_zero(msgs, _keep):
    for _ts, _ty, m in msgs:
        if "拒绝读数" in m:
            n = int(re.search(r"自家闸 (\d+) 发", m).group(1))
            return n > 0, m[:160]
    return False, "没有拒绝读数这一行"


def _heavy_clause(msgs, _keep):
    for _ts, _ty, m in msgs:
        if "lead 读数" in m and "重活" in m:
            return True, m[:160]
    return False, "lead 读数里没有「重活」段"


def _scoreboard_four_lines(_msgs, keep):
    from backend.ctfagent import bench_report as BR

    db = keep / "data/ctfagent.db"
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        pid = conn.execute("SELECT id FROM projects WHERE parent_id IS NULL "
                           "ORDER BY updated_at DESC LIMIT 1").fetchone()[0]
    finally:
        conn.close()
    md = BR.render(BR.collect(db, pid))
    found = [ln for ln in md.splitlines() if ln.startswith("- ") and "：" in ln]
    got = [k for k in ("拒绝", "状态", "图形码", "lead") if f"- {k}：" in md]
    return len(got) >= 3, f"对账节读到 {len(got)} 行（{'、'.join(got) or '无'}；{len(found)} 条明细）"


def _gate_diag(msgs, _keep):
    """只**报数**不断言：满分之后 `payload_probe` 到底有没有被挡。

    本地把一个必须说清的事实跑出来了：benchmark 是多会话并发，谁的会话拿到满分，
    收口 tick 会**立刻打断那条会话**（`_abort_on_full_score`），所以"挡回文本"能不能被看到
    取决于 tick 与会话下一回合谁先到 —— 是偶然的。而别的会话（常是 lead）本来就不受
    `ctx.goal_reached` 约束，与 `http_request` / `sensitive_api_probe` 完全一样。
    因此：**闸的正确性由 `test_payload_probe_gates.py` 钉（确定性的），这里只把现场摊开。**
    """
    full_ts = next((ts for ts, _ty, m in msgs if "本题满分" in m), None)
    if full_ts is None:
        return True, "这轮没到满分（剧本没拿到旗），无从观察"
    halts = [1 for ts, ty, m in msgs
             if ty == "tool_result" and '"payload_probe"' in m and "本题已满分" in m]
    late = [1 for ts, ty, m in msgs
            if ty == "tool_result" and '"payload_probe"' in m
            and ts > full_ts and "本题已满分" not in m]
    return True, (f"满分后：挡回 {len(halts)} 条、真结果 {len(late)} 条"
                  f"（挡回能否出现取决于收口 tick 与会话谁先到；闸本身由单测钉）")


def _post_score_row(_msgs, keep):
    """满分之后还有多少发有动作调用（复盘表里现算的那一行）。"""
    from backend.ctfagent import bench_report as BR

    db = keep / "data/ctfagent.db"
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        pid = conn.execute("SELECT id FROM projects WHERE parent_id IS NULL "
                           "ORDER BY updated_at DESC LIMIT 1").fetchone()[0]
    finally:
        conn.close()
    md = BR.render(BR.collect(db, pid))
    for ln in md.splitlines():
        if ln.startswith("- 满分后："):
            return True, ln[:160]
    return False, "对账节里没有「满分后」行（这轮满分之后没有动作调用，或没到满分）"


CASES = [
    ("① 拒绝读数", "scope_block.json", [
        ("自家闸 > 0", _deny_guard_gt_zero),
        ("读数行存在", _has(r"🛈 拒绝读数：自家闸")),
    ]),
    ("② 状态读数", "state_loss.json", [
        ("读数行存在", _has(r"🛈 状态读数：读到过")),
        ("既有提示仍会响", _has(r"⚠ 工作区状态丢了")),
    ]),
    ("③ 图形码读数", "captcha_flow.json", [
        ("读数行存在", _has(r"🛈 图形码读数：出现")),
        ("照做次数 > 0", _captcha_used_gt_zero),
        ("captcha-hint 真的注入了", _has(r"captcha-hint")),
    ]),
    ("④ 重活 + 闸门", "payload_after_flag.json", [
        ("满分后 payload_probe 现场（只报数）", _gate_diag),
        ("复盘表里有「满分后」那行", _post_score_row),
        ("lead 读数带「重活」段", _heavy_clause),
    ]),
    ("⑤ 对账表", "all_readings.json", [
        ("复盘表里至少三行读数", _scoreboard_four_lines),
    ]),
]


def main(argv: list[str]) -> int:
    only = argv[1] if len(argv) > 1 else ""
    cases = [c for c in CASES if not only or only in c[0]]
    if not cases:
        print(f"没有匹配 {only!r} 的用例；可选：{'、'.join(c[0] for c in CASES)}")
        return 2
    results = [(c[0], _check(c[0], c[1], c[2])) for c in cases]
    print("\n## 汇总")
    for name, ok in results:
        print(f"  {'✓' if ok else '✗'} {name}")
    bad = [n for n, ok in results if not ok]
    print("\n" + ("✅ 六行读数接线全绿" if not bad else f"❌ {len(bad)} 项没过：{'、'.join(bad)}"))
    return 0 if not bad else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
