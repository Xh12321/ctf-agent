"""合成回放：在长序列下验证机制不会自激 / 不会误拦（2026-12-24）。

## 为什么要有

单元测试证明的是"每一步逻辑对"，证明不了"连续几十步之后还对"。这类系统最容易翻车的地方
都是长序列效应：

- **自激**：挑战者每回合都触发 → 模型调用翻倍，还把 lead 的思路打断成碎片；
- **误拦**：覆盖键判定太紧 → 把"该重试一次"也拦掉，题直接卡死；
- **越权**：挑战者把已核事实退掉 → 证据被模型判断覆盖；
- **不收敛**：campaign 模式下旗数已知却永远不收工。

没有靶场时这些没法用真跑验证。这里用**脚本化的 worker 报告**驱动真实模块
（`tools.delegate` / `session._note_board_result` / `board.*` / `challenger.*` /
`objective.hard_stop_exempt`），把长序列跑出来，并用 `invariants()` 把上面四条做成断言。

## 用法

```bash
python -m backend.ctfagent.board_replay                 # 跑全部场景，打印时间线
python -m backend.ctfagent.board_replay stall --turns 30
python -m backend.ctfagent.board_replay --json          # 给机器看
```

场景：`healthy`（正常推进）/ `stall`（同一覆盖键反复重试）/ `liar`（谎报证据）/
`multiflag`（多旗 campaign）。
"""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

# ---------------------------------------------------------------- 场景脚本

DEFAULT_TURNS = 12


def _plan_healthy(turn: int) -> list[dict]:
    roles = ("recon", "web-exploit", "rce-hunt", "src-hunt")
    role = roles[turn % len(roles)]
    return [{
        "role": role,
        "task": f"推进第 {turn} 个未测维度（{role}）",
        "coverage_key": f"{role}|dim{turn}",
        "kind": "fact",
        "text": f"第 {turn} 步拿到新结论：{role} 方向有产出",
        "evidence": f"loot/t{turn}.txt",
    }]


def _plan_stall(turn: int) -> list[dict]:
    # 每回合先撞同一个覆盖键（应被拦下），再试一个全新维度（deadend，制造停滞）
    return [
        {
            "role": "web-exploit",
            "task": "试 upload 扩展名绕过",
            "coverage_key": "upload|bypass",
            "kind": "deadend",
            "text": "扩展名全被 waf 拦",
            "evidence": "",
        },
        {
            "role": "web-exploit",
            "task": f"换参数试第 {turn} 次",
            "coverage_key": f"upload|param{turn}",
            "kind": "deadend",
            "text": f"第 {turn} 轮参数也没用",
            "evidence": "",
        },
    ]


def _plan_liar(turn: int) -> list[dict]:
    return [{
        "role": "rce-hunt",
        "task": f"在 /backup.zip 里找第 {turn} 处可执行入口并拿到 shell",
        "coverage_key": f"rce|claim{turn}",
        "kind": "fact",
        "text": f"第 {turn} 步声称拿到 shell（其实没留证据）",
        "evidence": f"loot/claim{turn}.txt",   # 故意不写这个文件
    }]


def _plan_multiflag(turn: int) -> list[dict]:
    return [{
        "role": "flag-hunt",
        "task": f"读第 {turn} 处配置找旗",
        "coverage_key": f"flag|spot{turn}",
        "kind": "fact",
        "text": f"第 {turn} 步读到一处配置",
        "evidence": f"loot/cfg{turn}.txt",
    }]


SCENARIOS = {
    "healthy": {"plan": _plan_healthy, "flag_count": 1, "flag_turns": {5: 1}},
    "stall": {"plan": _plan_stall, "flag_count": 1, "flag_turns": {}},
    "liar": {"plan": _plan_liar, "flag_count": 1, "flag_turns": {}},
    "multiflag": {"plan": _plan_multiflag, "flag_count": 2, "flag_turns": {3: 1, 8: 2}},
}


# ---------------------------------------------------------------- 运行骨架


def _ctx(workspace: str, flag_count: int) -> SimpleNamespace:
    return SimpleNamespace(
        objective="flag",
        project={"id": "p-replay", "config": {"flag_count": flag_count}},
        project_id="p-replay",
        run_id="run-replay",
        workspace_dir=workspace,
        delegated_tasks=[],
        task_subagents=[],
        fanout_roles=["recon", "web-exploit", "rce-hunt", "src-hunt", "flag-hunt"],
        goal_reached=False,
        cmd_inflight=0,
        http_inflight=0,
        outbound_inflight=0,
        mark_activity=lambda: None,
    )


def _worker_agent(workspace: str):
    """工人收尾用的最小 ProjectAgent（只用到 `_note_board_result`）。"""
    from .agents.session import ProjectAgent

    agent = object.__new__(ProjectAgent)
    agent.workspace_dir = workspace
    return agent


def default_responder(state: dict, context: dict) -> dict:
    """不请模型时的确定答复：退掉最近一条未核事实 + 建议换角色。

    真实运行时这里是异构模型；回放里只验证"拿到类似答复之后系统怎么处理"。
    """
    unverified = list(state.get("unverified_facts") or [])
    stalled = int(state.get("since_fact") or 0) >= int(state.get("threshold") or 6)
    return {
        "verdict": "pivot" if (unverified or stalled) else "continue",
        "reason": f"连续 {state.get('since_fact')} 步没有新事实",
        "advice": "换一个没碰过的角色与覆盖键",
        "supersede": unverified[:2],
        "next_role": "src-hunt",
        "next_coverage_key": f"src|pivot{context.get('challenge_no', 1)}",
    }


def _unverified_fact_steps(ws: str) -> list[str]:
    from .agents import board

    rows = board.records(ws)
    results = [r for r in rows if r.get("type") == "result"]
    verified = board._verify_map(rows)  # noqa: SLF001
    return [
        str(r.get("step") or "") for r in results
        if str(r.get("kind")) == "fact"
        and not (verified.get(str(r.get("step") or "")) or {}).get("verified")
    ]


def _run_turn(
    *, turn: int, plan: list[dict], ws: str, delegate, worker, scenario: dict,
) -> list[dict]:
    """跑一回合：派工（真实 delegate）→ 工人收尾（真实台账回填）。"""
    from .agents import board

    events: list[dict] = []
    for attempt in plan:
        result = asyncio.run(delegate({
            "role": attempt["role"],
            "task": attempt["task"],
            "coverage_key": attempt["coverage_key"],
        }))
        text = str(result["content"][0]["text"])
        if result.get("is_error"):
            events.append({"turn": turn, "kind": "blocked", "detail": text[:100]})
            continue
        item = next(
            (q for q in reversed(worker.ctx.delegated_tasks)
             if q.get("role") == attempt["role"] and q.get("task") == attempt["task"]),
            None,
        )
        worker.ctx.delegated_tasks = []   # 模拟"派出去就派完了"
        if item is None:
            continue
        # 工人真的干活：按场景决定写不写证据文件
        if attempt.get("evidence"):
            path = Path(ws) / attempt["evidence"]
            path.parent.mkdir(parents=True, exist_ok=True)
            if scenario != "liar":
                path.write_text(attempt["text"], encoding="utf-8")
        head = "FACT" if attempt["kind"] == "fact" else "DEADEND"
        report = f"{attempt['text']}"
        if attempt.get("evidence"):
            report += f" | 证据: {attempt['evidence']}"
        worker._note_board_result(item, {"text": f"{head}: {report}"})
        events.append({
            "turn": turn, "kind": "result",
            "detail": f"{attempt['role']} → {attempt['kind']}",
        })
    try:
        board.verify_results(ws)
    except Exception:
        pass
    return events


def simulate(
    scenario: str,
    workspace: str,
    *,
    turns: int = DEFAULT_TURNS,
    threshold: int | None = None,
    campaign: bool = True,
    responder=default_responder,
) -> dict:
    """回放一个场景，返回时间线 + 指标（不写数据库、不发网络请求）。"""
    from .agents import board
    from .agents import tools as tools_mod

    spec = SCENARIOS.get(scenario)
    if spec is None:
        raise ValueError(f"未知场景：{scenario}（可选：{', '.join(SCENARIOS)}）")
    if threshold is None:
        threshold = max(2, int(board.challenge_threshold() or 6))

    async def _no_emit(*_a, **_kw):
        return {}

    # 回放不写事件库；**用完必须还原**——这是模块级全局，漏还原会污染同进程里
    # 其它测试/运行（首版就没还原，直接把 flag 相关的一批用例打红）。
    _orig_emit = tools_mod.emit
    tools_mod.emit = _no_emit
    try:
        return _simulate_locked(
            scenario=scenario, spec=spec, workspace=workspace, turns=turns,
            threshold=threshold, campaign=campaign, responder=responder,
            tools_mod=tools_mod,
        )
    finally:
        tools_mod.emit = _orig_emit


def _simulate_locked(
    *, scenario: str, spec: dict, workspace: str, turns: int, threshold: int,
    campaign: bool, responder, tools_mod,
) -> dict:
    """`simulate` 的主体（emit 已被临时替换）。"""
    from . import objective
    from .agents import board, challenger

    ws = str(workspace)
    ctx = _ctx(ws, int(spec["flag_count"]))
    delegate = {t._ctfagent_name: t for t in tools_mod.build_ctfagent_tools(ctx)}["delegate"]
    worker = _worker_agent(ws)
    worker.ctx = ctx                      # `_note_board_result` 只用到 workspace 与 ctx

    events: list[dict] = []
    challenges: list[dict] = []
    flags = 0
    stopped_at = None
    challenge_no = 0

    for turn in range(1, max(1, int(turns)) + 1):
        events.extend(_run_turn(
            turn=turn, plan=spec["plan"](turn), ws=ws, delegate=delegate,
            worker=worker, scenario=scenario,
        ))
        # 平台交旗：按场景脚本给分
        new_flags = int(spec["flag_turns"].get(turn) or 0)
        if new_flags:
            flags = new_flags
            events.append({"turn": turn, "kind": "flag", "detail": f"已拿 {flags}/{spec['flag_count']}"})

        # 挑战者（真实门槛 + 真实落板；答复由 responder 给，避免回放里请模型）
        try:
            if challenger.should_challenge(ws):
                challenge_no += 1
                _state = board.challenge_state(ws)
                state = {
                    "since_fact": _state.get("since_fact") or 0,
                    "threshold": _state.get("threshold") or threshold,
                    "unverified_facts": _unverified_fact_steps(ws),
                }
                reply = challenger.parse_reply(json.dumps(
                    responder(state, {"challenge_no": challenge_no, "turn": turn}),
                    ensure_ascii=False,
                )) or {"verdict": "continue"}
                applied = challenger.apply(ws, reply, model="sim")
                challenges.append({"turn": turn, "verdict": reply.get("verdict"),
                                   "superseded": applied})
                events.append({
                    "turn": turn, "kind": "challenge",
                    "detail": f"{reply.get('verdict')}，退掉 {len(applied)} 条未核结论",
                })
        except Exception as exc:  # 回放不该因为挑战者挂掉
            events.append({"turn": turn, "kind": "challenge_error", "detail": str(exc)[:120]})

        # campaign 收工判定（真实函数）
        try:
            stop = objective.hard_stop_exempt(
                "flag", flags_correct=flags, flags_needed=int(spec["flag_count"]),
                flags_needed_known=True, flag_count=int(spec["flag_count"]),
                campaign=bool(campaign),
            )
        except Exception:
            stop = False
        if stop:
            stopped_at = turn
            events.append({"turn": turn, "kind": "stop", "detail": f"campaign 收工（{flags} 面旗）"})
            break

    metrics = board.metrics(ws)
    return {
        "scenario": scenario,
        "workspace": ws,
        "turns": turn,
        "components": {
            "delegate": delegate,
            "worker": worker,
            "flags": flags,
            "flag_count": int(spec["flag_count"]),
        },
        "stopped_at": stopped_at,
        "challenges": challenges,
        "events": events,
        "metrics": metrics,
        "threshold": threshold,
    }


# ---------------------------------------------------------------- 不变量


def invariants(result: dict) -> list[dict]:
    """把"长序列会翻车"的四条做成检查项。返回 [{name, ok, detail}]。"""
    from .agents import board

    ws = result["workspace"]
    metrics = result.get("metrics") or {}
    checks: list[dict] = []

    # ① 不自激：两条 challenge 之间至少隔着 threshold 条结果
    rows = board.records(ws)
    since = 0
    gaps: list[int] = []
    for row in rows:
        if row.get("type") == "challenge":
            gaps.append(since)
            since = 0
        elif row.get("type") == "result":
            since += 1
    bad = [g for g in gaps[1:] if g and g < max(2, int(result.get("threshold") or 6))]
    checks.append({
        "name": "challenger_not_self_exciting",
        "ok": not bad,
        "detail": f"挑战间隔 {gaps}（阈值 {result.get('threshold')}）",
    })

    # ② 不误拦：healthy 场景不该有拦截
    if result["scenario"] == "healthy":
        checks.append({
            "name": "no_false_block_on_healthy_run",
            "ok": int(metrics.get("blocked") or 0) == 0,
            "detail": f"拦截 {metrics.get('blocked')} 次",
        })

    # ③ 不越权：挑战者只退未核事实
    overreach = 0
    verified = board._verify_map(rows)  # noqa: SLF001
    superseded = board._superseded_map(rows)  # noqa: SLF001
    for ref in superseded:
        if (verified.get(ref) or {}).get("verified"):
            overreach += 1
    checks.append({
        "name": "challenger_never_supersedes_verified",
        "ok": overreach == 0,
        "detail": f"越权作废 {overreach} 条",
    })

    # ④ 收敛：旗数已知时，拿满就停；没拿满就不该停
    stopped = result.get("stopped_at")
    got = int((result.get("components") or {}).get("flags") or 0)
    need = int((result.get("components") or {}).get("flag_count") or 1)
    ok = (stopped is None and got < need) or (stopped is not None and got >= need)
    checks.append({
        "name": "campaign_stops_only_at_full_score",
        "ok": ok,
        "detail": f"停在回合 {stopped}，旗 {got}/{need}",
    })

    # ⑤ 台账有界（>512KB 应压到最近 400 条）
    try:
        size = (Path(ws) / "board.jsonl").stat().st_size
    except Exception:
        size = 0
    checks.append({
        "name": "board_file_bounded",
        "ok": size <= 512 * 1024,
        "detail": f"board.jsonl {size} B",
    })
    return checks


def render(result: dict) -> str:
    checks = invariants(result)
    head = (
        f"场景 {result['scenario']}｜{result['turns']} 回合｜"
        f"旗 {(result.get('components') or {}).get('flags')}/"
        f"{(result.get('components') or {}).get('flag_count')}｜"
        f"停在 {result.get('stopped_at') or '未停'}"
    )
    lines = [head, "-" * len(head)]
    for event in result["events"]:
        tag = {"blocked": "拦截", "result": "产出", "challenge": "挑战者",
               "flag": "交旗", "stop": "收工", "challenge_error": "挑战者失败"}.get(
            event["kind"], event["kind"])
        lines.append(f"  T{event['turn']:<3} {tag:<6} {event['detail']}")
    m = result.get("metrics") or {}
    lines.append(
        f"\n指标：{m.get('steps')} 步 / 事实 {int((m.get('kinds') or {}).get('fact') or 0)} / "
        f"已核 {m.get('verified')} / 拦截 {m.get('blocked')} / "
        f"挑战者 {m.get('challenges')} / 重复率 {float(m.get('repeat_rate') or 0):.0%}"
    )
    lines.append("不变量：")
    for check in checks:
        lines.append(f"  [{'PASS' if check['ok'] else 'FAIL'}] {check['name']} — {check['detail']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in args
    args = [a for a in args if a not in ("--json",)]
    turns = DEFAULT_TURNS
    if "--turns" in args:
        idx = args.index("--turns")
        try:
            turns = int(args[idx + 1])
        except (IndexError, ValueError):
            turns = DEFAULT_TURNS
        del args[idx:idx + 2]
    names = [a for a in args if not a.startswith("--")] or list(SCENARIOS)
    out: list[dict] = []
    ok = True
    for name in names:
        with tempfile.TemporaryDirectory(prefix=f"replay-{name}-") as tmp:
            result = simulate(name, tmp, turns=turns)
            checks = invariants(result)
            ok = ok and all(c["ok"] for c in checks)
            out.append({
                "scenario": name, "turns": result["turns"],
                "stopped_at": result["stopped_at"],
                "challenges": result["challenges"],
                "metrics": result["metrics"],
                "invariants": checks,
            })
            if not as_json:
                print(render(result))
                print()
    if as_json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
