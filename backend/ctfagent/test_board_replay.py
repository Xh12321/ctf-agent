"""合成回放（2026-12-24）：长序列下机制会不会自激 / 误拦 / 越权 / 不收敛。

单元测试证明"每一步逻辑对"，这里证明"连跑几十步之后还对"。四个场景分别对应四种
真机上见过（或差点见到）的坏形态：

- `healthy`：正常推进 —— 不该有任何拦截、不该请挑战者、拿满就停；
- `stall`：同一覆盖键反复重试 —— 拦截要生效，挑战者要按冷却节奏出现（不是每回合）；
- `liar`：每回合都交 FACT 但证据文件根本没写 —— 挑战者必须能发现"我们只在攒未核结论"；
- `multiflag`：多旗题 —— 拿到第一面旗不能收工，拿满才停。
"""
from __future__ import annotations

import json

import pytest

from backend.ctfagent import board_replay as rp
from backend.ctfagent.agents import board


def _sim(scenario: str, tmp_path, **kw):
    ws = tmp_path / scenario
    ws.mkdir(exist_ok=True)
    return rp.simulate(scenario, str(ws), **kw)


def _check(result, name) -> dict:
    checks = {c["name"]: c for c in rp.invariants(result)}
    assert name in checks, f"缺少不变量 {name}"
    return checks[name]


def test_healthy_run_has_no_blocks_and_stops_at_full_score(tmp_path):
    result = _sim("healthy", tmp_path, turns=8)
    metrics = result["metrics"]
    assert metrics["blocked"] == 0
    assert metrics["verified"] == metrics["steps"]      # 证据都是真的 → 全部已核
    assert result["challenges"] == []
    assert result["stopped_at"] == 5                    # 第 5 回合拿满 1/1
    assert all(c["ok"] for c in rp.invariants(result))


def test_stall_run_blocks_repeats_and_paces_the_challenger(tmp_path):
    result = _sim("stall", tmp_path, turns=14)
    metrics = result["metrics"]
    assert metrics["blocked"] >= 8                      # 同一覆盖键每回合都被拦下
    assert metrics["repeat_rate"] >= 0.3
    assert len(result["challenges"]) >= 2               # 长停滞会反复触发…
    gaps = []
    since = 0
    for row in board.records(result["workspace"]):
        if row.get("type") == "challenge":
            gaps.append(since)
            since = 0
        elif row.get("type") == "result":
            since += 1
    assert all(g >= 6 for g in gaps[1:]), f"挑战间隔太密（自激）：{gaps}"
    # deadend 没有被当成"事实"，所以挑战者没有可退的东西
    assert all(not c["superseded"] for c in result["challenges"])
    assert all(c["ok"] for c in rp.invariants(result))


def test_liar_run_is_detected_via_unverified_streak(tmp_path):
    """worker 每回合都交 FACT、证据却没写：不能被当成"有进展"。"""
    result = _sim("liar", tmp_path, turns=12)
    metrics = result["metrics"]
    assert metrics["verified"] == 0
    assert result["challenges"], "谎报事实必须触发挑战者（否则会一直攒未核结论）"
    superseded = [ref for c in result["challenges"] for ref in c["superseded"]]
    assert superseded, "挑战者应当退掉未核结论"
    # 退掉的都不能是已核事实
    verified = board._verify_map(board.records(result["workspace"]))  # noqa: SLF001
    assert all(not (verified.get(ref) or {}).get("verified") for ref in superseded)
    assert _check(result, "challenger_never_supersedes_verified")["ok"] is True


def test_multiflag_campaign_continues_past_first_flag(tmp_path):
    result = _sim("multiflag", tmp_path, turns=12)
    assert result["components"]["flags"] == 2
    assert result["stopped_at"] == 8, "拿到第一面旗（第 3 回合）不能收工"
    assert _check(result, "campaign_stops_only_at_full_score")["ok"] is True


def test_campaign_switch_off_stops_at_first_flag(tmp_path):
    """回滚开关：campaign=False 时第一面旗就停（旧行为）。"""
    result = _sim("multiflag", tmp_path, turns=12, campaign=False)
    assert result["stopped_at"] == 3


def test_board_stays_bounded_on_long_runs(tmp_path):
    result = _sim("stall", tmp_path, turns=60)
    size = (tmp_path / "stall" / "board.jsonl").stat().st_size
    assert size <= 512 * 1024
    assert _check(result, "board_file_bounded")["ok"] is True
    assert board.metrics(result["workspace"])["steps"] > 0


def test_unknown_scenario_raises(tmp_path):
    with pytest.raises(ValueError):
        rp.simulate("no-such-scenario", str(tmp_path))


def test_cli_json_reports_all_scenarios(capsys):
    assert rp.main(["--json", "--turns", "6"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert {item["scenario"] for item in payload} == set(rp.SCENARIOS)
    for item in payload:
        assert all(c["ok"] for c in item["invariants"]), item


def test_challenge_state_counts_unproven_claims(tmp_path, monkeypatch):
    """`unproven_streak`：交了一串"声称有证据、其实对不上"的结论算停滞（回放里发现的缺口）。"""
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "board_challenge_after", 3, raising=False)
    ws = str(tmp_path)
    for i in range(3):
        step = board.new_step(ws, role="rce-hunt", goal=f"第 {i} 次声称")
        board.record_result(
            ws, step, kind="fact",
            text=f"声称 {i}", evidence=[f"loot/missing{i}.txt"],   # 文件从来没写
        )
    board.verify_results(ws)
    state = board.challenge_state(ws, after=3)
    assert state["since_fact"] == 0            # 每步都在交"事实"
    assert state["unproven_streak"] == 3       # 但一条都对不上证据
    assert state["needed"] is True
    assert "证据对不上" in board.project(ws)

    # 有一条真证据之后就不算停滞了
    (tmp_path / "loot").mkdir()
    (tmp_path / "loot" / "ok.txt").write_text("真有证据", encoding="utf-8")
    step = board.new_step(ws, role="recon", goal="有证据的一条")
    board.record_result(ws, step, kind="fact", text="真有证据", evidence=["loot/ok.txt"])
    board.verify_results(ws)
    assert board.challenge_state(ws, after=3)["needed"] is False


def test_replay_restores_global_emit(tmp_path):
    """回放会临时替换 tools.emit；漏还原会污染同进程里所有依赖事件库的用例。"""
    from backend.ctfagent.agents import tools as tools_mod

    before = tools_mod.emit
    _sim("healthy", tmp_path, turns=3)
    assert tools_mod.emit is before
