"""挑战者（2026-12-24，Muteki 拆解 L2）。

muteki 的 Challenger：≥6 步无进展 → `peek_step` 重读现场 → `supersede_fact` 退掉过时
结论 + 换一个异构 step。这里钉住四件事：

1. **换脑子**：默认挑一个与主手不同的模型（deepseek-flash ↔ deepseek-reasoner）；
2. **有触发条件**：连续 N 步无新事实才跑，同一段停滞只跑一次（不能每回合烧模型）；
3. **只退未核事实**：已核（证据存在 / 两路一致）的事实不能被一次模型判断退掉；
4. **绝不抛**：模型失败/超时/乱回都按"没有结论"处理，回合照常进行。
"""
from __future__ import annotations

import asyncio
import json

from backend.ctfagent.agents import board, challenger


def _cfg(monkeypatch, **kw):
    from backend.ctfagent.config import settings

    for key, value in kw.items():
        monkeypatch.setattr(settings, key, value, raising=False)


def _plateau(ws: str, n: int = 3, role: str = "web-exploit") -> None:
    for i in range(n):
        step = board.new_step(ws, role=role, goal=f"换 payload {i}", coverage_key=f"upload|try{i}")
        board.record_result(ws, step, kind="deadend", text=f"waf 拦 payload-{i}")


# ---------------------------------------------------------------- 触发与冷却


def test_should_challenge_needs_enough_stall(tmp_path, monkeypatch):
    _cfg(monkeypatch, board_challenge_after=3)
    ws = str(tmp_path)
    _plateau(ws, 2)
    assert challenger.should_challenge(ws) is False
    _plateau(ws, 1)
    assert challenger.should_challenge(ws) is True


def test_should_challenge_stops_when_facts_arrive(tmp_path, monkeypatch):
    _cfg(monkeypatch, board_challenge_after=2)
    ws = str(tmp_path)
    _plateau(ws, 3)
    assert challenger.should_challenge(ws) is True
    step = board.new_step(ws, role="recon", goal="看 robots.txt")
    board.record_result(ws, step, kind="fact", text="robots.txt 有 /admin")
    assert challenger.should_challenge(ws) is False


def test_same_plateau_only_challenges_once(tmp_path, monkeypatch):
    """长停滞不能把模型调用打成每回合一次：挑战行之后要再积累 N 步才重跑。"""
    _cfg(monkeypatch, board_challenge_after=3)
    ws = str(tmp_path)
    _plateau(ws, 3)
    assert challenger.should_challenge(ws) is True
    challenger.apply(ws, challenger.parse_reply(
        '{"verdict":"pivot","reason":"同一条路到顶","advice":"换 src-hunt"}'
    ), model="deepseek-reasoner")
    assert challenger.should_challenge(ws) is False
    _plateau(ws, 2)
    assert challenger.should_challenge(ws) is False
    _plateau(ws, 1)
    assert challenger.should_challenge(ws) is True


def test_switch_disables_challenger(tmp_path, monkeypatch):
    _cfg(monkeypatch, board_challenge_after=2, challenger_enabled=False)
    ws = str(tmp_path)
    _plateau(ws, 3)
    assert challenger.should_challenge(ws) is False
    assert asyncio.run(challenger.challenge(ws)) is None


# ---------------------------------------------------------------- 换脑子


def test_pick_model_is_different_from_lead(monkeypatch):
    _cfg(monkeypatch, challenger_model="")
    assert challenger.pick_model("deepseek-flash") == "deepseek-reasoner"
    assert challenger.pick_model("deepseek-reasoner") == "deepseek-flash"


def test_explicit_model_wins(monkeypatch):
    _cfg(monkeypatch, challenger_model="claude-sonnet-4")
    assert challenger.pick_model("deepseek-flash") == "claude-sonnet-4"


# ---------------------------------------------------------------- 提示与解析


def test_prompt_peeks_board_state(tmp_path):
    ws = str(tmp_path)
    (tmp_path / "loot").mkdir()
    (tmp_path / "loot" / "a.txt").write_text("8080 tomcat", encoding="utf-8")
    fact = board.new_step(ws, role="recon", goal="指纹", coverage_key="recon|finger")
    board.record_result(ws, fact, kind="fact", text="8080 是 tomcat", evidence=["loot/a.txt"])
    board.verify_results(ws)
    _plateau(ws, 2)

    prompt = challenger.build_prompt(ws, context_line="10.0.0.5 第 1 遍 第 4 回合")
    assert "10.0.0.5" in prompt
    assert "已核" in prompt and "tomcat" in prompt          # 事实 + 复核状态
    assert "waf 拦 payload-0" in prompt                     # 死路
    assert "upload|try0" in prompt                          # 覆盖键
    assert "recon|finger" in prompt
    assert "只输出那个 JSON" in prompt


def test_parse_reply_tolerates_noise_and_bad_values():
    good = challenger.parse_reply(
        '```json\n{"verdict":"pivot","reason":"同一条路","supersede":["stp_0001","stp_0002"],'
        '"next_role":"src-hunt","next_coverage_key":"src|config","advice":"去读源码"}\n```'
    )
    assert good["verdict"] == "pivot"
    assert good["supersede"] == ["stp_0001", "stp_0002"]
    assert good["next_role"] == "src-hunt"

    weird = challenger.parse_reply('{"verdict":"换个思路","advice":"x"}')
    assert weird["verdict"] == "continue"          # 非法判定按"别换"处理
    assert challenger.parse_reply("完全不是 JSON") is None
    assert challenger.parse_reply("") is None
    # supersede 有上限，避免一次退掉一大堆
    many = challenger.parse_reply(
        json.dumps({"verdict": "pivot", "supersede": [f"stp_{i:04d}" for i in range(20)]}))
    assert len(many["supersede"]) == 4


# ---------------------------------------------------------------- 作废纪律


def test_only_unverified_facts_are_superseded(tmp_path, monkeypatch):
    _cfg(monkeypatch, challenger_auto_supersede=True)
    ws = str(tmp_path)
    (tmp_path / "loot").mkdir()
    (tmp_path / "loot" / "a.txt").write_text("8080 tomcat", encoding="utf-8")

    verified = board.new_step(ws, role="recon", goal="指纹")
    board.record_result(ws, verified, kind="fact", text="8080 tomcat", evidence=["loot/a.txt"])
    unverified = board.new_step(ws, role="web-exploit", goal="猜后台")
    board.record_result(ws, unverified, kind="fact", text="后台大概是 /admin")
    board.verify_results(ws)
    assert board.fact_state(ws, verified["id"])["verified"] is True

    applied = challenger.apply(ws, {
        "verdict": "pivot", "reason": "两条互相矛盾", "advice": "先确认后台",
        "supersede": [verified["id"], unverified["id"], "stp_9999"],
    }, model="deepseek-reasoner")

    assert applied == [unverified["id"]]            # 已核的、不存在的都不动
    assert board.fact_state(ws, verified["id"])["verified"] is True
    text = board.project(ws)
    assert "### 已作废" in text and "后台大概是 /admin" in text.split("### 已作废")[-1]
    assert "8080 tomcat" in text.split("### 已作废")[0]   # 已核事实仍在"已确认"


def test_auto_supersede_switch_off_keeps_proposals(tmp_path, monkeypatch):
    _cfg(monkeypatch, challenger_auto_supersede=False)
    ws = str(tmp_path)
    step = board.new_step(ws, role="web-exploit", goal="猜后台")
    board.record_result(ws, step, kind="fact", text="后台大概是 /admin")
    applied = challenger.apply(ws, {
        "verdict": "pivot", "reason": "证据不足", "supersede": [step["id"]],
    })
    assert applied == []
    row = challenger.last_note(ws)
    assert row["proposed"] == [step["id"]] and row["superseded"] == []


# ---------------------------------------------------------------- 端到端


def test_challenge_end_to_end_records_and_formats(tmp_path, monkeypatch):
    _cfg(monkeypatch, board_challenge_after=3)
    ws = str(tmp_path)
    _plateau(ws, 3)
    calls = {}

    async def fake_query(**kwargs):
        calls.update(kwargs)
        return json.dumps({
            "verdict": "pivot", "reason": "upload 各种扩展名都被拦",
            "supersede": [], "next_role": "src-hunt",
            "next_coverage_key": "src|config", "advice": "读部署配置找入口",
        }, ensure_ascii=False)

    monkeypatch.setattr("backend.ctfagent.agents.pi_runtime.query_text", fake_query)
    result = asyncio.run(challenger.challenge(ws, project_id="p1", context_line="第 5 回合"))

    assert result["verdict"] == "pivot"
    assert calls["role"] == "challenger"
    assert calls["tools"] is False
    assert calls["model"] == "deepseek-reasoner"      # 与主手不同
    assert challenger.last_note(ws)["verdict"] == "pivot"

    note = challenger.format_note(result)
    assert "挑战者·异构复核｜换方向" in note
    assert "src-hunt" in note and "src|config" in note
    assert "不要原样重跑" in note


def test_challenge_never_raises_on_model_failure(tmp_path, monkeypatch):
    _cfg(monkeypatch, board_challenge_after=2)
    ws = str(tmp_path)
    _plateau(ws, 3)

    async def boom(**_kwargs):
        raise RuntimeError("模型超时")

    monkeypatch.setattr("backend.ctfagent.agents.pi_runtime.query_text", boom)
    assert asyncio.run(challenger.challenge(ws)) is None
    assert challenger.last_note(ws) is None          # 失败不落板（下次还能重试）


def test_format_note_ignores_continue():
    assert challenger.format_note({"verdict": "continue", "advice": "其实有进展"}) == ""
    assert challenger.format_note(None) == ""


def test_projection_carries_last_challenge_conclusion(tmp_path, monkeypatch):
    """挑战者的结论要留在投影里：一次性注入丢了，下一回合还得看得见。"""
    _cfg(monkeypatch, board_challenge_after=2)
    ws = str(tmp_path)
    _plateau(ws, 3)
    challenger.apply(ws, {
        "verdict": "pivot", "reason": "upload 全部被拦，别再试扩展名",
        "advice": "去读部署配置", "next_role": "src-hunt",
        "next_coverage_key": "src|config", "supersede": [],
    }, model="deepseek-reasoner")

    text = board.project(ws)
    assert "异构挑战者（deepseek-reasoner）" in text
    assert "upload 全部被拦" in text
    assert "src|config" in text

    metrics = board.metrics(ws)
    assert metrics["challenges"] == 1 and metrics["challenge_pivots"] == 1
