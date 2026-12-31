"""时间盒硬闸：≥150% 时这一回合只再给 1 次**动作**（全量：一切会动目标/花预算的工具）。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent import timebox  # noqa: E402
from backend.ctfagent.engine import timebox_cap as tc  # noqa: E402


def _project(score=100, difficulty="easy", elapsed_ratio=2.0):
    """造一个"已花掉 elapsed_ratio × 预算"的项目（用 created_at 反推）。"""
    import time

    b = timebox.budget_minutes(score, difficulty, [])
    started = time.time() - elapsed_ratio * b * 60.0
    return {
        "id": "p-cap",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)),
        "config": {"benchmark": {"score": score, "difficulty": difficulty}},
    }


def test_stage_detection_matches_timebox():
    tc.reset()
    assert tc.stage_of(_project(elapsed_ratio=0.1)) == "within"
    assert tc.stage_of(_project(elapsed_ratio=2.0)) == "over"


def test_only_one_action_per_turn_when_over():
    tc.reset()
    p = _project(elapsed_ratio=2.0)
    assert tc.check("run_cmd", p, "p1", "r1") == ""
    second = tc.check("http_request", p, "p1", "r1")
    assert "时间盒已超支" in second and "1 次" in second


def test_new_turn_gets_a_fresh_budget():
    tc.reset()
    p = _project(elapsed_ratio=2.0)
    assert tc.check("run_cmd", p, "p1", "r1") == ""
    assert tc.check("run_cmd", p, "p1", "r1")          # 第 2 次被挡
    assert tc.check("run_cmd", p, "p1", "r2") == ""    # 下一回合重新给 1 次


def test_bookkeeping_and_flag_tools_are_never_gated():
    tc.reset()
    p = _project(elapsed_ratio=2.0)
    for _ in range(5):
        assert tc.check("report_flag", p, "p1", "r1") == ""
        assert tc.check("write_file", p, "p1", "r1") == ""
        assert tc.check("coverage_mark", p, "p1", "r1") == ""
    # 这些调用不该把动作额度吃掉
    assert tc.check("run_cmd", p, "p1", "r1") == ""


def test_no_cap_before_over():
    tc.reset()
    p = _project(elapsed_ratio=0.5)
    for _ in range(5):
        assert tc.check("run_cmd", p, "p1", "r1") == ""


def test_non_benchmark_project_is_never_gated():
    tc.reset()
    for _ in range(5):
        assert tc.check("run_cmd", {"id": "x", "config": {}}, "p1", "r1") == ""


def test_expansive_tools_share_one_budget():
    """超支后 `delegate` / `recon` / 扫网段 与 curl 共用同一次动作额度。

    以前只挡 run_cmd / http_request，于是"一次开一群工人""一开扫一片网段"完全不受限 ——
    它们比再发一条 curl 贵得多。
    """
    tc.reset()
    p = _project(elapsed_ratio=2.0)
    assert tc.check("delegate", p, "p1", "r1") == ""      # 第一次：收口常用它
    for tool in ("run_cmd", "http_request", "sweep_host", "lan_sweep", "delegate"):
        assert "时间盒已超支" in tc.check(tool, p, "p1", "r1"), tool


def test_free_tools_are_listed_and_never_gated():
    tc.reset()
    p = _project(elapsed_ratio=2.0)
    for tool in tc.FREE_TOOLS:
        assert tool not in tc.GATED_TOOLS, tool
        for _ in range(2):
            assert tc.check(tool, p, "p1", "r1") == "", tool
    # 记账工具没有吃掉动作额度
    assert tc.check("run_cmd", p, "p1", "r1") == ""


def test_budget_comes_back_every_turn():
    """"每回合 1 次"必须是**每回合**：没有回合重置，它就变成"整跑 1 次"。

    这条是本地 e2e 逼出来的（回拨到 over 后 entry_probe 连发 25 次全被挡）：
    计数键是 (project_id, run_id)，run 里有很多回合，键不变就一直累加。
    """
    tc.reset()
    p = _project(elapsed_ratio=2.0)
    assert tc.check("run_cmd", p, "p1", "r1") == ""
    assert "时间盒已超支" in tc.check("run_cmd", p, "p1", "r1")
    tc.reset_turn("p1", "r1")                       # 下一个回合
    assert tc.check("run_cmd", p, "p1", "r1") == ""
    assert "时间盒已超支" in tc.check("entry_probe", p, "p1", "r1")
    # 只清自己那一路，别的 run 的额度不许被顺手清掉
    assert "时间盒已超支" in tc.check("run_cmd", p, "p1", "r1")
    tc.check("run_cmd", p, "p2", "r2")
    tc.reset_turn("p1", "r1")
    assert "时间盒已超支" in tc.check("run_cmd", p, "p2", "r2")


def test_blocked_calls_are_countable_per_run():
    """被挡的调用不落 tool_result，所以必须另有一本账 —— 否则"超支后一直撞闸"看不见。"""
    tc.reset()
    p = _project(elapsed_ratio=2.0)
    assert tc.blocked("p1", "r1") == 0
    assert tc.check("run_cmd", p, "p1", "r1") == ""        # 放行那次不算
    for i in range(1, 4):
        assert "时间盒已超支" in tc.check("delegate", p, "p1", "r1")
        assert tc.blocked("p1", "r1") == i
    # 分路记账：别的 run 不受影响
    assert tc.blocked("p1", "r2") == 0
    assert tc.blocked_stats() == {"p1#r1": 3}
    # 回合重置不清这本账（它记的是"这一跑撞了多少次"，不是本回合额度）
    tc.reset_turn("p1", "r1")
    assert tc.blocked("p1", "r1") == 3


def test_every_block_emits_one_log_line():
    """挡回时要落一行日志（带第几次）：这是复盘唯一的入口。"""
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    i = src.index("def _with_timebox_gate(ctx, fn, *,")
    block = src[i:i + 2000]
    assert "动作被时间盒闸挡回" in block
    assert "_tc.blocked(" in block
    assert '"message": f"⏱ 动作被时间盒闸挡回' in block


def test_tool_lists_only_name_real_tools():
    """清单漂移守门：两个清单里的每个名字都必须是 `tools.py` 里真有的工具。

    白名单式清单最容易烂在"写进去的名字根本不存在"上（`recon` 就这么躺过一版）：
    它不会报错，只会在测试里假装挡过、实际什么都没挡。
    """
    import re

    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    real = set(re.findall(r'^    @tool\(\n(?:.*\n)*?        "([a-z_]{3,26})",\n', src, re.M))
    assert real, "没抽到工具名，正则失效了"
    assert not [t for t in tc.GATED_TOOLS if t not in real]
    assert not [t for t in tc.FREE_TOOLS if t not in real]
    # 每个真工具都必须落在两边之一：漏掉的默认是"不挡"，那是静默失效。
    assert not (real - set(tc.GATED_TOOLS) - set(tc.FREE_TOOLS))


def test_wiring_has_a_single_central_gate():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    # 中央包装：构造处每个工具都过一道
    # 2026-12-24：签名多了一个 `role`（lead 面读数要用），仍是同一个中央包装。
    assert "def _with_timebox_gate(ctx, fn, *, role: str = \"\")" in src
    # 回合重置真的接在回合开头（loop 的 create_task 之前那一处）
    loop_src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_reset_tb_turn(ctx_obj)" in loop_src
    assert "turn_deadline_mono = (" in loop_src
    assert "_with_timebox_gate(ctx, _with_evidence_record(" in src
    # 函数体内不再各自挡（会双计，把"1 次"变成"0 次"）
    for _name in ("run_cmd", "http_request"):
        assert f'_timebox_cap_error(ctx, "{_name}")' not in src
    # 交旗与写文件路径里不能出现这道闸
    i = src.index("async def report_flag")
    assert "_timebox_cap_error" not in src[i:i + 400]


# ------------------------------------------------------- 接线级（真构造工具）
def _agent_ctx(tmp_path, project):
    import asyncio  # noqa: F401

    from backend.ctfagent.agents.context import AgentContext
    from backend.ctfagent.exec.guard import Guard
    from backend.ctfagent.scope import Scope

    scope = Scope(targets=[], mode="strict")
    ctx = AgentContext(
        project_id="p_cap_wiring",
        workspace_dir=str(tmp_path / "ws"),
        loot_dir=str(tmp_path / "loot"),
        scope=scope, guard=Guard(scope),
    )
    ctx.project = project
    ctx.objective = "flag"
    ctx.run_id = "run-cap-wiring"
    return ctx


def _built_tools(ctx):
    from backend.ctfagent.agents import tools as T

    return {t._ctfagent_name: t for t in T.build_ctfagent_tools(ctx)}


def _txt(out) -> str:
    return "\n".join(c.get("text", "") for c in (out or {}).get("content", []))


def test_over_budget_blocks_delegate_through_the_real_constructor(tmp_path, monkeypatch):
    """真正走 `build_ctfagent_tools` 构造出来的 `delegate` 也要被挡住。

    这是本轮的重点：清单里加名字是"文档"，只有构造层统一包一层才是"接线"。
    `delegate` 自己函数体里没有这道闸，所以这条测试红了就说明包装没生效。
    """
    import asyncio

    tc.reset()
    ctx = _agent_ctx(tmp_path, _project(elapsed_ratio=2.0))
    # 这里不真派工：先占掉本回合那 1 次动作额度。
    monkeypatch.setattr(tc, "ACTIONS_PER_TURN", 0)
    tools = _built_tools(ctx)
    out = asyncio.run(tools["delegate"]({"role": "recon", "task": "扫一下 80 端口"}))
    assert "时间盒已超支" in _txt(out)
    assert out.get("isError") or out.get("is_error")


def test_over_budget_never_blocks_wrapup_tools(tmp_path):
    import asyncio

    tc.reset()
    ctx = _agent_ctx(tmp_path, _project(elapsed_ratio=2.0))
    tools = _built_tools(ctx)
    # 记账/写结论/交旗路径必须照常能走（否则闸会挡掉收尾本身），而且不烧额度：
    for _ in range(3):
        out = asyncio.run(tools["write_file"]({"path": "FINDINGS.md", "content": "x"}))
        assert "时间盒已超支" not in _txt(out)
    assert tc.stats() == {}, tc.stats()          # 一次都没记进动作计数
    assert "时间盒已超支" not in tc.check("run_cmd", ctx.project, ctx.project_id, ctx.run_id)
