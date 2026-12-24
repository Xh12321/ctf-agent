"""campaign 多旗续跑（2026-12-24，Muteki 拆解 L2）。

muteki 在 `MUTEKI_WORKER_EXECUTION_MODE=campaign` 下不到平台确认全部 flag 不收工
（`finish_worker=false`，同一 session 一直续跑）。ctf-agent 的调度层
（`benchmark._completed_sub_ids`）早就按 `ctf_full_score` 判 complete，
但**回合层的收工闸** `objective.hard_stop_exempt` 只要 `flags_correct > 0` 就放行，
于是多旗题拿到第一面旗就把 run 关掉：

- 调度层认为这题没做完（`known_total > got`）→ 稍后再开一次；
- 但新 run 是**新环境/新上下文**，前面拿下的立足点、已测覆盖、事实板全部作废；
- 实测代价：tsecbench v2 是 50 题 / 100 flag，平均每题两面旗，等于每次都白丢半面。

这里钉住：总旗数**已知**且没拿满 → 不停；旗数未知 → 保持旧行为（估出来的数字永不据此收工）。
"""
from __future__ import annotations

from backend.ctfagent.objective import hard_stop_exempt


def test_single_flag_task_stops_after_first_flag():
    assert hard_stop_exempt("flag", flags_correct=1) is True
    assert hard_stop_exempt("flag", flags_correct=1, flags_needed=1, flags_needed_known=True) is True


def test_multi_flag_known_total_keeps_running():
    # 2 面旗只拿到 1 面：继续
    assert hard_stop_exempt(
        "flag", flags_correct=1, flags_needed=2, flags_needed_known=True,
    ) is False
    # 从 project 配置里拿到的显式 flag_count 同样有效
    assert hard_stop_exempt("flag", flags_correct=1, flag_count=3) is False
    # 拿满就停
    assert hard_stop_exempt(
        "flag", flags_correct=2, flags_needed=2, flags_needed_known=True,
    ) is True
    assert hard_stop_exempt("flag", flags_correct=3, flag_count=3) is True


def test_unknown_total_keeps_legacy_stop():
    """旗数未知时不能续跑：默认 1 只是占位，拿它判"还差几面"会无限空转。"""
    assert hard_stop_exempt("flag", flags_correct=1, flags_needed=4) is True
    assert hard_stop_exempt("flag", flags_correct=1, flags_needed=0) is True


def test_zero_flags_never_stops():
    for kwargs in (
        {},
        {"flags_needed": 2, "flags_needed_known": True},
        {"flag_count": 1},
    ):
        assert hard_stop_exempt("flag", flags_correct=0, **kwargs) is False


def test_campaign_switch_restores_legacy_behaviour():
    """回滚开关：campaign=False 时第一面旗就停（旧行为），便于 A/B。"""
    assert hard_stop_exempt(
        "flag", flags_correct=1, flags_needed=2, flags_needed_known=True, campaign=False,
    ) is True


def test_non_flag_objectives_unchanged():
    assert hard_stop_exempt("src", verified_high=1, untested_types=0) is True
    assert hard_stop_exempt("src", verified_high=1, untested_types=2) is False
    assert hard_stop_exempt("getshell", achievements=["getshell"], untested_types=0) is False


def test_loop_passes_campaign_inputs(monkeypatch):
    """`loop._ultimate_goal_met` 必须把 ctx 的旗数与已知性透传给收工闸。"""
    from backend.ctfagent.engine import loop
    from backend.ctfagent import objective as obj_mod

    seen = {}

    def fake(obj, **kwargs):
        seen.update(kwargs, obj=obj)
        return False

    monkeypatch.setattr(obj_mod, "hard_stop_exempt", fake)

    ctx = type("Ctx", (), {})()
    ctx.goal_reached = False
    ctx.flags_correct = 1
    ctx.flags_needed = 2
    ctx.flags_needed_known = True
    ctx.project = {"id": "p", "config": {"flag_count": 2}}
    agent = type("A", (), {"ctx": ctx})()

    assert loop._ultimate_goal_met({"nodes": []}, agent, "flag") is False
    assert seen["flags_correct"] == 1
    assert seen["flags_needed"] == 2
    assert seen["flags_needed_known"] is True
    assert seen["flag_count"] == 2
    assert seen["campaign"] is True
