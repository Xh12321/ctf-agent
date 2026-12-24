"""worker 静默思考的独立宽限：宽限内保护，超时后仍能 idle 收口。

回归三点：
1. `_thinking_active=True` 且没有 delta/usage 时，只在 thinking_grace 内阻止收口；
2. 超过宽限的静默思考会被 idle 收口，不再无限挂住回合；
3. 正常活动持续续期、以及 cmd_inflight 的长网络仍受保护。
"""
from __future__ import annotations

import asyncio

import backend.ctfagent.agents.session as session_mod
from backend.ctfagent.test_p1_scheduling import _Harness


def _patch(monkeypatch, *, grace: float, idle: float = 0.03, cap: float = 3.0) -> None:
    async def no_emit(*_args, **_kwargs):
        return None

    async def no_pending(_project_id):
        return []

    monkeypatch.setattr(session_mod, "emit", no_emit)
    monkeypatch.setattr(
        "backend.ctfagent.graph.store.findings_pending_secondary", no_pending,
    )
    monkeypatch.setattr(session_mod.settings, "worker_after_lead_idle_sec", idle)
    monkeypatch.setattr(session_mod.settings, "turn_must_close_sec", cap)
    monkeypatch.setattr(session_mod, "_thinking_grace_sec", lambda: grace)


def test_thinking_grace_config_default_and_env_override(monkeypatch):
    """缺省夹到回合闸以内；环境变量优先；非法值回落默认而不是 0。

    2026-12-15 审计 §9.3-③：原缺省 900s **大于回合闸 420s** ——
    这个"保护期"永远用不上（回合闸先把回合关掉了），等于没有保护。
    现在缺省取 `min(900, turn_must_close_sec)`。
    """
    monkeypatch.delenv("CTF_AGENT_THINKING_GRACE_SEC", raising=False)
    monkeypatch.setattr(session_mod.settings, "turn_must_close_sec", 420, raising=False)
    monkeypatch.setattr(session_mod.settings, "thinking_grace_sec", 900.0, raising=False)
    assert session_mod._thinking_grace_sec() == 420.0
    monkeypatch.setenv("CTF_AGENT_THINKING_GRACE_SEC", "12.5")
    assert session_mod._thinking_grace_sec() == 12.5
    monkeypatch.setenv("CTF_AGENT_THINKING_GRACE_SEC", "not-a-number")
    assert session_mod._thinking_grace_sec() == 420.0


def test_max_reasoning_watchdog_defaults_do_not_kill_at_six_minutes():
    """全 max 下 6 分钟不足以判定卡死。"""
    from backend.ctfagent.config import settings
    assert int(settings.turn_hang_sec) >= 900
    assert float(settings.worker_after_lead_idle_sec) >= 120
    assert float(settings.thinking_grace_sec) >= 900


def test_silent_thinking_is_closed_after_grace(monkeypatch):
    """宽限内静默思考受保护；超过宽限必须收口（flag 仍为 True）。"""

    async def scenario():
        started = asyncio.Event()
        hold = asyncio.Event()

        async def dispatch(role, _instruction, sess):
            if role == "lead":
                return "lead-done"
            sess._thinking_active = True
            started.set()
            await hold.wait()  # 永远没有 delta/usage
            return "unreachable"

        harness = _Harness(dispatch)
        turn = asyncio.create_task(harness.agent.run_turn("work"))
        await asyncio.wait_for(started.wait(), timeout=0.5)
        # 宽限 0.35s 内：静默思考仍保护，不能被 idle 误杀。
        await asyncio.sleep(0.12)
        assert harness.sessions["recon"].abort_count == 0
        # 超过宽限后：即使 _thinking_active 还是 True，也必须收口。
        result = await asyncio.wait_for(turn, timeout=2.0)
        assert harness.sessions["recon"].abort_count >= 1
        assert isinstance(result, dict)

    _patch(monkeypatch, grace=0.35)
    asyncio.run(scenario())


def test_continuing_activity_keeps_thinking_worker_alive(monkeypatch):
    """正常 delta/usage 续期时，思考宽限不能被误判成静默。"""

    async def scenario():
        started = asyncio.Event()

        async def dispatch(role, _instruction, sess):
            if role == "lead":
                return "lead-done"
            sess._thinking_active = True
            started.set()
            # 0.12s 一次真实活动 > idle_grace(0.03)：只有思考保护能让它活下来；
            # 总时长 0.6s 超过 thinking_grace(0.5)，靠持续活动续期。
            for _ in range(5):
                sess.on_activity()
                await asyncio.sleep(0.12)
            sess._thinking_active = False
            return "thought-completed"

        harness = _Harness(dispatch)
        turn = asyncio.create_task(harness.agent.run_turn("work"))
        await asyncio.wait_for(started.wait(), timeout=0.5)
        result = await asyncio.wait_for(turn, timeout=2.0)
        assert "thought-completed" in result["text"]
        assert harness.sessions["recon"].abort_count == 0

    _patch(monkeypatch, grace=0.5)
    asyncio.run(scenario())


def test_cmd_inflight_still_protects_past_thinking_grace(monkeypatch):
    """cmd_inflight 的长网络/命令仍无条件保护，不受思考宽限影响。"""

    async def scenario():
        started = asyncio.Event()
        release = asyncio.Event()

        async def dispatch(role, _instruction, sess):
            if role == "lead":
                return "lead-done"
            sess._thinking_active = True
            harness.agent.ctx.cmd_inflight = 1
            started.set()
            await release.wait()
            harness.agent.ctx.cmd_inflight = 0
            sess._thinking_active = False
            return "long-command-finished"

        harness = _Harness(dispatch)
        turn = asyncio.create_task(harness.agent.run_turn("work"))
        await asyncio.wait_for(started.wait(), timeout=0.5)
        # 0.45s 远超 thinking_grace(0.2)，但 cmd_inflight=1 仍须保护。
        await asyncio.sleep(0.45)
        assert harness.sessions["recon"].abort_count == 0
        release.set()
        result = await asyncio.wait_for(turn, timeout=1.5)
        assert "long-command-finished" in result["text"]
        assert harness.sessions["recon"].abort_count == 0

    _patch(monkeypatch, grace=0.2)
    asyncio.run(scenario())
