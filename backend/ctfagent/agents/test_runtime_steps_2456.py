"""第 2/4/5/6 步运行时回归：直连、Worker 生命周期、reasoning 与升级链。"""
from __future__ import annotations

import asyncio
import copy
import json

import httpx
import pytest

from .. import llm_gateway
from ..engine import escalation as escalation_mod
from ..engine.escalation import (
    chain_models,
    chain_provider,
    next_escalation_model,
    next_escalation_route,
)
from ..test_p1_scheduling import _Harness
from . import pi_runtime
from . import session as session_mod


class _Response:
    status_code = 200
    text = ""

    def json(self):
        return {
            "choices": [{"message": {"content": "direct-answer"}}],
            "usage": {
                "prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18,
                "prompt_tokens_details": {"cached_tokens": 5},
            },
        }


class _Client:
    def __init__(self) -> None:
        self.is_closed = False
        self.calls = []

    async def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return _Response()


def _profile():
    return {
        "defaultProvider": "deepseek", "defaultModel": "deepseek-flash",
        "providers": {
            "deepseek": {
                "baseUrl": "https://api.deepseek.com/v1", "api": "openai-completions",
                "apiKey": "$DEEPSEEK_API_KEY",
                "models": copy.deepcopy(pi_runtime._default_deepseek_models()),
            },
        },
    }


def _pin_legacy_pi(monkeypatch) -> None:
    """把 CLI 版本钉在 <1.6：那时 `--thinking` 只到 xhigh，max 必须降档。

    不钉的话这几条用例会随**机器上装的 pi** 变脸（本地装了 1.11 就全红）——
    被测的是"max 怎么映射到 CLI 档位"，不是"这台机器什么版本"。
    """
    monkeypatch.setattr(pi_runtime, "pi_cli_supports_max", lambda: False)


def _patch_profile(monkeypatch, client):
    monkeypatch.setattr(pi_runtime, "load_pi_models", lambda: copy.deepcopy(_profile()))
    monkeypatch.setattr(pi_runtime, "_SHARED_HTTP_CLIENT", client)
    monkeypatch.setattr(pi_runtime, "_gateway_on", lambda: False)
    monkeypatch.setattr(pi_runtime.settings, "pi_base_url", "")
    monkeypatch.setattr(pi_runtime.settings, "pi_role_models", "")
    monkeypatch.setattr(llm_gateway, "hosted_enabled", lambda: False)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "unit-test-key")


@pytest.mark.asyncio
async def test_query_text_uses_shared_openai_client_route_reasoning_and_usage(monkeypatch):
    client = _Client()
    _patch_profile(monkeypatch, client)
    events = []

    async def emit(pid, kind, payload, run_id=None):
        events.append((pid, kind, payload))

    first = await pi_runtime.query_text(
        system_prompt="system", user_prompt="question", role="supervisor",
        project_id="p-direct", emit=emit, timeout=1,
    )
    second = await pi_runtime.query_text(
        system_prompt="system", user_prompt="again", role="recon",
        project_id="p-direct", emit=emit, timeout=1,
    )
    assert first == second == "direct-answer"
    assert len(client.calls) == 2
    url, request = client.calls[0]
    assert url == "https://api.deepseek.com/v1/chat/completions"
    assert request["headers"]["Authorization"] == "Bearer unit-test-key"
    assert request["json"]["model"] == "deepseek-flash"
    assert request["json"]["reasoning_effort"] == "max"
    assert request["json"]["messages"][0] == {"role": "system", "content": "system"}
    assert client.calls[1][1]["json"]["reasoning_effort"] == "high"
    usage = [p for _, kind, p in events if kind == "usage"]
    assert usage[0]["total"] == 18
    assert usage[0]["cumulative_tokens"] == 18
    assert usage[0]["last_context_tokens"] == 18
    assert usage[0]["cache_read"] == 5


@pytest.mark.asyncio
async def test_shared_client_is_lazy_singleton_and_hosted_override_is_whitelisted(monkeypatch):
    client = _Client()
    _patch_profile(monkeypatch, client)
    monkeypatch.setattr(pi_runtime, "_SHARED_HTTP_CLIENT", None)
    made = []

    def factory(**kwargs):
        made.append(kwargs)
        return client

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    for _ in range(2):
        assert await pi_runtime.query_text(
            system_prompt="s", user_prompt="u", role="evolve", timeout=1,
        ) == "direct-answer"
    assert len(made) == 1

    monkeypatch.setattr(llm_gateway, "hosted_enabled", lambda: True)
    monkeypatch.setattr(pi_runtime.settings, "pi_base_url", "https://not-allowed.example/v1")
    with pytest.raises(ValueError, match="托管模型地址"):
        await pi_runtime.query_text(system_prompt="s", user_prompt="u", timeout=1)


def test_reasoning_role_stage_map_is_passed_to_pi(tmp_path, monkeypatch):
    _pin_legacy_pi(monkeypatch)
    # 分档口径：执行角色 medium、报告类 low、决策/深度逆向 max
    expected = {
        "recon": "medium", "flag-hunt": "medium", "evolve": "medium",
        "report": "low", "web-exploit": "medium", "reverse": "max",
        "protocol-model": "max", "supervisor": "max",
    }
    for role, effort in expected.items():
        assert pi_runtime.reasoning_effort_for(role) == effort
    assert pi_runtime.reasoning_effort_for("web-exploit", stage="stall") == "max"
    assert pi_runtime.reasoning_effort_for("reverse", model="deepseek-reasoner") == "max"
    for stage in ("escalated", "escalation", "stall", "upgrade"):
        assert pi_runtime.reasoning_effort_for("lead", stage=stage) == "max"

    sess = pi_runtime.PiSession(
        cwd=str(tmp_path), system_prompt="system", role="reverse", tools=False,
        provider="deepseek", model="deepseek-flash", stage="escalated",
    )
    cmd = sess._cmd()
    # 语义档保留 max；Pi CLI 只认 xhigh，绝不能把 max 原样传给 CLI。
    assert sess.reasoning_effort == "max"
    assert cmd[cmd.index("--thinking") + 1] == "xhigh"
    assert cmd[cmd.index("--thinking") + 1] in pi_runtime.PI_THINKING_LEVELS
    assert "max" not in cmd


@pytest.mark.asyncio
async def test_reverse_max_reaches_pi_xhigh_and_provider_max(tmp_path, monkeypatch):
    """reverse → max → Pi --thinking xhigh → 直连 provider reasoning_effort=max。"""
    _pin_legacy_pi(monkeypatch)
    client = _Client()
    _patch_profile(monkeypatch, client)
    profile = pi_runtime._openai_query_profile("reverse", "deepseek-flash")
    assert profile is not None
    assert profile["reasoning_effort"] == "max"
    await pi_runtime._query_openai(
        system_prompt="s", user_prompt="u", timeout=1,
        profile=profile, role="reverse", project_id="p-direct", emit=None,
    )
    assert client.calls[0][1]["json"]["reasoning_effort"] == "max"

    sess = pi_runtime.PiSession(
        cwd=str(tmp_path), system_prompt="system", role="reverse", tools=False,
        provider="deepseek", model="deepseek-flash",
    )
    cmd = sess._cmd()
    assert sess.reasoning_effort == "max"
    assert cmd[cmd.index("--thinking") + 1] == "xhigh"
    assert cmd[cmd.index("--thinking") + 1] in pi_runtime.PI_THINKING_LEVELS
    assert "max" not in cmd


@pytest.mark.parametrize("stage", ["escalated", "escalation", "stall", "upgrade"])
def test_escalation_stage_uses_max_and_pi_xhigh(tmp_path, monkeypatch, stage):
    _pin_legacy_pi(monkeypatch)
    assert pi_runtime.reasoning_effort_for("lead", stage=stage) == "max"
    sess = pi_runtime.PiSession(
        cwd=str(tmp_path), system_prompt="system", role="lead", tools=False,
        provider="deepseek", model="deepseek-flash", stage=stage,
    )
    assert sess.reasoning_effort == "max"
    cmd = sess._cmd()
    assert cmd[cmd.index("--thinking") + 1] == "xhigh"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("role", "internal", "pi_flag", "provider_effort"),
    [
        # 内部 medium → provider 实际发 high（官方三档：medium/high 同档）
        ("flag-hunt", "medium", "medium", "high"),
        ("lead", "max", "max", "max"),
        ("web-exploit", "medium", "medium", "high"),
    ],
)
async def test_role_effort_chain_reaches_pi_and_provider(
    tmp_path, monkeypatch, role, internal, pi_flag, provider_effort,
):
    """角色口径在 Pi CLI 与 provider 两侧各自映射到合法档位。"""
    monkeypatch.setattr(pi_runtime, "pi_cli_supports_max", lambda: True)
    assert pi_runtime.reasoning_effort_for(role) == internal
    sess = pi_runtime.PiSession(
        cwd=str(tmp_path), system_prompt="system", role=role, tools=False,
        provider="deepseek", model="deepseek-flash",
    )
    cmd = sess._cmd()
    assert sess.reasoning_effort == internal
    assert cmd[cmd.index("--thinking") + 1] == pi_flag

    client = _Client()
    _patch_profile(monkeypatch, client)
    profile = pi_runtime._openai_query_profile(role, "deepseek-flash")
    assert profile is not None
    assert profile["reasoning_effort"] == internal
    await pi_runtime._query_openai(
        system_prompt="s", user_prompt="u", timeout=1,
        profile=profile, role=role, project_id="p-direct", emit=None,
    )
    assert client.calls[0][1]["json"]["reasoning_effort"] == provider_effort


@pytest.mark.asyncio
async def test_minimal_maps_to_provider_low(monkeypatch):
    """minimal 在直连侧收敛到 provider 官方低档 low。"""
    client = _Client()
    _patch_profile(monkeypatch, client)
    profile = pi_runtime._openai_query_profile("lead", "deepseek-flash")
    assert profile is not None
    profile["reasoning_effort"] = "minimal"
    await pi_runtime._query_openai(
        system_prompt="s", user_prompt="u", timeout=1,
        profile=profile, role="lead", project_id="p-direct", emit=None,
    )
    assert client.calls[0][1]["json"]["reasoning_effort"] == "low"


def test_default_escalation_chain_is_nonempty_and_deepseek_models_are_complete(tmp_path, monkeypatch):
    # 默认链跟随控制台 defaultProvider；显式写一个 deepseek 控制台保证 hermetic。
    console = tmp_path / "pi-models.json"
    console.write_text(
        json.dumps(
            {"defaultProvider": "deepseek", "defaultModel": "deepseek-flash", "providers": {}},
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(pi_runtime, "pi_models_file", lambda: console)
    assert chain_models({}) == ["deepseek-flash", "deepseek-reasoner"]
    assert chain_provider({}) == "deepseek"
    explicit = {"model_chain": ["deepseek-flash", "deepseek-reasoner"]}
    assert next_escalation_route(explicit) == ("deepseek", "deepseek-reasoner")
    assert next_escalation_model({}) == "deepseek-reasoner"
    assert next_escalation_route({}) == ("deepseek", "deepseek-reasoner")
    assert next_escalation_model({"model_chain_index": 1}) is None
    assert next_escalation_model({"model_chain": []}) is None

    old = _profile()
    old["providers"]["deepseek"]["models"] = old["providers"]["deepseek"]["models"][:1]
    path = tmp_path / "pi-models.json"
    path.write_text(json.dumps(old), encoding="utf-8")
    monkeypatch.setattr(pi_runtime, "pi_models_file", lambda: path)
    loaded = pi_runtime.load_pi_models()
    models = loaded["providers"]["deepseek"]["models"]
    assert {m["id"] for m in models} == {"deepseek-flash", "deepseek-reasoner"}


@pytest.mark.asyncio
async def test_escalate_persists_default_chain_and_atomic_provider(tmp_path, monkeypatch):
    console = tmp_path / "pi-models.json"
    console.write_text(
        json.dumps(
            {"defaultProvider": "deepseek", "defaultModel": "deepseek-flash", "providers": {}},
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(pi_runtime, "pi_models_file", lambda: console)
    saved = {}

    async def get_project(_pid):
        return {"id": "p-escalate", "config": {"objective": "flag"}}

    async def update_config(_pid, cfg):
        saved.update(copy.deepcopy(cfg))

    async def no_execute(*_args, **_kwargs):
        return None

    async def no_emit(*_args, **_kwargs):
        return None

    monkeypatch.setattr(escalation_mod, "get_project", get_project)
    monkeypatch.setattr(escalation_mod, "update_config", update_config)
    monkeypatch.setattr(escalation_mod.db, "execute", no_execute)
    monkeypatch.setattr("backend.ctfagent.events.emit", no_emit)

    assert await escalation_mod.escalate_model("p-escalate") == "deepseek-reasoner"
    assert saved["model"] == "deepseek-reasoner"
    assert saved["model_provider"] == "deepseek"
    assert saved["model_chain"] == ["deepseek-flash", "deepseek-reasoner"]
    assert saved["model_chain_index"] == 1


def _patch_turn(monkeypatch):
    async def no_emit(*_args, **_kwargs):
        return None

    async def no_pending(_pid):
        return []

    monkeypatch.setattr(session_mod, "emit", no_emit)
    monkeypatch.setattr("backend.ctfagent.graph.store.findings_pending_secondary", no_pending)
    monkeypatch.setattr(session_mod.settings, "worker_after_lead_idle_sec", 0.03, raising=False)
    monkeypatch.setattr(session_mod.settings, "worker_after_lead_max_sec", 0.05, raising=False)
    monkeypatch.setattr(session_mod.settings, "turn_must_close_sec", 2.0, raising=False)


def test_active_worker_is_not_cut_by_legacy_lead_max_budget(monkeypatch):
    async def scenario():
        release = asyncio.Event()
        started = asyncio.Event()

        async def dispatch(role, _instruction, sess):
            if role == "lead":
                return "lead-done"
            started.set()
            while not release.is_set():
                sess.on_activity()
                await asyncio.sleep(0.01)
            return "worker-completed-after-old-max"

        harness = _Harness(dispatch)
        turn = asyncio.create_task(harness.agent.run_turn("work"))
        await asyncio.wait_for(started.wait(), timeout=0.3)
        await asyncio.sleep(0.12)  # 超过旧 max=50ms，仍有自身进展
        assert not turn.done()
        assert harness.sessions["recon"].abort_count == 0
        release.set()
        result = await asyncio.wait_for(turn, timeout=0.4)
        assert "worker-completed-after-old-max" in result["text"]
        assert harness.sessions["recon"].abort_count == 0

    _patch_turn(monkeypatch)
    asyncio.run(scenario())


def test_http_inflight_and_long_thought_are_not_idle(monkeypatch):
    async def scenario():
        http_started = asyncio.Event()
        http_release = asyncio.Event()

        async def fake_http(*_args, **_kwargs):
            http_started.set()
            await http_release.wait()
            return {"status": 200, "body": "ok"}

        async def dispatch(role, _instruction, sess):
            if role == "lead":
                return "lead-done"
            # 第一段覆盖真实包装的 HTTP inflight；第二段覆盖无 delta 的长思考。
            await harness.agent.ctx.http("http://target.test/")
            sess._thinking_active = True
            await asyncio.sleep(0.10)
            sess._thinking_active = False
            return "http-and-thought-completed"

        harness = _Harness(dispatch)
        harness.agent.ctx.http = fake_http
        harness.agent._install_outbound_tracking()
        turn = asyncio.create_task(harness.agent.run_turn("work"))
        await asyncio.wait_for(http_started.wait(), timeout=0.3)
        await asyncio.sleep(0.10)  # 无 RPC 心跳且超过旧 idle/max，也不能 abort
        assert harness.agent.ctx.http_inflight == 1
        assert harness.agent.ctx.outbound_inflight == 1
        assert harness.sessions["recon"].abort_count == 0
        http_release.set()
        result = await asyncio.wait_for(turn, timeout=0.5)
        assert "http-and-thought-completed" in result["text"]
        assert harness.agent.ctx.http_inflight == 0
        assert harness.agent.ctx.outbound_inflight == 0
        assert harness.sessions["recon"].abort_count == 0

    _patch_turn(monkeypatch)
    asyncio.run(scenario())
