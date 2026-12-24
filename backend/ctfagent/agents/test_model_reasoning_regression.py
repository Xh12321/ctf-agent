"""模型回归第一批：reasoning map 迁移、xhigh 降级与 400 重试。

覆盖六项中的：
1. 默认/已有 pi-models.json 的 thinkingLevelMap、reasoningEffortMap 迁移；
2. _query_openai 不原样发送 xhigh、按 reasoning_effort/thinking 报错降级、
   其它 400 不吞、重试成功后仍记 usage。
"""
from __future__ import annotations

import asyncio
import copy
import json

import httpx
import pytest

from ..engine import escalation as escalation_mod
from ..engine.escalation import (
    chain_models,
    chain_provider,
    next_escalation_model,
    next_escalation_route,
)
from . import pi_runtime


def _models_file(tmp_path, data: dict):
    path = tmp_path / "pi-models.json"
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return path


def _profile(effort: str = "xhigh") -> dict:
    return {
        "provider": "deepseek",
        "model": "deepseek-flash",
        "api_key": "unit-key",
        "url": "https://api.deepseek.com/v1/chat/completions",
        "reasoning_effort": effort,
        "thinking_level_map": copy.deepcopy(pi_runtime.PROVIDER_THINKING_LEVEL_MAP),
        "reasoning_effort_map": copy.deepcopy(pi_runtime.PROVIDER_EFFORT_MAP),
    }


def _ok_body() -> dict:
    return {
        "choices": [{"message": {"content": "direct-answer"}}],
        "usage": {
            "prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110,
            "prompt_cache_hit_tokens": 80,
        },
    }


class _Response:
    def __init__(self, status: int, payload: dict | None) -> None:
        self.status_code = status
        self._payload = payload
        self.text = json.dumps(payload) if payload is not None else ""

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class _Client:
    def __init__(self, responses) -> None:
        self.responses = list(responses)
        self.calls: list[dict] = []
        self.is_closed = False

    async def post(self, url, **kwargs):
        self.calls.append({"url": url, "json": copy.deepcopy(kwargs.get("json") or {})})
        return self.responses.pop(0)


async def _run_query(monkeypatch, responses, *, effort="xhigh", emit_events=None):
    client = _Client(responses)
    monkeypatch.setattr(pi_runtime, "_shared_llm_http_client", lambda: client)

    async def emit(project_id, kind, payload, run_id=None):
        if emit_events is not None:
            emit_events.append((project_id, kind, payload))

    result = await pi_runtime._query_openai(
        system_prompt="system", user_prompt="question", timeout=5,
        profile=_profile(effort), role="reverse", project_id="p-direct", emit=emit,
    )
    return result, client


# ---------------------------------------------------------------------------
# 1. 默认值 / 已有 pi-models.json 迁移
# ---------------------------------------------------------------------------

def test_default_models_use_passthrough_maps():
    # 官方口径：provider 只收 low/high/max 三档。
    for model in pi_runtime.default_pi_models()["providers"]["deepseek"]["models"]:
        assert model["thinkingLevelMap"] == pi_runtime.PROVIDER_THINKING_LEVEL_MAP
        assert model["compat"]["reasoningEffortMap"] == pi_runtime.PROVIDER_EFFORT_MAP
        for level in ("minimal", "low"):
            assert model["thinkingLevelMap"][level] == "low"
            assert model["compat"]["reasoningEffortMap"][level] == "low"
        for level in ("medium", "high"):
            assert model["thinkingLevelMap"][level] == "high"
            assert model["compat"]["reasoningEffortMap"][level] == "high"
        for level in ("xhigh", "max", "ultra"):
            assert model["thinkingLevelMap"][level] == "max"
            assert model["compat"]["reasoningEffortMap"][level] == "max"


def test_existing_models_file_migrates_maps_without_touching_other_fields(tmp_path, monkeypatch):
    data = {
        "defaultProvider": "openai",
        "defaultModel": "deepseek-flash",
        "providers": {
            "openai": {
                "baseUrl": "https://api.deepseek.com",
                "api": "openai-completions",
                "apiKey": "$DEEPSEEK_API_KEY",
                "models": [{
                    "id": "deepseek-flash",
                    "name": "My Flash",
                    "contextWindow": 123456,
                    "maxTokens": 4096,
                    "input": ["text", "image"],
                    "thinkingLevelMap": {
                        "minimal": None, "low": None, "medium": None,
                        "high": "high", "xhigh": "max",
                    },
                    "cost": {"input": 9.0, "output": 8.0, "cacheRead": 0.5},
                    "compat": {
                        "thinkingFormat": "custom-format",
                        "reasoningEffortMap": {
                            "minimal": "high", "low": "high", "medium": "high",
                            "high": "high", "xhigh": "max",
                        },
                        "userFlag": True,
                    },
                    "userField": {"keep": [1, 2, 3]},
                }],
            },
        },
    }
    path = _models_file(tmp_path, data)
    monkeypatch.setattr(pi_runtime, "pi_models_file", lambda: path)

    loaded = pi_runtime.load_pi_models()
    model = loaded["providers"]["openai"]["models"][0]

    assert model["thinkingLevelMap"] == pi_runtime.PROVIDER_THINKING_LEVEL_MAP
    assert model["compat"]["reasoningEffortMap"] == pi_runtime.PROVIDER_EFFORT_MAP
    # 用户其它字段一个都不能被覆盖
    assert model["name"] == "My Flash"
    assert model["contextWindow"] == 123456
    assert model["maxTokens"] == 4096
    assert model["input"] == ["text", "image"]
    assert model["cost"] == {"input": 9.0, "output": 8.0, "cacheRead": 0.5}
    assert model["compat"]["thinkingFormat"] == "custom-format"
    assert model["compat"]["userFlag"] is True
    assert model["userField"] == {"keep": [1, 2, 3]}

    # 迁移要落盘，下一次 Pi 启动 / 设置页读取看到的也是新口径
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    saved = on_disk["providers"]["openai"]["models"][0]
    assert saved["thinkingLevelMap"] == pi_runtime.PROVIDER_THINKING_LEVEL_MAP
    assert saved["compat"]["reasoningEffortMap"] == pi_runtime.PROVIDER_EFFORT_MAP
    assert saved["name"] == "My Flash"


def test_missing_maps_are_added_for_openai_models(tmp_path, monkeypatch):
    data = {
        "defaultProvider": "openai",
        "defaultModel": "gpt-4.1",
        "providers": {
            "openai": {
                "baseUrl": "https://api.openai.com/v1",
                "api": "openai-completions",
                "apiKey": "sk-test",
                "models": [{"id": "gpt-4.1", "name": "gpt-4.1"}],
            },
        },
    }
    path = _models_file(tmp_path, data)
    monkeypatch.setattr(pi_runtime, "pi_models_file", lambda: path)

    model = pi_runtime.load_pi_models()["providers"]["openai"]["models"][0]
    assert model["thinkingLevelMap"] == pi_runtime.PROVIDER_THINKING_LEVEL_MAP
    assert model["compat"]["reasoningEffortMap"] == pi_runtime.PROVIDER_EFFORT_MAP
    assert model["name"] == "gpt-4.1"


def test_anthropic_models_are_not_given_openai_maps(tmp_path, monkeypatch):
    data = {
        "defaultProvider": "anthropic",
        "defaultModel": "claude-sonnet-4-5",
        "providers": {
            "anthropic": {
                "baseUrl": "https://api.anthropic.com",
                "api": "anthropic-messages",
                "apiKey": "sk-ant",
                "models": [{"id": "claude-sonnet-4-5", "contextWindow": 200000}],
            },
        },
    }
    path = _models_file(tmp_path, data)
    monkeypatch.setattr(pi_runtime, "pi_models_file", lambda: path)

    model = pi_runtime.load_pi_models()["providers"]["anthropic"]["models"][0]
    assert "thinkingLevelMap" not in model
    assert "compat" not in model
    assert model["contextWindow"] == 200000


def test_legacy_map_extra_levels_are_kept(tmp_path, monkeypatch):
    data = {
        "defaultProvider": "deepseek",
        "defaultModel": "deepseek-flash",
        "providers": {
            "deepseek": {
                "baseUrl": "https://api.deepseek.com",
                "api": "openai-completions",
                "apiKey": "$DEEPSEEK_API_KEY",
                "models": [{
                    "id": "deepseek-flash",
                    "thinkingLevelMap": {"minimal": None, "customLevel": "max"},
                    "compat": {"reasoningEffortMap": {"minimal": "high", "customLevel": "max"}},
                }],
            },
        },
    }
    path = _models_file(tmp_path, data)
    monkeypatch.setattr(pi_runtime, "pi_models_file", lambda: path)

    model = pi_runtime.load_pi_models()["providers"]["deepseek"]["models"][0]
    assert model["thinkingLevelMap"]["customLevel"] == "max"
    assert model["compat"]["reasoningEffortMap"]["customLevel"] == "max"
    # 旧口径 minimal -> minimal 也收敛到官方 low。
    assert model["thinkingLevelMap"]["minimal"] == "low"
    assert model["compat"]["reasoningEffortMap"]["minimal"] == "low"


def test_provider_tier_maps_converge_to_official_three_levels():
    """官方口径：minimal/low→low，medium/high→high，xhigh/max/ultra→max。"""
    for mapping in (
        pi_runtime.PROVIDER_THINKING_LEVEL_MAP,
        pi_runtime.PROVIDER_EFFORT_MAP,
    ):
        assert mapping["minimal"] == "low"
        assert mapping["low"] == "low"
        assert mapping["medium"] == "high"
        assert mapping["high"] == "high"
        assert mapping["xhigh"] == "max"
        assert mapping["max"] == "max"
        assert mapping["ultra"] == "max"


def test_mapped_reasoning_effort_supports_max_without_map():
    """raw max/ultra 无 map 时直连发 max；xhigh 绝不原样发给 provider。"""
    assert pi_runtime._mapped_reasoning_effort({}, "max") == "max"
    assert pi_runtime._mapped_reasoning_effort({}, "ultra") == "max"
    assert pi_runtime._mapped_reasoning_effort({}, "xhigh") == "max"
    assert pi_runtime._mapped_reasoning_effort({}, "") is None


def test_legacy_map_migration_to_official_tiers_is_idempotent(tmp_path, monkeypatch):
    """旧 pi-models.json 迁到新三档 map；重复加载不得再改写文件。"""
    data = {
        "defaultProvider": "deepseek",
        "defaultModel": "deepseek-flash",
        "providers": {
            "deepseek": {
                "baseUrl": "https://api.deepseek.com",
                "api": "openai-completions",
                "apiKey": "$DEEPSEEK_API_KEY",
                "models": [{
                    "id": "deepseek-flash",
                    "thinkingLevelMap": {
                        "minimal": "minimal", "low": "low", "medium": "medium",
                        "high": "high", "xhigh": "max",
                    },
                    "compat": {
                        "reasoningEffortMap": {
                            "minimal": "minimal", "low": "low", "medium": "medium",
                            "high": "high", "xhigh": "high",
                        },
                    },
                }],
            },
        },
    }
    path = _models_file(tmp_path, data)
    monkeypatch.setattr(pi_runtime, "pi_models_file", lambda: path)

    first = pi_runtime.load_pi_models()
    model = first["providers"]["deepseek"]["models"][0]
    assert model["thinkingLevelMap"] == pi_runtime.PROVIDER_THINKING_LEVEL_MAP
    assert model["compat"]["reasoningEffortMap"] == pi_runtime.PROVIDER_EFFORT_MAP
    text_after_first = path.read_text(encoding="utf-8")

    second = pi_runtime.load_pi_models()
    assert second == first
    assert path.read_text(encoding="utf-8") == text_after_first


# ---------------------------------------------------------------------------
# 2. _query_openai：xhigh 映射与 400 降级
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_xhigh_is_mapped_before_sending(monkeypatch):
    events: list = []
    answer, client = await _run_query(
        monkeypatch, [_Response(200, _ok_body())], effort="xhigh", emit_events=events,
    )
    assert answer == "direct-answer"
    sent = client.calls[0]["json"]
    assert sent["reasoning_effort"] == "max"
    assert sent["reasoning_effort"] != "xhigh"
    usage = [payload for _, kind, payload in events if kind == "usage"]
    assert usage and usage[0]["total"] == 110


@pytest.mark.asyncio
async def test_max_and_ultra_are_sent_as_max(monkeypatch):
    for effort in ("max", "ultra"):
        _, client = await _run_query(
            monkeypatch, [_Response(200, _ok_body())], effort=effort,
        )
        assert client.calls[0]["json"]["reasoning_effort"] == "max"


@pytest.mark.asyncio
async def test_reasoning_400_drops_field_and_keeps_usage(monkeypatch):
    events: list = []
    answer, client = await _run_query(
        monkeypatch,
        [
            _Response(400, {"error": {"message": "unsupported reasoning_effort: max"}}),
            _Response(400, {"error": {"message": "unsupported reasoning_effort: high"}}),
            _Response(200, _ok_body()),
        ],
        effort="max",
        emit_events=events,
    )
    assert answer == "direct-answer"
    assert len(client.calls) == 3
    assert client.calls[0]["json"]["reasoning_effort"] == "max"
    assert client.calls[1]["json"]["reasoning_effort"] == "high"
    assert "reasoning_effort" not in client.calls[2]["json"]
    usage = [payload for _, kind, payload in events if kind == "usage"]
    assert usage and usage[0]["total"] == 110
    # 降级重试成功后 usage 仍要落库（含 prompt_cache_hit_tokens 兼容）。
    assert usage[0]["cache_read"] == 80


@pytest.mark.asyncio
async def test_medium_maps_to_high_and_drops_field_without_upgrading_further(monkeypatch):
    # 官方口径 medium -> high；失败后直接去字段，绝不再升到 max。
    _, client = await _run_query(
        monkeypatch,
        [
            _Response(400, {"error": {"message": "thinking is not supported"}}),
            _Response(200, _ok_body()),
        ],
        effort="medium",
    )
    assert [call["json"].get("reasoning_effort") for call in client.calls] == [
        "high", None,
    ]


@pytest.mark.asyncio
async def test_non_reasoning_400_is_not_swallowed(monkeypatch):
    with pytest.raises(RuntimeError, match="HTTP 400"):
        await _run_query(
            monkeypatch,
            [_Response(400, {"error": {"message": "invalid model"}})],
            effort="xhigh",
        )


@pytest.mark.asyncio
async def test_400_only_retries_when_error_points_at_reasoning(monkeypatch):
    client = _Client([_Response(400, {"error": {"message": "bad request"}})])
    monkeypatch.setattr(pi_runtime, "_shared_llm_http_client", lambda: client)
    with pytest.raises(RuntimeError, match="HTTP 400"):
        await pi_runtime._query_openai(
            system_prompt="system", user_prompt="question", timeout=5,
            profile=_profile("xhigh"), role="reverse", project_id="p-direct", emit=None,
        )
    assert len(client.calls) == 1


@pytest.mark.asyncio
async def test_retry_exhaustion_surfaces_last_400(monkeypatch):
    with pytest.raises(RuntimeError, match="HTTP 400"):
        await _run_query(
            monkeypatch,
            [
                _Response(400, {"error": {"message": "reasoning_effort invalid"}}),
                _Response(400, {"error": {"message": "thinking invalid"}}),
                _Response(400, {"error": {"message": "thinking still invalid"}}),
            ],
            effort="xhigh",
        )


# ---------------------------------------------------------------------------
# 3. 共享 httpx client：按当前事件循环 + 出口 scope 绑定
# ---------------------------------------------------------------------------

def _reset_shared_client(monkeypatch) -> None:
    monkeypatch.setattr(pi_runtime, "_SHARED_HTTP_CLIENT", None)
    monkeypatch.setattr(pi_runtime, "_SHARED_HTTP_CLIENT_STATE", None)


def _client_factory(created: list):
    class _LoopClient:
        def __init__(self, **kwargs) -> None:
            self.kwargs = kwargs
            self.is_closed = False
            self.loop = pi_runtime._running_loop()
            created.append(self)

        async def aclose(self) -> None:
            self.is_closed = True

    return _LoopClient


def test_shared_client_rebinds_when_event_loop_is_replaced(monkeypatch):
    created: list = []
    monkeypatch.setattr(httpx, "AsyncClient", _client_factory(created))
    _reset_shared_client(monkeypatch)
    monkeypatch.setattr(pi_runtime, "_llm_http_scope", lambda: "direct")
    monkeypatch.setattr(pi_runtime.settings, "pi_trust_env", True)

    async def inside():
        return (
            pi_runtime._shared_llm_http_client(),
            pi_runtime._shared_llm_http_client(),
        )

    first_a, first_b = asyncio.run(inside())
    second_a, second_b = asyncio.run(inside())

    # 同一事件循环内复用，跨 asyncio.run 必须重建，绝不复用已关闭循环上的 client。
    assert first_a is first_b
    assert second_a is second_b
    assert second_a is not first_a
    assert first_a.loop is not second_a.loop
    assert len(created) == 2


def test_closed_shared_client_is_replaced_within_same_loop(monkeypatch):
    created: list = []
    monkeypatch.setattr(httpx, "AsyncClient", _client_factory(created))
    _reset_shared_client(monkeypatch)
    monkeypatch.setattr(pi_runtime, "_llm_http_scope", lambda: "direct")
    monkeypatch.setattr(pi_runtime.settings, "pi_trust_env", True)

    async def inside():
        first = pi_runtime._shared_llm_http_client()
        first.is_closed = True
        second = pi_runtime._shared_llm_http_client()
        return first, second

    first, second = asyncio.run(inside())
    assert second is not first
    assert len(created) == 2


def test_shared_client_never_crosses_scope(monkeypatch):
    created: list = []
    monkeypatch.setattr(httpx, "AsyncClient", _client_factory(created))
    _reset_shared_client(monkeypatch)
    scope = {"value": "direct"}
    monkeypatch.setattr(pi_runtime, "_llm_http_scope", lambda: scope["value"])
    monkeypatch.setattr(pi_runtime.settings, "pi_trust_env", True)

    async def inside():
        direct = pi_runtime._shared_llm_http_client()
        scope["value"] = "hosted"
        hosted = pi_runtime._shared_llm_http_client()
        scope["value"] = "direct"
        direct_again = pi_runtime._shared_llm_http_client()
        return direct, hosted, direct_again

    direct, hosted, direct_again = asyncio.run(inside())
    assert direct is not hosted
    assert hosted is not direct_again
    assert direct.kwargs["trust_env"] is True
    assert hosted.kwargs["trust_env"] is False


def test_trust_env_respects_scope_and_setting(monkeypatch):
    monkeypatch.setattr(pi_runtime.settings, "pi_trust_env", True)
    # 托管/平台网关必须不认环境代理，否则会破出平台出口 scope。
    assert pi_runtime._llm_http_trust_env("hosted") is False
    assert pi_runtime._llm_http_trust_env("gateway") is False
    # 非托管直连默认尊重代理。
    assert pi_runtime._llm_http_trust_env("direct") is True
    monkeypatch.setattr(pi_runtime.settings, "pi_trust_env", False)
    assert pi_runtime._llm_http_trust_env("direct") is False


# ---------------------------------------------------------------------------
# 4. usage：prompt_cache_hit_tokens、cache_read、按 pi-models 单价算 cost
# ---------------------------------------------------------------------------

def _priced_models() -> dict:
    data = pi_runtime.default_pi_models()
    for model in data["providers"]["deepseek"]["models"]:
        model["cost"] = {
            "input": 1.0, "output": 2.0, "cacheRead": 0.1, "cacheWrite": 0.5,
        }
    return data


@pytest.mark.asyncio
async def test_openai_usage_reads_prompt_cache_hit_and_prices_call(monkeypatch):
    monkeypatch.setattr(pi_runtime, "load_pi_models", lambda: copy.deepcopy(_priced_models()))
    events: list = []

    async def emit(project_id, kind, payload, run_id=None):
        events.append((project_id, kind, payload))

    await pi_runtime._emit_openai_usage(
        emit, "p-usage", role="lead", provider="deepseek", model="deepseek-flash",
        usage={
            "prompt_tokens": 1000, "completion_tokens": 200, "total_tokens": 1200,
            "prompt_cache_hit_tokens": 800,
        },
    )
    payload = events[0][2]
    assert payload["cache_read"] == 800
    # (200 未命中 * 1.0 + 800 命中 * 0.1 + 200 输出 * 2.0) / 1e6
    assert payload["cost_usd"] == pytest.approx(0.00068)
    assert payload["cost_usd"] > 0


@pytest.mark.asyncio
async def test_openai_usage_prefers_prompt_tokens_details(monkeypatch):
    monkeypatch.setattr(pi_runtime, "load_pi_models", lambda: copy.deepcopy(_priced_models()))
    events: list = []

    async def emit(project_id, kind, payload, run_id=None):
        events.append((project_id, kind, payload))

    await pi_runtime._emit_openai_usage(
        emit, "p-usage", role="lead", provider="deepseek", model="deepseek-flash",
        usage={
            "prompt_tokens": 1000, "completion_tokens": 200, "total_tokens": 1200,
            "prompt_tokens_details": {"cached_tokens": 700},
            "prompt_cache_hit_tokens": 800,
        },
    )
    assert events[0][2]["cache_read"] == 700


@pytest.mark.asyncio
async def test_note_usage_computes_cost_from_pi_models_when_provider_omits_it(
    monkeypatch, tmp_path,
):
    monkeypatch.setattr(pi_runtime, "load_pi_models", lambda: copy.deepcopy(_priced_models()))
    events: list = []

    async def emit(project_id, kind, payload, run_id=None):
        events.append((project_id, kind, payload))

    session = pi_runtime.PiSession(
        cwd=str(tmp_path), system_prompt="x", role="lead", project_id="p-usage",
        provider="deepseek", model="deepseek-flash", emit=emit,
    )
    await session._note_usage({
        "role": "assistant",
        "usage": {
            "input": 1000, "output": 200, "cacheRead": 800, "cacheWrite": 0,
            "totalTokens": 1200,
        },
    }, "message_end")
    payload = events[0][2]
    assert payload["cache_read"] == 800
    assert payload["cost_usd"] == pytest.approx(0.00068)


# ---------------------------------------------------------------------------
# 5. escalation：默认链不得跨厂拼 deepseek-reasoner
# ---------------------------------------------------------------------------

def test_default_chain_blocked_for_non_deepseek_provider():
    assert chain_models({"model_provider": "openai"}) == []
    assert next_escalation_route({"model_provider": "openai"}) is None
    assert next_escalation_model({"model_provider": "openai"}) is None
    assert next_escalation_route({"model_chain_provider": "anthropic"}) is None
    assert next_escalation_route({"model_chain_provider": "OPENAI"}) is None
    # 显式空链仍是用户关掉升级，不受 provider 影响。
    assert next_escalation_model({"model_chain": [], "model_provider": "openai"}) is None


def test_deepseek_current_provider_still_uses_default_chain(tmp_path, monkeypatch):
    # 未显式 provider 时默认链跟随控制台 profile；这里显式造一个 deepseek 控制台。
    path = _models_file(
        tmp_path,
        {"defaultProvider": "deepseek", "defaultModel": "deepseek-flash", "providers": {}},
    )
    monkeypatch.setattr(pi_runtime, "pi_models_file", lambda: path)
    assert next_escalation_route({"model_provider": "deepseek"}) == (
        "deepseek", "deepseek-reasoner",
    )
    assert chain_provider({}) == "deepseek"
    assert next_escalation_route({}) == ("deepseek", "deepseek-reasoner")


def test_explicit_chain_provider_is_still_respected():
    assert next_escalation_route({
        "model_chain": ["gpt-4.1", "gpt-5"], "model_chain_provider": "openai",
    }) == ("openai", "gpt-5")
    assert next_escalation_route({
        "model_chain": ["claude-1", "claude-2"], "model_provider": "anthropic",
    }) == ("anthropic", "claude-2")


@pytest.mark.asyncio
async def test_escalate_model_does_not_cross_vendor(monkeypatch):
    saved: list = []

    async def get_project(_pid):
        return {"id": "p-cross", "config": {"objective": "flag", "model_provider": "openai"}}

    async def update_config(_pid, cfg):
        saved.append(copy.deepcopy(cfg))

    monkeypatch.setattr(escalation_mod, "get_project", get_project)
    monkeypatch.setattr(escalation_mod, "update_config", update_config)

    assert await escalation_mod.escalate_model("p-cross") is None
    assert saved == []
