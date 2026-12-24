"""模型边界第二批（2026-12-07）：422 降级、低档不升级、升级链控制台 provider。

## 防的回归

1. 网关用 422（不只是 400）拒绝 reasoning_effort/thinking 时也要降级；
2. xhigh/max/ultra → max → high → 去掉字段；minimal/low→low、
   medium/high→high，低档失败直接去掉字段，不得静默升档；
3. 与 reasoning 无关的 400/422 必须带 HTTP 状态与脱敏后的错误上抛，绝不吞掉；
4. 项目未显式 provider 时，升级链跟随控制台 pi-models.json 的 defaultProvider：
   openai/anthropic 默认阻止默认 DeepSeek 链，deepseek 才允许；读取必须延迟
   导入，不能在模块级制造 engine ↔ agents import 环。
"""
from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from ..engine import escalation as escalation_mod
from ..engine.escalation import (
    chain_models,
    chain_provider,
    next_escalation_model,
    next_escalation_route,
)
from . import pi_runtime

REPO = Path(__file__).resolve().parents[3]


# ---------------------------------------------------------------------------
# _query_openai：400/422 降级边界
# ---------------------------------------------------------------------------

def _profile(
    effort: str = "xhigh", *,
    thinking_map: dict | None = None,
    effort_map: dict | None = None,
) -> dict:
    return {
        "provider": "deepseek",
        "model": "deepseek-flash",
        "api_key": "unit-secret-key",
        "url": "https://api.deepseek.com/v1/chat/completions",
        "reasoning_effort": effort,
        "thinking_level_map": copy.deepcopy(
            pi_runtime.PROVIDER_THINKING_LEVEL_MAP
            if thinking_map is None else thinking_map
        ),
        "reasoning_effort_map": copy.deepcopy(
            pi_runtime.PROVIDER_EFFORT_MAP if effort_map is None else effort_map
        ),
    }


def _ok_body() -> dict:
    return {
        "choices": [{"message": {"content": "direct-answer"}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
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


def _patch_client(monkeypatch, responses) -> _Client:
    client = _Client(responses)
    monkeypatch.setattr(pi_runtime, "_shared_llm_http_client", lambda: client)
    return client


async def _run_query(monkeypatch, responses, profile: dict | None = None):
    client = _patch_client(monkeypatch, responses)
    result = await pi_runtime._query_openai(
        system_prompt="system", user_prompt="question", timeout=5,
        profile=profile or _profile("xhigh"), role="reverse",
        project_id="p-edges", emit=None,
    )
    return result, client


def _sent_efforts(client: _Client) -> list[str | None]:
    return [call["json"].get("reasoning_effort") for call in client.calls]


@pytest.mark.asyncio
async def test_422_reasoning_rejection_degrades(monkeypatch):
    """422 指向 reasoning_effort 才降级；成功后返回内容。"""
    answer, client = await _run_query(
        monkeypatch,
        [
            _Response(422, {"error": {"message": "unsupported reasoning_effort: max"}}),
            _Response(200, _ok_body()),
        ],
        profile=_profile("xhigh"),
    )
    assert answer == "direct-answer"
    # 旧内部档 xhigh 按官方口径收敛到 max，失败再降到 high。
    assert _sent_efforts(client) == ["max", "high"]


@pytest.mark.asyncio
@pytest.mark.parametrize("effort", ["max", "ultra"])
async def test_max_and_ultra_degrade_max_to_high_then_remove(monkeypatch, effort):
    """max/ultra 的降级序必须是 max → high → 去掉字段。"""
    _, client = await _run_query(
        monkeypatch,
        [
            _Response(422, {"error": {"message": "reasoning_effort max unsupported"}}),
            _Response(400, {"error": {"message": "reasoning_effort high unsupported"}}),
            _Response(200, _ok_body()),
        ],
        profile=_profile(effort),
    )
    assert _sent_efforts(client) == ["max", "high", None]


@pytest.mark.asyncio
async def test_xhigh_degrades_mapped_max_to_high_then_removes(monkeypatch):
    """自定义 map 把 xhigh 映射成 max 时，降级序仍必须是 max → high → 去字段。"""
    profile = _profile("xhigh", thinking_map={"xhigh": "max"}, effort_map={})
    _, client = await _run_query(
        monkeypatch,
        [
            _Response(422, {"error": {"message": "thinking level max unsupported"}}),
            _Response(400, {"error": {"message": "reasoning effort high unsupported"}}),
            _Response(200, _ok_body()),
        ],
        profile=profile,
    )
    assert _sent_efforts(client) == ["max", "high", None]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("effort", "provider_effort"),
    [("minimal", "low"), ("low", "low"), ("medium", "high"), ("high", "high")],
)
async def test_low_tiers_drop_field_without_upgrading(monkeypatch, effort, provider_effort):
    """官方三档收敛：minimal/low→low、medium/high→high；失败直接去字段。"""
    _, client = await _run_query(
        monkeypatch,
        [
            _Response(422, {"error": {"message": "thinking is not supported"}}),
            _Response(200, _ok_body()),
        ],
        profile=_profile(effort),
    )
    assert _sent_efforts(client) == [provider_effort, None]
    if provider_effort != "high":
        assert "high" not in _sent_efforts(client)
    assert "max" not in _sent_efforts(client)


@pytest.mark.asyncio
async def test_unrelated_422_is_not_swallowed(monkeypatch):
    client = _patch_client(
        monkeypatch,
        [_Response(422, {"error": {"message": "invalid model"}})],
    )
    with pytest.raises(RuntimeError, match="HTTP 422") as err:
        await pi_runtime._query_openai(
            system_prompt="system", user_prompt="question", timeout=5,
            profile=_profile("xhigh"), role="reverse",
            project_id="p-edges", emit=None,
        )
    assert "invalid model" in str(err.value)
    assert len(client.calls) == 1, "与 reasoning 无关的 422 不应重试"


@pytest.mark.asyncio
async def test_422_after_reasoning_retry_is_not_swallowed(monkeypatch):
    """降级过程中换成的普通 422 仍要上抛，而不是继续吞。"""
    client = _patch_client(
        monkeypatch,
        [
            _Response(422, {"error": {"message": "reasoning_effort rejected"}}),
            _Response(422, {"error": {"message": "invalid model"}}),
        ],
    )
    with pytest.raises(RuntimeError, match="HTTP 422") as err:
        await pi_runtime._query_openai(
            system_prompt="system", user_prompt="question", timeout=5,
            profile=_profile("xhigh"), role="reverse",
            project_id="p-edges", emit=None,
        )
    assert "invalid model" in str(err.value)
    assert len(client.calls) == 2


@pytest.mark.asyncio
async def test_error_message_keeps_status_and_redacts_api_key(monkeypatch):
    _patch_client(
        monkeypatch,
        [_Response(400, {"error": {"message": "bad key unit-secret-key"}})],
    )
    with pytest.raises(RuntimeError) as err:
        await pi_runtime._query_openai(
            system_prompt="system", user_prompt="question", timeout=5,
            profile=_profile("xhigh"), role="reverse",
            project_id="p-edges", emit=None,
        )
    message = str(err.value)
    assert "HTTP 400" in message
    assert "unit-secret-key" not in message


# ---------------------------------------------------------------------------
# escalation：默认链跟随控制台 defaultProvider
# ---------------------------------------------------------------------------

def _console_models(tmp_path: Path, provider: str) -> Path:
    path = tmp_path / "pi-models.json"
    path.write_text(
        json.dumps(
            {
                "defaultProvider": provider,
                "defaultModel": "console-model",
                "providers": {
                    provider: {
                        "api": "openai-completions",
                        "models": [{"id": "console-model"}],
                    },
                },
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    return path


def _use_console(tmp_path, monkeypatch, provider: str) -> None:
    path = _console_models(tmp_path, provider)
    monkeypatch.setattr(pi_runtime, "pi_models_file", lambda: path)


def test_console_openai_default_blocks_default_chain(tmp_path, monkeypatch):
    """控制台默认 openai 时，不得把 deepseek-reasoner 拼上去。"""
    _use_console(tmp_path, monkeypatch, "openai")
    assert chain_models({}) == []
    assert next_escalation_model({}) is None
    assert next_escalation_route({}) is None
    assert chain_provider({}) == ""


def test_console_anthropic_default_blocks_default_chain(tmp_path, monkeypatch):
    _use_console(tmp_path, monkeypatch, "anthropic")
    assert chain_models({}) == []
    assert next_escalation_route({}) is None


def test_console_deepseek_default_allows_default_chain(tmp_path, monkeypatch):
    _use_console(tmp_path, monkeypatch, "deepseek")
    assert chain_models({}) == ["deepseek-flash", "deepseek-reasoner"]
    assert chain_provider({}) == "deepseek"
    assert next_escalation_model({}) == "deepseek-reasoner"
    assert next_escalation_route({}) == ("deepseek", "deepseek-reasoner")


def test_console_deepseek_is_case_insensitive(tmp_path, monkeypatch):
    _use_console(tmp_path, monkeypatch, "DeepSeek")
    assert next_escalation_route({}) == ("deepseek", "deepseek-reasoner")


def test_project_provider_wins_over_console(tmp_path, monkeypatch):
    """cfg 显式 provider 始终优先于控制台默认值。"""
    _use_console(tmp_path, monkeypatch, "openai")
    assert chain_models({"model_provider": "deepseek"}) == [
        "deepseek-flash", "deepseek-reasoner",
    ]
    assert next_escalation_route({"model_provider": "openai"}) is None


def test_missing_console_file_keeps_legacy_default(tmp_path, monkeypatch):
    """控制台文件缺失视为未知，沿用旧默认（不因读不到而关闭升级）。"""
    monkeypatch.setattr(pi_runtime, "pi_models_file", lambda: tmp_path / "missing.json")
    assert chain_models({}) == ["deepseek-flash", "deepseek-reasoner"]


def test_explicit_chain_is_still_user_controlled(tmp_path, monkeypatch):
    """显式空链仍表示关闭升级，不受控制台 provider 影响。"""
    _use_console(tmp_path, monkeypatch, "deepseek")
    assert next_escalation_model({"model_chain": []}) is None
    assert escalation_mod.chain_models({"model_chain": []}) == []


def test_escalation_import_has_no_cycle():
    """模块级不得导入 agents.pi_runtime；否则 engine ↔ agents 容易成环。"""
    script = (
        "import sys\n"
        "import backend.ctfagent.engine.escalation as e\n"
        "assert 'backend.ctfagent.agents.pi_runtime' not in sys.modules, "
        "'escalation top-level imported agents.pi_runtime (cycle risk)'\n"
        "assert e.chain_models({'model_provider': 'openai'}) == []\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(REPO), capture_output=True, text=True, timeout=120, check=False,
    )
    assert proc.returncode == 0, proc.stderr
