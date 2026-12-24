"""P66 网关切换回归：显式 baseUrl 优先；网关开关可关闭改写（回官方端点）。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def _write_models(tmp_path: Path, base_url: str = "https://api.deepseek.com") -> Path:
    d = tmp_path / "data"
    d.mkdir(parents=True, exist_ok=True)
    p = d / "pi-models.json"
    p.write_text(json.dumps({
        "defaultProvider": "deepseek",
        "defaultModel": "deepseek-flash",
        "providers": {
            "deepseek": {
                "baseUrl": base_url,
                "api": "openai-completions",
                "apiKey": "$DEEPSEEK_API_KEY",
                "models": [{"id": "deepseek-flash", "name": "deepseek-flash",
                            "contextWindow": 1000000, "maxTokens": 384000,
                            "input": ["text", "image"]}],
            }
        },
    }, ensure_ascii=False), encoding="utf-8")
    return d


def test_explicit_base_url_wins(monkeypatch, tmp_path):
    from backend.ctfagent.agents import pi_runtime
    from backend.ctfagent.config import settings

    d = _write_models(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(settings, "data_dir", str(d), raising=False)
    monkeypatch.setattr(settings, "pi_base_url", "http://gw.local/v1", raising=False)

    agent = pi_runtime.ensure_pi_agent_dir(hosted=True)
    models = json.loads((agent / "models.json").read_text(encoding="utf-8"))
    assert models["providers"]["deepseek"]["baseUrl"] == "http://gw.local/v1"


def test_gateway_off_keeps_official(monkeypatch, tmp_path):
    from backend.ctfagent.agents import pi_runtime
    from backend.ctfagent.config import settings

    d = _write_models(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(settings, "data_dir", str(d), raising=False)
    monkeypatch.setattr(settings, "pi_base_url", "", raising=False)
    monkeypatch.setenv("CTF_AGENT_LLM_GATEWAY", "0")

    agent = pi_runtime.ensure_pi_agent_dir(hosted=True)
    models = json.loads((agent / "models.json").read_text(encoding="utf-8"))
    assert models["providers"]["deepseek"]["baseUrl"] == "https://api.deepseek.com"


def test_gateway_on_rewrites(monkeypatch, tmp_path):
    from backend.ctfagent.agents import pi_runtime
    from backend.ctfagent.config import settings

    d = _write_models(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(settings, "data_dir", str(d), raising=False)
    monkeypatch.setattr(settings, "pi_base_url", "", raising=False)
    monkeypatch.setenv("CTF_AGENT_LLM_GATEWAY", "1")

    agent = pi_runtime.ensure_pi_agent_dir(hosted=True)
    models = json.loads((agent / "models.json").read_text(encoding="utf-8"))
    assert models["providers"]["deepseek"]["baseUrl"].endswith("tsecbench.gw/v1")


def test_hosted_gateway_rejects_public_override(monkeypatch, tmp_path):
    import pytest
    from backend.ctfagent import llm_gateway

    monkeypatch.setenv("CTF_AGENT_HOSTED", "1")
    with pytest.raises(ValueError):
        llm_gateway.validate_hosted_gateway_url("https://api.deepseek.com/v1")
    with pytest.raises(ValueError):
        llm_gateway.validate_hosted_gateway_url("http://api.deepseek.com.evil.test/v1")
    assert llm_gateway.validate_hosted_gateway_url(
        "http://api.deepseek.com.tsecbench.gw/v1"
    ) == llm_gateway.HOSTED_DEEPSEEK_URL
