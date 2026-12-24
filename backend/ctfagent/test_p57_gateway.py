"""自定义大模型网关（比赛）回归：CTF_AGENT_PI_BASE_URL 优先于托管改写。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_pi_base_url_override(monkeypatch, tmp_path):
    from backend.ctfagent.agents import pi_runtime
    from backend.ctfagent.config import settings

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(settings, "data_dir", str(tmp_path / "data"), raising=False)
    monkeypatch.setattr(settings, "pi_base_url", "http://10.0.0.9/gw/x", raising=False)

    agent = pi_runtime.ensure_pi_agent_dir(hosted=True)
    models = json.loads((agent / "models.json").read_text(encoding="utf-8"))
    prov = models["providers"]["deepseek"]
    assert prov["baseUrl"] == "http://10.0.0.9/gw/x"
    assert "tsecbench.gw" not in json.dumps(models)


def test_pi_base_url_empty_falls_back(monkeypatch, tmp_path):
    """未指定 baseUrl 时：网关开关开着 → tsecbench 网关；关掉 → 官方直连。"""
    from backend.ctfagent.agents import pi_runtime
    from backend.ctfagent.config import settings

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(settings, "data_dir", str(tmp_path / "data"), raising=False)
    monkeypatch.setattr(settings, "pi_base_url", "", raising=False)
    monkeypatch.setenv("CTF_AGENT_LLM_GATEWAY", "1")

    agent = pi_runtime.ensure_pi_agent_dir(hosted=True)
    models = json.loads((agent / "models.json").read_text(encoding="utf-8"))
    assert models["providers"]["deepseek"]["baseUrl"].endswith("tsecbench.gw/v1")
