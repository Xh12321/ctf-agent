"""P81 每题同时派几个工人（max_fanout_per_turn）。

背景：rui-ctf-agent 实测"协同开大之后 token 上去、做题能力没跟着上去"（它 0.6
退回 lean：每题同时 1 片，卡 10 分钟才加第 2 片）。我们要不要跟着收，得先 A/B；
这个旋钮就是 A/B 的开关，默认 0 = 沿用旧行为（不限）。

钉三件事：0 不限；设了上限就截断；截断发生在 benchmark 模式（以前 benchmark 里
是硬编码"不截断"）。
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def _agent(roles, *, benchmark=True, binary=False):
    from backend.ctfagent.agents.session import ProjectAgent

    class _A(ProjectAgent):
        def __init__(self):
            self._roles = list(roles)
            self.objective = "flag"
            self.binary_mode = binary
            self.benchmark_mode = benchmark
            self.ctx = SimpleNamespace(fanout_roles=list(roles))

    return _A()


def test_no_cap_keeps_all(monkeypatch):
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "max_fanout_per_turn", 0, raising=False)
    a = _agent(["web-exploit", "recon", "rce-hunt"])
    assert a._fanout_roles() == ["web-exploit", "recon", "rce-hunt"]


def test_cap_truncates_in_benchmark(monkeypatch):
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "max_fanout_per_turn", 1, raising=False)
    a = _agent(["web-exploit", "recon", "rce-hunt"])
    assert a._fanout_roles() == ["web-exploit"]


def test_cap_two(monkeypatch):
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "max_fanout_per_turn", 2, raising=False)
    a = _agent(["web-exploit", "recon", "rce-hunt"])
    assert a._fanout_roles() == ["web-exploit", "recon"]


def test_binary_mode_still_whitelisted(monkeypatch):
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "max_fanout_per_turn", 5, raising=False)
    a = _agent(["web-exploit", "reverse", "recon"], binary=True)
    assert a._fanout_roles() == ["reverse"]
