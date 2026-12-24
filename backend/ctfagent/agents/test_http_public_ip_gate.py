"""HTTP 工具的裸公网 IP 闸（P0-2 与命令侧对齐）。

背景（2026-12-24 审计）：`exec/guard.py` 会拦 `curl http://1.2.3.4/`，
但 `AgentContext._http_blocked()` 只调用 `unauthorized_public_host()`，
而该函数对 IP 直接放行 —— 同一个目标，换个工具就能直连任意公网主机。
"""
from __future__ import annotations

from ctfagent.agents.context import AgentContext
from ctfagent.config import settings
from ctfagent.exec.guard import Guard
from ctfagent.scope import Scope


def _ctx(target: str = "10.0.0.5") -> AgentContext:
    scope = Scope(
        targets=[target], ips={target.split(":")[0]},
        ports=None, allow_subdomains=False, mode="strict",
    )
    return AgentContext(
        project_id="p-gate", workspace_dir="/tmp/ctf-gate", loot_dir="/tmp/ctf-gate/loot",
        scope=scope, guard=Guard(scope, objective="getshell"),
        objective="getshell", project={"target": target},
    )


class TestPublicIpGate:
    def test_bare_public_ip_blocked(self):
        assert _ctx()._http_blocked("http://1.2.3.4/") is not None

    def test_dns_resolver_public_ip_blocked(self):
        assert _ctx()._http_blocked("http://8.8.8.8/") is not None

    def test_scope_target_still_allowed(self):
        assert _ctx()._http_blocked("http://10.0.0.5:8080/") is None

    def test_public_ip_in_scope_allowed(self):
        # 评测平台可能直接给公网入口：scope 内的公网 IP 必须放行。
        ctx = _ctx("203.0.113.9")
        assert ctx._http_blocked("http://203.0.113.9:8080/") is None

    def test_loopback_still_blocked(self):
        assert _ctx()._http_blocked("http://127.0.0.1:2333/") is not None

    def test_switch_off_restores_old_behaviour(self, monkeypatch):
        monkeypatch.setattr(settings, "guard_block_public_ip", False, raising=False)
        assert _ctx()._http_blocked("http://1.2.3.4/") is None
