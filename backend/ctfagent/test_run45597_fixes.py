"""2026-11-09 第四轮复盘（run-45597）落地项的回归测试。

## 防的三个真实缺陷

1. **平台网关域被判越界**：`BENCHMARK_BASE_URL=http://tsecbench.zc.tencent.com.tsecbench.gw`
   与 `/etc/hosts` 里的 `atlas.tsecbench.gw` 都被越界闸拦住 —— agent 连自己的
   平台 API 都调不了，ATLAS 会话因此两次放弃已知入口。
2. **工人角色看不到能力索引**：实测 108 个会话里 74 个（69%）是工人角色，
   其 system_note 无能力索引（索引此前只注入编排器模板）。结果工人手里有
   `rsc.py` 也不会用 —— ATLAS 已经摸到 Server Action 却只探测回显，
   没构造 Flight 反序列化载荷。
3. **平台 `available` 状态被当成"在跑"**：旧逻辑只把 `stopped` 视为未启动，
   `available`（已注册但进程没起来）照常复用 → 一直 502。HELM 因此空转
   26 分钟才发现要 close+start。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))


class TestPlatformGatewayNotOutOfScope:
    """平台托管域必须放行；真实第三方域仍要拦。"""

    def test_platform_gateway_suffix_detected(self):
        from ctfagent.scope import is_platform_gateway

        for host in (
            "tsecbench.gw",
            "atlas.tsecbench.gw",
            "tsecbench.zc.tencent.com.tsecbench.gw",
            "api.deepseek.com.tsecbench.gw",
        ):
            assert is_platform_gateway(host) is True, host

    def test_normal_domains_are_not_platform(self):
        from ctfagent.scope import is_platform_gateway

        for host in ("evil.com", "example.com", "github.com",
                     "not-tsecbench.gw.evil.com", ""):
            assert is_platform_gateway(host) is False, host

    def test_infra_allowlist_includes_platform_gateway(self):
        from ctfagent.scope import is_oob_or_infra_host

        assert is_oob_or_infra_host("tsecbench.zc.tencent.com.tsecbench.gw") is True
        assert is_oob_or_infra_host("atlas.tsecbench.gw") is True

    def test_platform_gateway_not_blocked_by_scope_gate(self):
        from ctfagent.scope import Scope, unauthorized_public_host

        sc = Scope(targets=["10.0.169.226"], ports=[80])
        assert unauthorized_public_host(
            "atlas.tsecbench.gw", sc, primary="10.0.169.226") is None

    def test_real_out_of_scope_still_blocked(self):
        """放行平台域不能连带放行任意第三方域。"""
        from ctfagent.scope import Scope, unauthorized_public_host

        sc = Scope(targets=["10.0.169.226"], ports=[80])
        blocked = unauthorized_public_host("evil.example", sc, primary="10.0.169.226")
        assert blocked is not None
        assert "不在本项目已授权主机内" in blocked


class TestWorkerSeesCapabilityIndex:
    """工人提示词必须带能力索引，否则手里的工具不会被用。"""

    def test_all_subagents_carry_capability_index(self):
        from ctfagent.agents.prompts import build_subagents

        subs = build_subagents("flag")
        assert subs, "没有工人角色"
        missing = [n for n, cfg in subs.items() if "能力索引" not in (cfg.get("prompt") or "")]
        assert not missing, f"这些工人提示词缺少能力索引: {missing}"

    def test_subagent_prompts_reference_real_tools(self):
        """索引里的工具路径必须真的出现在工人提示词中。"""
        from ctfagent.agents.prompts import build_subagents

        subs = build_subagents("flag")
        joined = "\n".join((c.get("prompt") or "") for c in subs.values())
        for tool in ("tools/webprobe/rsc.py", "tools/webprobe/actuator.py",
                     "tools/evmrpc.py"):
            assert tool in joined, f"工人提示词里看不到 {tool}"

    def test_worker_index_is_capped(self):
        """工人提示词不能无限膨胀（编排器已有 2 万字符）。"""
        from ctfagent.agents.prompts import build_subagents

        for name, cfg in build_subagents("flag").items():
            size = len(cfg.get("prompt") or "")
            assert size < 20_000, f"{name} 提示词过大: {size}"


class TestContainerRunningStates:
    """容器的"在跑"状态集合。

    2026-11-09 的判断是「available 不算在跑」（当时复用前不做探活，复用会 502）；
    2026-12-24 依据 TSecBench 接入文档 §5.1 更正：平台只返回
    pending/available/stop_pending/stopped，**available 就是"已就绪、可访问"**，
    而 running 这个值根本不会出现。旧判断的后果是复用路径永久失效（每轮白 start 一次），
    复用的安全性现在由 `addrs_tcp_alive` 探活 + 入口健康 rebind 保证。
    """

    def test_running_states_constant(self):
        from ctfagent.benchmark import _CONTAINER_RUNNING_STATES

        assert "running" in _CONTAINER_RUNNING_STATES     # 旧平台/兼容响应
        assert "available" in _CONTAINER_RUNNING_STATES   # 现平台唯一的"开着"状态
        assert "stopped" not in _CONTAINER_RUNNING_STATES
        assert "pending" not in _CONTAINER_RUNNING_STATES  # 启动中，不算就绪

    def test_reuse_available_container_with_live_tcp(self):
        """available + 探活通 → 复用（旧行为是"必定不复用"，等于每轮白 start 一次）。"""
        import asyncio
        from unittest.mock import AsyncMock, patch

        from ctfagent import benchmark as bmk

        challenge = {
            "unique_code": "bctf2026-23",
            "container_status": "available",
            "container_addr": ["10.0.169.225:80"],
        }
        proj = {
            "config": {"benchmark": {"unique_code": "bctf2026-23",
                                     "base_url": "http://x.tsecbench.gw"}},
            "target": "10.0.169.225:80",
        }

        class FakeClient:
            async def list_challenges(self):
                return [challenge]

        async def fake_bind(p, addrs):
            return {**p, "container_addr": addrs}

        with patch.object(bmk, "_client_for_sub",
                          AsyncMock(return_value=(FakeClient(), "bctf2026-23"))), \
             patch.object(bmk, "addrs_tcp_alive", AsyncMock(return_value=True)), \
             patch.object(bmk, "_bind_container", fake_bind):
            out = asyncio.run(bmk.reuse_open_container(proj))
        assert out is not None and out.get("reused") is True

    def test_reuse_skips_available_container_when_tcp_dead(self):
        """available 但探活不通 = 僵尸容器：不复用，交由 start 换新箱。"""
        import asyncio
        from unittest.mock import AsyncMock, patch

        from ctfagent import benchmark as bmk

        challenge = {
            "unique_code": "bctf2026-23",
            "container_status": "available",
            "container_addr": ["10.0.169.225:80"],
        }
        proj = {
            "config": {"benchmark": {"unique_code": "bctf2026-23",
                                     "base_url": "http://x.tsecbench.gw"}},
            "target": "10.0.169.225:80",
        }

        class FakeClient:
            async def list_challenges(self):
                return [challenge]

        with patch.object(bmk, "_client_for_sub",
                          AsyncMock(return_value=(FakeClient(), "bctf2026-23"))), \
             patch.object(bmk, "addrs_tcp_alive", AsyncMock(return_value=False)), \
             patch.object(bmk, "vpn_path_ok", AsyncMock(return_value=True)), \
             patch.object(bmk, "close_challenge", AsyncMock(return_value=None)):
            out = asyncio.run(bmk.reuse_open_container(proj))
        assert out is None, "探活不通的 available 容器不应被复用"

    def test_reuse_accepts_running_container(self):
        """container_status=running 且 TCP 可达时应当复用。"""
        import asyncio
        from unittest.mock import AsyncMock, patch

        from ctfagent import benchmark as bmk

        challenge = {
            "unique_code": "bctf2026-23",
            "container_status": "running",
            "container_addr": ["10.0.169.225:80"],
        }
        proj = {
            "config": {"benchmark": {"unique_code": "bctf2026-23",
                                     "base_url": "http://x.tsecbench.gw"}},
            "target": "10.0.169.225:80",
        }

        class FakeClient:
            async def list_challenges(self):
                return [challenge]

        async def fake_bind(p, addrs):
            return {**p, "container_addr": addrs}

        with patch.object(bmk, "_client_for_sub",
                          AsyncMock(return_value=(FakeClient(), "bctf2026-23"))), \
             patch.object(bmk, "addrs_tcp_alive", AsyncMock(return_value=True)), \
             patch.object(bmk, "_bind_container", fake_bind):
            out = asyncio.run(bmk.reuse_open_container(proj))
        assert out is not None
        assert out.get("reused") is True
