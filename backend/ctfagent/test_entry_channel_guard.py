"""通道闸回归：整段靶场不可达 ≠ 本题容器僵尸（2026-12-09 HostTrio 复盘）。

## 事故

2026-12-09 那轮平台验证开跑前，本机到靶场的 VPN 掉了 11 分钟
（`ip route get 10.0.180.37` 走默认网关，`/dev/tcp/10.0.180.37/6379` 全超时，
`curl http://10.0.100.58` 返回 000；VPN 恢复后同一批地址立刻 OPEN）。

在通道断着的那 11 分钟里，三题入口全部不可达，旧逻辑把它当成
「平台标 available、但容器僵尸」，于是 `close_challenge` + `start_challenge`
连做 **12 次**（pace-25 8 次 / pace-27 4 次）。代价有三层：

1. 白烧 attempt（平台每次 start 都是一次 attempt）；
2. 每次重建都重新分配容器地址，本地 `container_addr` / `entry_fp` 被反复改写；
3. 每次换址都触发 `adopt_entry_host`，把攻击图上仍指向**同题另一台主机**的
   open Intent 全搁置（实测一次搁置 3~5 条），模型随后照着空图重打。

## 本文件锁死的行为

1. `vpn_path_ok()` 只认「探针地址明确 TCP 不通」为 False；未配置/格式错/探针
   自身抛错一律 fail-open 返回 True（不许因为探针误拦正常恢复）；
2. `_revive_ephemeral_entry` 在「入口死 + 通道探针死」时**不得**重建容器，
   而是置 `halt_env=env_unreachable` 让槽；
3. 「入口死 + 通道通」时**照旧**重建容器（g-24 的恢复路径不能被削弱）；
4. `reuse_open_container` 在通道死时**不得**关掉容器（关了也白关，还烧 attempt）。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import backend.ctfagent.benchmark as bmk_mod  # noqa: E402
import backend.ctfagent.engine.loop as L  # noqa: E402

# 平台多机题的真实形状（HostTrio：每台主机自带自己的端口）
TRIO = {
    "id": "p_trio",
    "target": "10.0.180.34",
    "ports": [80, 6379, 8080],
    "scope": '{"targets": ["10.0.180.34", "10.0.180.35", "10.0.180.37"]}',
    "config": {
        "benchmark": {
            "unique_code": "pace-25",
            "container_addr": ["10.0.180.34:80", "10.0.180.35:8080", "10.0.180.37:6379"],
            "entry_focus": "10.0.180.34:80",
        }
    },
}


class _Sup:
    rebind_same_addr = 0
    halt_env = ""
    last_entry_addr = ""


def _wire(monkeypatch, calls: dict, *, channel_ok: bool, probe_raises: bool = False):
    """把网络相关的东西全部替换掉：这些用例只断言决策，不能依赖真实网络。"""
    async def _alive(host, port, timeout=2.0):
        return False                      # 入口全死（通道断时的真实观测）

    async def _revive(project, force_new=False):
        calls["revive"] += 1
        return None

    async def _path_ok(timeout: float = 3.0):
        if probe_raises:
            raise OSError("probe broke")
        return channel_ok

    async def _emit(*_a, **_k):
        return None

    monkeypatch.setattr(L, "_tcp_alive", _alive)
    monkeypatch.setattr(L, "emit", _emit)
    monkeypatch.setattr(L, "get_project", lambda pid: _async_val(TRIO))
    monkeypatch.setattr(L, "build_scope", lambda p: SimpleNamespace(targets=["10.0.180.34"]))
    monkeypatch.setattr(bmk_mod, "vpn_path_ok", _path_ok)
    monkeypatch.setattr(bmk_mod, "revive_challenge", _revive)
    monkeypatch.setattr(bmk_mod, "probe_environment", lambda p: _async_val("ok"))


async def _async_val(v):
    return v


def _run(monkeypatch, **kw) -> tuple[dict, _Sup]:
    calls = {"revive": 0}
    _wire(monkeypatch, calls, **kw)
    sup = _Sup()
    asyncio.run(L._revive_ephemeral_entry(
        project=TRIO, agent=SimpleNamespace(), supervisor=sup,
        project_id="p_trio", rid="r1", is_benchmark=True,
    ))
    return calls, sup


# ---------------------------------------------------------------- 决策层

def test_no_recreate_when_channel_down(monkeypatch):
    """通道断 + 入口死 → 绝不重建容器（12 次空转的那一条）。"""
    calls, sup = _run(monkeypatch, channel_ok=False)
    assert calls["revive"] == 0, "通道断了还去 close+start 容器（白烧 attempt、换掉好实例）"
    assert str(sup.halt_env) == "env_unreachable", "没按环境故障让槽"


def test_recreate_when_channel_ok(monkeypatch):
    """通道通 + 入口死 → 照旧重建（g-24 的 86 秒恢复路径）。"""
    calls, sup = _run(monkeypatch, channel_ok=True)
    assert calls["revive"] == 1, "容器僵尸却不重建，会把整遍时间空转掉"
    assert str(sup.halt_env) == ""


def test_probe_error_is_fail_open(monkeypatch):
    """探针自己抛错 → fail-open，照旧重绑（不许误拦正常恢复）。"""
    calls, _sup = _run(monkeypatch, channel_ok=True, probe_raises=True)
    assert calls["revive"] == 1, "探针 bug 把重绑路径整个堵死了"


# ---------------------------------------------------------------- 探针本身

def test_vpn_path_ok_false_when_canary_dead(monkeypatch):
    probes: list[list] = []

    async def _alive(addrs, timeout=3.0):
        probes.append(list(addrs))
        return False

    monkeypatch.setattr(bmk_mod, "addrs_tcp_alive", _alive)
    monkeypatch.setattr(bmk_mod.settings, "vpn_canary_addr", "10.0.100.58:80", raising=False)
    assert asyncio.run(bmk_mod.vpn_path_ok()) is False
    assert probes and probes[0] == ["10.0.100.58:80"], f"探的不是通道网关：{probes}"


def test_vpn_path_ok_true_on_reachable_gateway(monkeypatch):
    async def _alive(addrs, timeout=3.0):
        return True

    monkeypatch.setattr(bmk_mod, "addrs_tcp_alive", _alive)
    monkeypatch.setattr(bmk_mod.settings, "vpn_canary_addr", "10.0.100.58:80", raising=False)
    assert asyncio.run(bmk_mod.vpn_path_ok()) is True


def test_vpn_path_ok_fail_open_when_unset(monkeypatch):
    called = {"n": 0}

    async def _alive(addrs, timeout=3.0):
        called["n"] += 1
        return False

    monkeypatch.setattr(bmk_mod, "addrs_tcp_alive", _alive)
    monkeypatch.setattr(bmk_mod.settings, "vpn_canary_addr", "", raising=False)
    assert asyncio.run(bmk_mod.vpn_path_ok()) is True, "没配探针时不许拦重绑"
    assert called["n"] == 0, "没配探针却还去探网"


def test_vpn_path_ok_fail_open_on_bad_format(monkeypatch):
    async def _alive(addrs, timeout=3.0):
        raise AssertionError("不该被调用")

    monkeypatch.setattr(bmk_mod, "addrs_tcp_alive", _alive)
    monkeypatch.setattr(bmk_mod.settings, "vpn_canary_addr", "no-port-here", raising=False)
    assert asyncio.run(bmk_mod.vpn_path_ok()) is True


def test_vpn_path_ok_fail_open_when_probe_raises(monkeypatch):
    async def _alive(addrs, timeout=3.0):
        raise OSError("socket blew up")

    monkeypatch.setattr(bmk_mod, "addrs_tcp_alive", _alive)
    monkeypatch.setattr(bmk_mod.settings, "vpn_canary_addr", "10.0.100.58:80", raising=False)
    assert asyncio.run(bmk_mod.vpn_path_ok()) is True


# ---------------------------------------------------------------- 不要白关容器

def test_reuse_keeps_container_when_channel_down(monkeypatch):
    """平台标 running、入口全死、通道也死 → 只放弃复用，不关容器。"""
    closed = {"n": 0}

    async def _alive(addrs, timeout=3.0):
        return False

    async def _path_ok(timeout: float = 3.0):
        return False

    async def _close(sub):
        closed["n"] += 1

    monkeypatch.setattr(bmk_mod, "addrs_tcp_alive", _alive)
    monkeypatch.setattr(bmk_mod, "vpn_path_ok", _path_ok)
    monkeypatch.setattr(bmk_mod, "close_challenge", _close)
    monkeypatch.setattr(bmk_mod, "_client_for_sub", lambda sub: _client())

    out = asyncio.run(bmk_mod.reuse_open_container(TRIO))
    assert out is None
    assert closed["n"] == 0, "通道断了还去关容器（白烧一次 attempt）"


async def _client():
    class Client:
        async def list_challenges(self):
            return [{
                "unique_code": "pace-25",
                "container_status": "running",
                "container_addr": ["10.0.180.34:80"],
            }]

    return Client(), "pace-25"


# ---------------------------------------------------------------- 源码锚点

def test_channel_guard_sits_before_recreate():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    seg = src[src.index("async def _revive_ephemeral_entry"):]
    seg = seg[: seg.index("try:\n        info = await bmk.revive_challenge")]
    assert "vpn_path_ok" in seg, "重绑路径没有通道闸"
    assert "env_unreachable" in seg, "通道断时没按环境故障让槽"


def test_benchmark_has_vpn_probe():
    src = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    assert "async def vpn_path_ok(" in src
    assert "vpn_canary_addr" in src
    # reuse 路径：先问通道，再决定关不关容器
    seg = src[src.index("async def reuse_open_container"):]
    seg = seg[: seg.index("async def revive_challenge")]
    assert "vpn_path_ok" in seg, "reuse 路径没做通道闸"


def test_config_has_canary_setting():
    src = (REPO / "backend/ctfagent/config.py").read_text(encoding="utf-8")
    assert "vpn_canary_addr" in src
