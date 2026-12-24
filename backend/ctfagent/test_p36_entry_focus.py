"""P36-1 回归：入口健康检查按「当前要打的入口」探，而不是 ports[0]（2026-11-27）。

## 事故（g-24，2026-11-26 那轮）

```
target = 10.0.179.139
ports  = [80, 9999]
benchmark.container_addr = ['10.0.179.139:9999', '10.0.179.136:80']
benchmark.entry_focus    = '10.0.179.139:9999'   ← 真正要打的
```

`_revive_ephemeral_entry` 原来固定探 `ports[0]` = **80**。80（web）一直活着，
9999（投递利用的服务）早就死了 —— 健康检查判「入口健康」→ **36 分钟不重绑**；
直到 09:40:29 连 80 也断了才触发重建，重建后 **86 秒通关**。

## 本文件锁死的行为

1. `_focus_entry_host_port` 取 `entry_focus` 的 host 和 port（不是 target + ports[0]）；
2. 无 entry_focus 时靠 `entry_fp` 指纹挑焦点地址；
3. 都没有才退回 `target + ports[0]`；
4. `_revive_ephemeral_entry` 在「焦点端口死、其它端口活」时**必须重绑**；
5. 焦点端口活着时**不得**重绑（避免无谓重建）。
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
from backend.ctfagent.engine.loop import _focus_entry_host_port  # noqa: E402

# g-24 的真实形状
G24 = {
    "id": "p_g24",
    "target": "10.0.179.139",
    "ports": [80, 9999],
    "scope": '{"targets": ["10.0.179.139"]}',
    "config": {
        "benchmark": {
            "container_addr": ["10.0.179.139:9999", "10.0.179.136:80"],
            "entry_focus": "10.0.179.139:9999",
        }
    },
}


def test_focus_entry_prefers_entry_focus_over_ports0():
    host, port = _focus_entry_host_port(G24)
    assert (host, port) == ("10.0.179.139", 9999), (
        f"又退回 ports[0] 了：探的是 {host}:{port}"
    )


def test_focus_host_comes_from_focus_not_target():
    """容器换址后 target 可能滞后，host 要跟 entry_focus 走。"""
    proj = dict(G24, target="10.0.179.1",
                config={"benchmark": {"entry_focus": "10.0.179.200:31337"}})
    assert _focus_entry_host_port(proj) == ("10.0.179.200", 31337)


def test_fallback_to_ports0_without_focus():
    proj = {"target": "10.9.9.9", "ports": [8080, 9999], "config": {}}
    assert _focus_entry_host_port(proj) == ("10.9.9.9", 8080)


def test_fallback_without_ports():
    proj = {"target": "10.9.9.9", "ports": [], "config": {}}
    assert _focus_entry_host_port(proj) == ("10.9.9.9", 80)


class _Sup:
    rebind_same_addr = 0
    halt_env = ""
    last_entry_addr = ""


def _wire(monkeypatch, alive_ports: set[int], calls: dict):
    probes: list[tuple[str, int]] = []

    async def _alive(host, port, timeout=2.0):
        probes.append((host, port))
        return port in alive_ports

    async def _revive(project, force_new=False):
        calls["revive"] += 1
        return {"addrs": ["10.0.179.240:9999", "10.0.179.240:80"], "reused": False,
                "target": "10.0.179.240"}

    async def _probe_env(project):
        return "ok"

    async def _get_project(pid):
        return dict(G24, target="10.0.179.240",
                    config={"benchmark": {"entry_focus": "10.0.179.240:9999"}})

    async def _emit(*_a, **_k):
        return None

    monkeypatch.setattr(L, "_tcp_alive", _alive)
    monkeypatch.setattr(L, "get_project", _get_project)
    monkeypatch.setattr(L, "emit", _emit)
    monkeypatch.setattr(L, "build_scope", lambda p: SimpleNamespace(targets=["10.0.179.139"]))
    monkeypatch.setattr(L, "_apply_bound_project", lambda *a, **k: None)
    monkeypatch.setattr(bmk_mod, "revive_challenge", _revive)
    # 通道探针要隔离：这些用例断言的是「重绑决策」，不该依赖真实网络。
    async def _path_ok(timeout: float = 3.0):
        return True
    monkeypatch.setattr(bmk_mod, "vpn_path_ok", _path_ok)
    monkeypatch.setattr(bmk_mod, "probe_environment", _probe_env)
    calls["probes"] = probes


def _run(monkeypatch, alive_ports: set[int]) -> dict:
    calls = {"revive": 0}
    _wire(monkeypatch, alive_ports, calls)
    asyncio.run(L._revive_ephemeral_entry(
        project=G24, agent=SimpleNamespace(),
        supervisor=_Sup(), project_id="p_g24", rid="r1", is_benchmark=True,
    ))
    return calls


def test_rebinds_when_focus_port_dead_even_if_web_alive(monkeypatch):
    """核心回归：80 活着、9999 死了 → 必须重绑（旧实现在这里不重绑）。"""
    calls = _run(monkeypatch, alive_ports={80})
    assert calls["revive"] == 1, "焦点端口死了却没重绑（g-24 的 36 分钟空转就是这个）"
    assert (("10.0.179.139", 9999) in calls["probes"]), f"没探焦点入口：{calls['probes']}"
    assert (("10.0.179.139", 80) not in calls["probes"]), "还在探 ports[0]=80"


def test_no_rebind_when_focus_port_alive(monkeypatch):
    calls = _run(monkeypatch, alive_ports={80, 9999})
    assert calls["revive"] == 0, "焦点入口活着却白白重建容器"


def test_no_rebind_when_all_dead_but_not_benchmark(monkeypatch):
    calls = {"revive": 0}
    _wire(monkeypatch, set(), calls)
    asyncio.run(L._revive_ephemeral_entry(
        project=G24, agent=SimpleNamespace(),
        supervisor=_Sup(), project_id="p_g24", rid="r1", is_benchmark=False,
    ))
    assert calls["revive"] == 0, "非评测项目不该自动重建"


def test_source_no_longer_uses_ports0_for_health():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    seg = src[src.index("async def _revive_ephemeral_entry"):]
    seg = seg[: seg.index("try:\n        info = await bmk.revive_challenge")]
    assert "_focus_entry_host_port(project)" in seg, "健康检查没走焦点入口"
    assert "ports)[0]" not in seg, "又退回 ports[0] 了"


# ---------------------------------------------------------------- 可达性判定

def test_entry_reachable_focus_dead_means_down(monkeypatch):
    """焦点端口死 = 入口死，即便 web 80 活着（g-24 的核心回归）。"""
    probes: list[tuple[str, int]] = []

    async def _alive(host, port, timeout=2.0):
        probes.append((host, port))
        return port == 80          # 只有 web 活

    monkeypatch.setattr(L, "_tcp_alive", _alive)
    assert asyncio.run(L._entry_reachable(G24, "10.0.179.139")) is False
    assert (("10.0.179.139", 9999) in probes), f"没探焦点入口：{probes}"


def test_entry_reachable_focus_alive(monkeypatch):
    async def _alive(host, port, timeout=2.0):
        return port == 9999

    monkeypatch.setattr(L, "_tcp_alive", _alive)
    assert asyncio.run(L._entry_reachable(G24, "10.0.179.139")) is True


def test_entry_reachable_without_focus_keeps_old_any_port_behavior(monkeypatch):
    proj = {"target": "10.9.9.9", "ports": [8080, 9090], "config": {}}

    async def _alive(host, port, timeout=2.0):
        return port == 9090        # 第一个死了，第二个活着 → 仍算活

    monkeypatch.setattr(L, "_tcp_alive", _alive)
    assert asyncio.run(L._entry_reachable(proj, "10.9.9.9")) is True


def test_all_focus_probe_sites_use_helper():
    """loop.py 里所有入口探活点都必须走 _focus_entry_host_port。"""
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    # 旧写法 `_tcp_alive(host, _entry_port(project))` 之类不该再出现
    assert "_tcp_alive(host, _entry_port(project" not in src
    assert "_tcp_alive(nh, _entry_port(project" not in src
    assert "eport = _entry_port(project)" not in src
