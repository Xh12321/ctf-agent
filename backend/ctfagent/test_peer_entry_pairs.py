"""邻题入口地址：不许用 target × ports 凭空造对（2026-12-09）。

## 事故

`pace-25`/`pace-27` 那轮日志里有 6 条：

```
越界拦截：节点 svc:8080@10.0.180.38 触碰非授权主机
          ['10.0.180.34:8080 是其它题目入口', '10.0.180.37:8080 是其它题目入口']
```

`pace-25` 的真实入口是 `10.0.180.34:80 / 10.0.180.35:8080 / 10.0.180.37:6379`
—— **`10.0.180.34:8080` 根本不存在**。它是 `peer_challenge_entry_addrs()` 用

```
for n in ports: out.add(f"{host}:{n}")      # host = 邻题 target，ports = 邻题 ports 并集
```

把「第一台机的 IP」乘上「三台机端口的并集」造出来的。多机题里 `ports` 本来就是
并集，这个乘法等于凭空发明邻题入口；随后 `unauthorized_peer_endpoint()` 用同一批
伪造地址去判本题节点越界 → 本题合法的 `svc:` 节点被拒写。

## 本文件锁死的行为

- 有 `container_addr` 成对地址时（多机题），**只**用成对地址；
- 只有「单入口题」（成对地址 ≤1 个）才允许 `target × ports` 兜底；
- 伪造地址不得出现在邻题入口集合里。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import backend.ctfagent.scope_pivot as sp  # noqa: E402

OWN = {
    "parent_id": "par",
    "target": "10.0.180.38",
    "ports": "[80, 8080]",
    "config": '{"benchmark": {"container_addr": ["10.0.180.38:80", "10.0.180.33:80", "10.0.180.32:8080"]}}',
}

TRIO_SIB = {
    "id": "p_pace25", "status": "running",
    "target": "10.0.180.34", "ports": "[80, 6379, 8080]",
    "config": '{"benchmark": {"container_addr": '
              '["10.0.180.34:80", "10.0.180.35:8080", "10.0.180.37:6379"]}}',
}

SINGLE_SIB = {
    "id": "p_single", "status": "running",
    "target": "10.0.180.50", "ports": "[80, 443]",
    "config": '{"benchmark": {}}',
}


class _Db:
    def __init__(self, sibs):
        self.sibs = sibs

    async def fetchone(self, sql, params=()):
        return dict(OWN)

    async def fetchall(self, sql, params=()):
        return [dict(r) for r in self.sibs]


def _peer_addrs(monkeypatch, sibs) -> set[str]:
    monkeypatch.setattr(sp, "_peer_challenge_enabled", lambda row: _true())
    import backend.ctfagent.db as dbmod
    monkeypatch.setattr(dbmod, "db", _Db(sibs))
    return asyncio.run(sp.peer_challenge_entry_addrs("p_own"))


async def _true():
    return True


def test_no_fabricated_pairs_for_multihost_sibling(monkeypatch):
    got = _peer_addrs(monkeypatch, [TRIO_SIB])
    assert "10.0.180.34:80" in got
    assert "10.0.180.35:8080" in got
    assert "10.0.180.37:6379" in got
    assert "10.0.180.34:8080" not in got, f"又凭空造邻题入口了：{got}"
    assert "10.0.180.34:6379" not in got, f"又凭空造邻题入口了：{got}"
    assert "10.0.180.37:80" not in got, f"又凭空造邻题入口了：{got}"


def test_single_entry_sibling_keeps_port_fallback(monkeypatch):
    got = _peer_addrs(monkeypatch, [SINGLE_SIB])
    assert "10.0.180.50:80" in got, f"单入口题的兜底被删了：{got}"
    assert "10.0.180.50:443" in got, f"单入口题的兜底被删了：{got}"


def test_own_entries_are_subtracted(monkeypatch):
    got = _peer_addrs(monkeypatch, [TRIO_SIB])
    assert "10.0.180.38:80" not in got, f"本题入口被当成邻题了：{got}"
    assert "10.0.180.32:8080" not in got, f"本题入口被当成邻题了：{got}"
