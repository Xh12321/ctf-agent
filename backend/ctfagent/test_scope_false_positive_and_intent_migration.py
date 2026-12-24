"""越界判定不再误伤本题节点 + 换址后 Intent 文本要迁 IP（2026-12-09）。

## 误判（E）

第三轮平台验证（`pace-28`）日志：

```
越界拦截：节点 svc:8080/http@10.0.180.34 触碰非授权主机 ['10.0.180.33:8080 是其它题目入口']，未写入攻击图。
越界拦截：节点 service:34-8080-spring     触碰非授权主机 ['10.0.180.33:8080 是其它题目入口']，未写入攻击图。
```

`.34:8080` 是**本题自己的**地址，`.33:8080` 才是邻题的。根因两条：

1. `_out_of_scope_endpoints()` 把 `hosts × ports` 全排列；
2. 端口标记兜底 `plan_cites_peer_entry()` 认的是**主机无关**的 `svc:8080` ——
   只要本题节点 key 里有 `svc:8080`，而任何邻题占着 `:8080`，就判越界。
   一轮 5 条拦截里 4 条是它。

## 换址不迁 Intent（F）

`pace-28` 第二遍重开换了实例（`.37` → `.34`），图里的 IP 迁移了，
但 Intent 的 `strategy_key/description/rationale/from_keys` 没人迁，
一次性搁置 **20 条**计划，首遍指纹全废，单题成本 $1.15（其它题的 5 倍）。

## 本文件锁死

1. 身份里带主机 → 只按显式 `host:port` 与「单主机 × 端口」判，不做主机无关的端口兜底；
2. 主机无关的端口标记不再参与节点拒写（执行层拦截仍在 guard/scope）；
3. 多主机标签时不造 `host × port` 对；
4. `rewrite_host_in_intents()` 把 Intent 四个文本字段里的旧 IP 全迁到新 IP，
   非 IPv4 / 相同 / 空输入不动。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import backend.ctfagent.agents.tools as T  # noqa: E402
import backend.ctfagent.graph.store as store_mod  # noqa: E402

PEER_ADDR = "10.0.180.33:8080"          # 邻题（pace-25）占着 .33:8080
OWN_ADDRS = {"10.0.180.34:80", "10.0.180.33:80", "10.0.180.32:8080"}


def _ctx(primary="10.0.180.34", port=80):
    return SimpleNamespace(
        project={"target": primary, "ports": [port]},
        primary_port=port,
        peer_hosts=set(),
        peer_addrs={PEER_ADDR},
        own_addrs=set(OWN_ADDRS),
        scope=SimpleNamespace(mode="strict"),
    )


# ---------------------------------------------------------------- E

def test_own_node_with_host_tag_is_not_denied():
    """核心回归：本题 .34 的 svc:8080 节点，不许因为邻题占着 :8080 就被拒。"""
    hits = T._out_of_scope_endpoints(
        _ctx(), "svc:8080/http@10.0.180.34", "host:10.0.180.34",
    )
    assert hits == [], f"又误判本题节点了：{hits}"


def test_multi_host_tags_do_not_fabricate_pairs():
    """多 host 标签（同题多机）不许乘出 host×port。"""
    hits = T._out_of_scope_endpoints(
        _ctx(), "svc:8080/http@10.0.180.34",
        "host:10.0.180.34", "host:10.0.180.33",
    )
    assert hits == [], f"多主机标签仍被乘出伪造端点：{hits}"


def test_explicit_peer_endpoint_still_denied():
    """显式写出邻题 host:port 必须继续拦。"""
    hits = T._out_of_scope_endpoints(_ctx(), "svc:8080/http", "10.0.180.33:8080")
    assert hits, "显式邻题端点放过去了"
    assert any("10.0.180.33:8080" in h for h in hits)


def test_hostless_node_is_not_denied_by_port_alone():
    """主机无关的端口标记不再拒写（这条就是 2026-12-09 的 4 条误判来源）。"""
    hits = T._out_of_scope_endpoints(_ctx(), "svc:8080/http")
    assert hits == [], f"端口标记又把无主机节点拒了：{hits}"


def test_own_endpoint_not_denied_even_hostless():
    """没写主机但端口属于本题自己的入口 → 不能拦。"""
    hits = T._out_of_scope_endpoints(_ctx(primary="10.0.180.32", port=8080), "svc:8080/http")
    assert hits == [], f"本题自己的端口被当成邻题：{hits}"


# ---------------------------------------------------------------- F

class _FakeDb:
    def __init__(self, rows):
        self.rows = rows
        self.updates = []

    async def fetchall(self, sql, params=()):
        # 真实 SQL 只按 project_id 过滤；这里直接全返回，由被测函数自己判断要不要改。
        return [dict(r) for r in self.rows]

    async def execute(self, sql, params=()):
        self.updates.append(params)
        return None


INTENTS = [
    {"id": "i1", "strategy_key": "0-10-180-37-80::content_enum",
     "description": "对 10.0.180.37:80 做目录枚举", "rationale": "入口",
     "from_keys": '["svc:80@10.0.180.37"]'},
    {"id": "i2", "strategy_key": "k2", "description": "无关计划", "rationale": "",
     "from_keys": "[]"},
]


def _wire(monkeypatch, rows):
    fake = _FakeDb(rows)
    monkeypatch.setattr(store_mod, "db", fake)
    return fake


def test_rewrite_intent_text_moves_old_ip(monkeypatch):
    fake = _wire(monkeypatch, INTENTS)
    n = asyncio.run(store_mod.rewrite_host_in_intents("p1", "10.0.180.37", "10.0.180.34"))
    assert n == 1, f"只该改 1 条，实际 {n}"
    sk, desc, rat, fk, iid = fake.updates[0]
    # strategy_key 用的是 dashed 形式（`0-10-180-37-80::…`）
    assert "10-180-37" not in sk and "10-180-34" in sk, f"strategy_key 没迁：{sk}"
    assert "10.0.180.34:80" in desc
    assert "10.0.180.34" in fk
    assert iid == "i1"


def test_rewrite_intent_noop_cases(monkeypatch):
    fake = _wire(monkeypatch, INTENTS)
    assert asyncio.run(store_mod.rewrite_host_in_intents("p1", "10.0.180.37", "10.0.180.37")) == 0
    assert asyncio.run(store_mod.rewrite_host_in_intents("p1", "", "10.0.180.34")) == 0
    assert asyncio.run(store_mod.rewrite_host_in_intents("p1", "host.local", "10.0.180.34")) == 0
    assert fake.updates == []


def test_adopt_calls_intent_rewrite():
    src = (REPO / "backend/ctfagent/graph/store.py").read_text(encoding="utf-8")
    seg = src[src.index("async def adopt_entry_host"):]
    seg = seg[: seg.index("async def _live_graph_hosts")]
    assert "rewrite_host_in_intents" in seg, "换址路径没有迁 Intent 文本"
