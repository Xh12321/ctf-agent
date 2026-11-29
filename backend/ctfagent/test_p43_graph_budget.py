"""P43 回归：按回合分层注入图 + 重绑 IP 迁移（2026-11-28）。

## 背景

1. **图注入的成本**：BCTF 37 题的回合分布是"中位 1 回合、26/37 题 ≤2 回合"，
   对这些题每轮注入全图摘要属纯开销；而 3 道 10+ 回合的题（318/185/179 节点）
   又必须靠图记忆。所以按回合分层：1~3 回合不注入、4~10 给前沿、>10 压缩。
2. **托管特有**：每次 attempt 重新分配容器地址（实测 10.0.177.1 → 10.0.177.2），
   图节点 key 里带 IP，不迁移就留僵尸节点。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import backend.ctfagent.engine.loop as loop_mod  # noqa: E402
import backend.ctfagent.graph.store as store_mod  # noqa: E402


def _graph(n_nodes: int = 30, n_edges: int = 40) -> dict:
    nodes = []
    for i in range(n_nodes):
        nodes.append({
            "id": f"n{i}", "key": f"svc:{8000+i}@10.0.0.{i}", "type": "service",
            "title": f"服务 {i}", "severity": "info", "risk_score": i * 0.1,
            "updated_at": 1000 + i, "detail": {},
        })
    edges = []
    for i in range(n_edges):
        edges.append({"from": f"svc:{8000+i % n_nodes}@10.0.0.{i % n_nodes}",
                      "to": f"svc:{8001+i % n_nodes}@10.0.0.{(i+1) % n_nodes}",
                      "relation": "LEADS_TO"})
    return {"nodes": nodes, "edges": edges,
            "stats": {"nodes": n_nodes, "edges": n_edges, "findings": 2, "has_shell": False},
            "frontier": {"open": 5, "disproved": 3},
            "intents": [{"status": "open", "strategy_key": f"web::tac{i}"} for i in range(4)]}


def test_first_three_turns_have_no_graph_block():
    g = _graph()
    for turn in (1, 2, 3):
        assert loop_mod._graph_summary_for_turn(turn, g) == "", f"第 {turn} 回合不该注入图"


def test_mid_turns_get_frontier_not_full_graph():
    g = _graph(n_nodes=30)
    txt = loop_mod._graph_summary_for_turn(5, g)
    assert txt, "第 5 回合应该有内容"
    assert "枢纽" in txt or "相关节点" in txt
    listed = txt.count("\n  · ")
    assert 0 < listed <= 12, f"前沿视图列了 {listed} 个节点，应 ≤12（全图 30 个）"
    assert "长跑压缩视图" not in txt


def test_long_run_gets_compressed_view():
    g = _graph(n_nodes=318, n_edges=383)
    txt = loop_mod._graph_summary_for_turn(22, g)
    assert "长跑压缩视图" in txt
    assert len(txt) < 900, f"22 回合的摘要 {len(txt)} 字符，压缩没生效"
    assert "枢纽" in txt


def test_empty_graph_returns_nothing():
    assert loop_mod._graph_summary_for_turn(6, {"nodes": [], "edges": []}) == ""


def test_call_site_uses_turn_aware_summary():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_graph_summary_for_turn(" in src
    seg = src[src.index("def _build_instruction"):]
    assert "_graph_summary_for_turn" in seg[:1200], "回合指令还在用全量图摘要"


# ---------------------------------------------------------------- IP 迁移

class _FakeDb:
    def __init__(self, nodes, edges=None):
        self.nodes = nodes
        self.edges = edges or []
        self.executed = []

    async def fetchall(self, sql, args=()):
        return list(self.nodes) if "FROM nodes" in sql else list(self.edges)

    async def fetchone(self, sql, args=()):
        return None  # 没有 key 撞车

    async def execute(self, sql, args=()):
        self.executed.append((sql, args))
        return None


def test_rewrite_host_moves_nodes_and_edges(monkeypatch):
    nodes = [
        {"id": "n1", "key": "svc:8080@10.0.177.1", "title": "10.0.177.1:8080 nginx",
         "detail": '{"host": "10.0.177.1", "port": 8080}'},
        {"id": "n2", "key": "vuln:ssrf@10.0.177.1", "title": "SSRF",
         "detail": '{"channel": {"template": "http://10.0.177.1:8080/fetch?url={P}"}}'},
    ]
    edges = [{"id": "e1", "src": "vuln:ssrf@10.0.177.1", "dst": "svc:8080@10.0.177.1"}]
    fake = _FakeDb(nodes, edges)
    monkeypatch.setattr(store_mod, "db", fake)
    monkeypatch.setattr(store_mod, "invalidate_graph_cache", lambda _p: None)
    out = asyncio.run(store_mod.rewrite_host_in_graph("p_x", "10.0.177.1", "10.0.177.2"))
    assert out["nodes"] == 2 and out["edges"] == 1, out
    node_updates = [(sql, args) for sql, args in fake.executed if "UPDATE nodes" in sql]
    keys = [args[0] for _sql, args in node_updates]
    assert "svc:8080@10.0.177.2" in keys
    assert "vuln:ssrf@10.0.177.2" in keys
    assert all("10.0.177.1" not in str(args) for _sql, args in node_updates), "detail 里还有旧 IP"
    edge_updates = [(sql, args) for sql, args in fake.executed if "UPDATE edges" in sql]
    assert edge_updates and "10.0.177.2" in str(edge_updates[0][1])


def test_rewrite_host_skips_same_or_non_ip(monkeypatch):
    fake = _FakeDb([])
    monkeypatch.setattr(store_mod, "db", fake)
    assert asyncio.run(store_mod.rewrite_host_in_graph("p", "10.0.0.1", "10.0.0.1"))["skipped"]
    assert asyncio.run(store_mod.rewrite_host_in_graph("p", "target.local", "10.0.0.2"))["skipped"]


def test_rebind_calls_rewrite():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    seg = src[src.index("async def _revive_ephemeral_entry"):]
    seg = seg[: seg.index("def _ultimate_goal_met")]
    assert "rewrite_host_in_graph" in seg, "重绑路径没有迁移图内 IP"
    assert "图谱地址迁移" in seg
