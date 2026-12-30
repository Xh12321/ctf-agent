"""切片税：同一文件被反复整份重读时的提示（只提示，不拦不改内容）。"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import tools as tools_mod  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.engine import read_tax  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402


def _ctx(tmp_path):
    ctx = AgentContext(
        project_id="p-read-tax",
        workspace_dir=str(tmp_path / "ws"),
        loot_dir=str(tmp_path / "loot"),
        scope=Scope(targets=[], mode="strict"),
        guard=Guard(Scope(targets=[], mode="strict")),
    )
    ctx.project = {"id": "p-read-tax", "config": {}}
    ctx.objective = "flag"
    ctx.run_id = "run-read-tax"
    return ctx


def _read(ctx, **args) -> str:
    fn = {i._ctfagent_name: i for i in tools_mod.build_ctfagent_tools(ctx)}["read_file"]
    res = asyncio.run(fn(dict(args)))
    if isinstance(res, dict):
        blocks = res.get("content") or []
        if blocks and isinstance(blocks, list):
            return "".join(b.get("text", "") for b in blocks if isinstance(b, dict))
        for k in ("text", "output"):
            if isinstance(res.get(k), str):
                return res[k]
    return str(res)


def test_hint_only_from_third_read(tmp_path):
    read_tax.reset()
    f = tmp_path / "ws" / "FINDINGS.md"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("\n".join(f"line{i}" for i in range(1, 41)), encoding="utf-8")
    ctx = _ctx(tmp_path)
    first = _read(ctx, path="FINDINGS.md", limit=10)
    second = _read(ctx, path="FINDINGS.md", limit=10)
    third = _read(ctx, path="FINDINGS.md", offset=11, limit=10)
    assert "切片税" not in first
    assert "切片税" not in second
    assert "切片税" in third
    assert "已读 3 次" in third
    assert "grep -n" in third and "offset" in third
    # 提示不吞内容：正文仍在
    assert "line11" in third


def test_hint_fires_once_per_path(tmp_path):
    read_tax.reset()
    f = tmp_path / "ws" / "BRIEF.md"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("\n".join(f"b{i}" for i in range(1, 21)), encoding="utf-8")
    ctx = _ctx(tmp_path)
    hits = 0
    for i in range(6):
        out = _read(ctx, path="BRIEF.md", offset=i * 2 + 1, limit=2)
        hits += out.count("切片税")
    assert hits == 1, hits


def test_separate_paths_do_not_share_count(tmp_path):
    read_tax.reset()
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "a.md").write_text("a\n", encoding="utf-8")
    (ws / "b.md").write_text("b\n", encoding="utf-8")
    ctx = _ctx(tmp_path)
    for _ in range(2):
        assert "切片税" not in _read(ctx, path="a.md")
    for _ in range(2):
        assert "切片税" not in _read(ctx, path="b.md")
    # 各读两次都还没到阈值；a.md 的第 3 次才提示（b.md 此时仍是 2 次，不该被 a 的次数带起来）
    assert "切片税" in _read(ctx, path="a.md")
    b_after = _read(ctx, path="b.md")
    assert "切片税" in b_after          # b 这次才是第 3 次，在此之前一直是独立的 2 次
    assert "已读 3 次" in b_after


def test_stats_counts_repeats_and_spans_projects():
    read_tax.reset()
    read_tax.hint("p1", "/w/FINDINGS.md", offset=1, total=40, window=40)
    read_tax.hint("p1", "/w/FINDINGS.md", offset=1, total=40, window=40)
    read_tax.hint("p1", "/w/solo.md", offset=1, total=3, window=3)
    read_tax.hint("p2", "/w/FINDINGS.md", offset=1, total=40, window=40)
    st = read_tax.stats()
    assert st["read_calls"] == 4
    # 只有 (p1, FINDINGS.md) 这一条被读了不止一次；(p2, FINDINGS.md) 是另一个项目，独立计数
    assert st["repeated"] == 1
    top = st["top"][0]
    assert top["path"] == "/w/FINDINGS.md" and top["reads"] == 2
    assert top["windows"] == 1


def test_failed_read_does_not_count(tmp_path):
    read_tax.reset()
    ctx = _ctx(tmp_path)
    for _ in range(4):
        out = _read(ctx, path="nope.md")
        assert "⛔" in out
    assert read_tax.stats()["read_calls"] == 0


# ---- 第二档（2026-12-24）：第 8 次起换一句"先别读，先写下来" ----

def test_second_gear_at_eighth_read():
    read_tax.reset()
    seen = []
    for i in range(1, 10):
        seen.append(read_tax.hint("p2", "FINDINGS.md", offset=1, total=100, window=100))
    # 1-2 静默；3 第一档；4-7 静默（不骚扰）；8 第二档；9 静默（每档都只一次）
    assert seen[0] == "" and seen[1] == ""
    assert seen[2].startswith("⚠ 切片税：")
    assert seen[3] == "" and seen[4] == "" and seen[5] == "" and seen[6] == ""
    assert seen[7].startswith("⚠ 切片税（第二档）")
    assert "先别读" in seen[7] and "已经确认" in seen[7]
    assert seen[8] == ""
    read_tax.reset()


def test_second_gear_counts_windows_not_only_full_rereads():
    # 换个 offset 还是同一份文件的第 N 次 —— T-Vuls 那 25 次里大半换了段。
    read_tax.reset()
    outs = [read_tax.hint("p3", "notes.md", offset=(i % 4) + 1) for i in range(1, 9)]
    assert outs[-1].startswith("⚠ 切片税（第二档）")
    assert "4 个片段" in outs[-1]
    read_tax.reset()


def test_second_gear_is_per_path():
    read_tax.reset()
    for _ in range(8):
        read_tax.hint("p4", "a.md")
    # 另一份文件从零开始：它的第 3 次才出第一档，不该被 a.md 的档位带跑
    assert read_tax.hint("p4", "b.md") == ""
    assert read_tax.hint("p4", "b.md") == ""
    assert read_tax.hint("p4", "b.md").startswith("⚠ 切片税：")
    read_tax.reset()


def test_stats_reports_escalation_and_repeat_ratio():
    read_tax.reset()
    for _ in range(8):
        read_tax.hint("p5", "hot.md")
    read_tax.hint("p5", "cold.md")
    st = read_tax.stats()
    assert st["paths"] == 2 and st["read_calls"] == 9
    assert st["escalated"] == 1
    assert 0.7 < st["repeat_ratio"] < 0.85      # 8/9 是同一份文件
    read_tax.reset()


def test_second_gear_wording_has_no_topic_content():
    # 话术只谈"怎么少读"，不许出现任何题目知识/具体文件内容。
    txt = read_tax.ESCALATE_TEXT
    assert "flag" not in txt.lower() and "http" not in txt.lower()
