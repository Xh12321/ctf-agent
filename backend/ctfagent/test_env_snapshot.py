"""开跑环境快照 × 本轮缺件：把"环境不干净"和"这题被环境拖累"分开。

为什么要这一层：复盘时看到"这题缺 `r2`"，无法判断是**开跑前就缺**（环境账，不怪模型）
还是**跑到一半坏的**（真问题）。快照在 `start_all` 那一刻拍，事后才能对上。
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from backend.ctfagent import missing_tools as MT  # noqa: E402
from backend.ctfagent.engine import toolchain as TC  # noqa: E402


def _inv(missing=(), broken=None, total=115, by_group=None):
    return {
        "total": total,
        "missing": list(missing),
        "build_skipped": [],
        "broken": dict(broken or {}),
        "by_group": by_group or {},
        "missing_count": len(list(missing)),
    }


def test_snapshot_carries_counts_names_and_a_clean_flag(monkeypatch):
    monkeypatch.setattr(TC, "cached_inventory", lambda: _inv(
        ["nmap", "radare2"], {"gdb": "启动失败：error while loading shared libraries"},
        by_group={"逆向": ["radare2"]},
    ))
    snap = TC.snapshot()
    assert snap["total"] == 115
    assert snap["missing_count"] == 2 and snap["broken_count"] == 1
    assert snap["missing"] == ["nmap", "radare2"]
    assert snap["clean"] is False
    assert snap["groups"] == ["逆向"]
    line = TC.snapshot_line(snap)
    assert "115 项里缺 2 件" in line and "1 件装了但跑不起来" in line


def test_snapshot_clean_says_so_instead_of_printing_nothing(monkeypatch):
    monkeypatch.setattr(TC, "cached_inventory", lambda: _inv())
    snap = TC.snapshot()
    assert snap["clean"] is True
    assert "全齐" in TC.snapshot_line(snap)
    assert MT.cross_line(snap, {"signals": 0}) .startswith("开跑环境干净")


def test_snapshot_names_are_capped_but_count_is_honest(monkeypatch):
    many = [f"tool{i}" for i in range(40)]
    monkeypatch.setattr(TC, "cached_inventory", lambda: _inv(many))
    snap = TC.snapshot(limit=12)
    assert len(snap["missing"]) == 12
    assert snap["missing_count"] == 40          # 名字截断，数字不许截断


def test_cross_check_separates_hit_from_pre_only():
    snap = {"total": 115, "missing_count": 3, "missing": ["nmap", "radare2", "gdb"],
            "broken_count": 0, "clean": False}
    ledger = {"by_name": {"nmap": {"count": 2}, "r2": {"count": 1}}, "signals": 3}
    out = MT.cross_check(snap, ledger)
    assert out["hit"] == ["nmap", "radare2"]     # r2 → radare2 的别名要接上
    assert out["pre_only"] == ["gdb"]
    assert out["unlisted"] == []

    line = MT.cross_line(snap, ledger)
    assert "真被本题绊到的是 `nmap`、`radare2`" in line
    assert "其余 1 件本轮没碰到，别拿它们当借口" in line


def test_cross_check_flags_tools_the_list_missed():
    snap = {"total": 115, "missing_count": 1, "missing": ["nmap"], "clean": False}
    ledger = {"by_name": {"sqlmap": {"count": 1}}, "signals": 1}
    out = MT.cross_check(snap, ledger)
    assert out["unlisted"] == ["sqlmap"]
    assert out["hit"] == []
    assert "不在开跑清单里" in MT.cross_line(snap, ledger)


def test_truncated_snapshot_is_admitted_not_hidden():
    snap = {"total": 115, "missing_count": 40, "missing": ["a", "b"], "clean": False}
    line = MT.cross_line(snap, {"by_name": {"z": {"count": 1}}, "signals": 1})
    assert "可能是截断" in line


def test_render_puts_the_snapshot_above_the_ledger():
    snap = {"total": 115, "missing_count": 1, "missing": ["nmap"], "clean": False}
    ledger = MT.scan([
        ("p1", 1.0, "tool_result", json.dumps({"tool": "run", "body": "nmap: command not found"})),
    ])
    text = MT.render(ledger, snap)
    assert "## 缺件拖累" in text
    assert "开跑环境：" in text and "真被本题绊到" in text


def test_render_without_signals_still_reports_a_dirty_environment():
    """一次都没绊到，也该说清"环境不干净但这题没受影响"——否则快照白拍。"""
    snap = {"total": 115, "missing_count": 1, "missing": ["nmap"], "clean": False}
    text = MT.render({"signals": 0, "by_name": {}, "challenges": {}}, snap)
    assert "本轮一次都没绊到" in text


def test_start_all_preflight_emits_an_env_event(monkeypatch):
    """`start_all` 拍的快照必须**真的发出去**，否则复盘时拿不到这张底片。

    这里把 `emit` 换成记录器而不是去连全局 db：动全局 `db`（connect/close/换 path）
    会污染同一进程里其它用默认库的用例，全量跑时表现为一堆毫不相干的失败。
    """
    from backend.ctfagent import events as E
    from backend.ctfagent.api import routes as R

    seen: list[tuple] = []

    async def fake_emit(project_id, ev_type, payload=None, **kw):
        seen.append((project_id, ev_type, payload))
        return {}

    monkeypatch.setattr(TC, "cached_inventory", lambda: _inv(["nmap"]))
    monkeypatch.setattr(E, "emit", fake_emit)

    snap = asyncio.run(R._record_env_snapshot("p_snap"))
    assert snap["missing"] == ["nmap"]
    assert seen and seen[0][0] == "p_snap" and seen[0][1] == "env"
    assert seen[0][2]["missing_count"] == 1


def test_preflight_never_blocks_start_when_probe_breaks(tmp_path, monkeypatch):
    """探针自己坏了也不许挡住起题 —— 快照是账本，不是闸门。"""
    from backend.ctfagent.api import routes as R

    def boom():
        raise RuntimeError("probe exploded")

    monkeypatch.setattr(TC, "cached_inventory", boom)
    out = asyncio.run(R._record_env_snapshot("p_x"))
    assert "RuntimeError" in out.get("error", "")
