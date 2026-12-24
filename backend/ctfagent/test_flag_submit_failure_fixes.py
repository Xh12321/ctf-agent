"""答题失败的三个成因与修复（2026-12-12）。

## 实测数据（四局**事件流**，不是 flags 表）

`flags` 表只记**成功**提交，失败只在事件里（这就是我先前误报「0 次错」的原因）。

| 局 | 新接受 | 重复（平台回 duplicate，+0） | 真错 |
|---|---|---|---|
| p93run | 8 | 9 | 1 |
| p94run | 2 | 4 | 2 |
| p96run | 6 | 3 | 0 |
| p99run | 0 | **14** | 3 |
| 合计 | 16 | **30** | **6** |

## 三个成因 → 三个修复

1. **重复提交 30 次**：去重只有进程级 `_ACCEPTED_FLAG_VALUES` + 会话级
   `ctx.flags_captured`，每遍 close/reopen 换容器换 ctx 后都清空。
   → `projects.accepted_flags` 持久化到项目 config，提交前先比对。
2. **坏值（`flag{a4cb3c0d-...}`）**：`_is_placeholder_flag` 只挡 `flag{test}` 这类。
   → `_bad_flag_shape()` 在提交前拦 `...` / `…` / `***` / `<占位>` / `%s` / 空白。
3. **实例重建后旧值被判错**（同一值先 duplicate 后 wrong）：
   → `advance_instance()` 清 `accepted_flags` + 记 `flag_epoch_cleared`，
   回合指令里提示「不要复用旧值」。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.tools import _bad_flag_shape  # noqa: E402
from backend.ctfagent.instance import advance_instance  # noqa: E402
import backend.ctfagent.projects as P  # noqa: E402

REAL = "flag{31f1844e-ea0d-495d-9716-b3af7582f1b6}"


# ---------------------------------------------------------------- 1) 形状闸

def test_real_uuid_flag_passes():
    assert _bad_flag_shape(REAL) == ""
    assert _bad_flag_shape("flag{abc123}") == ""


def test_truncation_markers_rejected():
    for bad in ("flag{a4cb3c0d-...}", "flag{abc…}", "flag{***}", "flag{<flag>}",
                "flag{%s}", "flag{}"):
        assert _bad_flag_shape(bad), f"没拦住坏值：{bad}"


def test_whitespace_and_short_rejected():
    assert "空白" in _bad_flag_shape("flag{abc def}")
    assert "空白" in _bad_flag_shape("flag{a}\nflag{b}")
    assert _bad_flag_shape("flag{ab}") == ""     # 8 字符（边界内）
    assert "太短" in _bad_flag_shape("flag{a}")   # 7 字符 → 太短
    assert _bad_flag_shape("flag{x") != ""


def test_empty_rejected():
    assert _bad_flag_shape("") != ""
    assert _bad_flag_shape("   ") != ""


# ---------------------------------------------------------------- 2) 持久化去重

class _FakeProj:
    def __init__(self):
        self.cfg = {"benchmark": {"unique_code": "pace-19"}}

    async def get(self, pid):
        return {"id": pid, "config": dict(self.cfg)}

    async def update(self, pid, cfg):
        self.cfg = dict(cfg)


def _wire_projects(monkeypatch):
    fake = _FakeProj()
    monkeypatch.setattr(P, "get_project", fake.get)
    monkeypatch.setattr(P, "update_config", fake.update)
    return fake


def test_remember_and_read_accepted_flags(monkeypatch):
    _wire_projects(monkeypatch)
    assert asyncio.run(P.accepted_flags("p1")) == set()
    asyncio.run(P.remember_accepted_flag("p1", REAL))
    assert asyncio.run(P.accepted_flags("p1")) == {REAL}
    # 幂等
    asyncio.run(P.remember_accepted_flag("p1", REAL))
    assert len(asyncio.run(P.accepted_flags("p1"))) == 1


def test_accepted_flags_capped(monkeypatch):
    _wire_projects(monkeypatch)
    for i in range(80):
        asyncio.run(P.remember_accepted_flag("p1", f"flag{{v{i:04d}}}", limit=10))
    got = asyncio.run(P.accepted_flags("p1"))
    assert len(got) == 10, f"没上限，config 会膨胀：{len(got)}"


def test_clear_accepted_flags(monkeypatch):
    fake = _wire_projects(monkeypatch)
    asyncio.run(P.remember_accepted_flag("p1", REAL))
    asyncio.run(P.clear_accepted_flags("p1", epoch=3))
    assert asyncio.run(P.accepted_flags("p1")) == set()
    assert fake.cfg.get("flag_epoch_cleared") == 3


# ---------------------------------------------------------------- 3) 实例重建清缓存

def test_advance_instance_clears_accepted_flags():
    cfg = {"accepted_flags": [REAL], "instance_epoch": 1,
           "benchmark": {"unique_code": "pace-19"}}
    out = advance_instance(cfg, {"container_addr": ["10.0.0.5:80"]})
    assert "accepted_flags" not in out, "实例重建后没清已接受旗值（新真旗会被旧缓存挡住）"
    assert out.get("flag_epoch_cleared") == 2
    assert out.get("instance_epoch") == 2


def test_advance_instance_keeps_other_config():
    cfg = {"benchmark": {"unique_code": "pace-19"}, "objective": "flag"}
    out = advance_instance(cfg, None)
    assert out["benchmark"]["unique_code"] == "pace-19"
    assert out["objective"] == "flag"


# ---------------------------------------------------------------- 4) 接线

def test_report_flag_consults_shape_and_persisted_flags():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    seg = src[src.index("async def report_flag"):]
    seg = seg[:9000]
    assert "_bad_flag_shape(flag)" in seg, "提交前没做形状校验"
    assert "accepted_flags" in seg, "提交前没查持久化已接受值"
    assert "remember_accepted_flag as _remember_pid" in seg, "接受后没持久化"
    # 形状闸必须在真正提交之前
    assert seg.index("_bad_flag_shape") < seg.index("bm.submit_flag")


def test_loop_injects_epoch_note_into_both_chains():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_epoch_text" in src
    assert src.count('+ (("\\n" + _epoch_text) if _epoch_text else "")') == 2
    assert "实例已重建" in src
