"""事实板接口（2026-12-24）：控制台要能直接看到"机制有没有在干活"。

两条只读接口：
- `GET /api/projects/{pid}/board`：指标（重复动作率 / 已核率 / 挑战者是否需要）；
- `GET /api/projects/{pid}/board/ablation`：消融报告（自动下钻一层子项目）。

台账不存在时**不报 404**：项目还没开跑和跑完没触发是同一份形状（全零），
否则前端得为"空"再写一套分支。
"""
from __future__ import annotations

import asyncio

import pytest
from fastapi import HTTPException

from backend.ctfagent.agents import board
from backend.ctfagent.api import routes


def _patched(monkeypatch, ws: str, *, exists: bool = True):
    async def fake_get_project(_pid):
        return {"id": "p1", "name": "q1", "config": {}} if exists else None

    monkeypatch.setattr(routes, "get_project", fake_get_project)
    monkeypatch.setattr(routes, "workspace_path", lambda _pid: ws)


def _seed(ws: str) -> None:
    import pathlib

    pathlib.Path(ws, "loot").mkdir(parents=True, exist_ok=True)
    pathlib.Path(ws, "loot", "a.txt").write_text("8080 tomcat", encoding="utf-8")
    step = board.new_step(ws, role="recon", goal="指纹", coverage_key="recon|finger")
    board.record_result(ws, step, kind="fact", text="8080 是 tomcat", evidence=["loot/a.txt"])
    for _ in range(2):
        board.note_block(ws, kind="coverage_taken", key="recon|finger", role="recon")
    # 同键再登记一次：消融报告的"覆盖键去重 ×N"就是从这个痕迹反算的。
    board.new_step(ws, role="recon", goal="再试一次指纹", coverage_key="recon|finger")


def test_board_metrics_endpoint(tmp_path, monkeypatch):
    ws = str(tmp_path)
    _seed(ws)
    _patched(monkeypatch, ws)
    data = asyncio.run(routes.api_project_board("p1"))
    assert data["project_id"] == "p1"
    assert data["steps"] == 2
    assert data["verified"] == 1
    assert data["blocked"] == 2
    assert data["repeat_rate"] > 0


def test_board_metrics_endpoint_without_ledger(tmp_path, monkeypatch):
    _patched(monkeypatch, str(tmp_path))
    data = asyncio.run(routes.api_project_board("p1"))
    assert data["steps"] == 0 and data["blocked"] == 0
    assert data["challenge_needed"] is False


def test_board_endpoints_404_for_missing_project(tmp_path, monkeypatch):
    _patched(monkeypatch, str(tmp_path), exists=False)
    for fn in (routes.api_project_board, routes.api_project_board_ablation):
        with pytest.raises(HTTPException) as exc:
            asyncio.run(fn("nope") if fn is routes.api_project_board
                        else fn("nope", threshold=None))
        assert exc.value.status_code == 404


def test_ablation_endpoint_walks_children(tmp_path, monkeypatch):
    parent = tmp_path / "parent"
    for name in ("q1", "q2"):
        ws = parent / name
        ws.mkdir(parents=True)
        _seed(str(ws))
    _patched(monkeypatch, str(parent))
    data = asyncio.run(routes.api_project_board_ablation("p1", threshold=None))
    assert data["aggregate"]["questions"] == 2
    assert data["aggregate"]["steps"] == 4
    assert data["aggregate"]["would_block_coverage"] >= 2
    assert data["verdict"]


def test_ablation_endpoint_honours_threshold(tmp_path, monkeypatch):
    ws = str(tmp_path)
    for i in range(4):
        step = board.new_step(ws, role="web-exploit", goal=f"试 {i}")
        board.record_result(ws, step, kind="deadend", text=f"都被拦 {i}")
    _patched(monkeypatch, ws)
    low = asyncio.run(routes.api_project_board_ablation("p1", threshold=2))
    high = asyncio.run(routes.api_project_board_ablation("p1", threshold=99))
    assert low["aggregate"]["would_challenge"] >= 2
    assert high["aggregate"]["would_challenge"] == 0


# ---------------------------------------------------------------- 工具链体检接口


def test_env_toolchain_reports_missing_and_hint(monkeypatch):
    """`/api/env/toolchain`：控制台要能确认"缺件"而不是靠猜。"""
    from backend.ctfagent.engine import toolchain as tc

    which, find_spec = (lambda n: f"/usr/bin/{n}" if n in {"gdb"} else None,
                        lambda n: object() if n == "pwn" else None)
    inv = tc.inventory(which=which, find_spec=find_spec, skips={"sqlmap"})
    monkeypatch.setattr(tc, "cached_inventory", lambda: inv)

    data = asyncio.run(routes.api_env_toolchain(refresh=0))
    assert data["ok_count"] == 2
    assert "sqlmap" in data["build_skipped"]
    assert "gdb" not in data["missing"]
    assert data["total"] == len(tc.EXPECTED)
    assert "工具链缺件" in data["line"]
    assert "apt-get install" in data["install_hint"]


def test_env_toolchain_refresh_reprobes(monkeypatch):
    from backend.ctfagent.engine import toolchain as tc

    called: list[int] = []

    def fake_refresh(*_a, **_kw):
        called.append(1)
        return {"total": 1, "ok": [], "missing": [], "build_skipped": [],
                "by_group": {}, "skips_file": ""}

    monkeypatch.setattr(tc, "refresh", fake_refresh)
    data = asyncio.run(routes.api_env_toolchain(refresh=1))
    assert called == [1]
    assert data["missing"] == []


def test_env_toolchain_reports_broken_separately(monkeypatch):
    """「装了但跑不起来」必须与「没装」分开 —— 一个要修库，一个要装包。"""
    from backend.ctfagent.engine import toolchain as tc

    inv = {"total": 3, "ok": ["gdb"], "missing": ["sqlmap"], "build_skipped": [],
           "broken": {"nmap": "启动失败：error while loading shared libraries"},
           "by_group": {"Web": ["sqlmap"]}, "skips_file": ""}
    monkeypatch.setattr(tc, "cached_inventory", lambda: inv)
    data = asyncio.run(routes.api_env_toolchain(refresh=0))
    assert data["broken"]["nmap"].startswith("启动失败")
    assert data["missing"] == ["sqlmap"]
