"""共享事实板 + Step 合约（2026-12-24，Muteki 拆解 L1）。

钉死的机制：
1. `board.jsonl` 是 append-only 台账：step（角色的一次指派）与 result
   （fact / deadend / no-conclusion），投影有界、坏行跳过、永不抛异常；
2. worker 收尾的 `FACT:` / `DEADEND:` 一行结论被解析成结构化结果；
3. `delegate` 自动补全本步合约（预期可观察 / 停止条件 / 覆盖键），
   同一覆盖键已测过时**拒绝重复派工**（这是动作重复率 25%–70% 的去重层）。
"""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

from backend.ctfagent.agents import board
from backend.ctfagent.agents import tools as tools_mod
from backend.ctfagent.agents.session import ProjectAgent


# ---------------------------------------------------------------- 台账


def test_step_and_result_roundtrip(tmp_path):
    ws = str(tmp_path)
    step = board.new_step(
        ws, role="recon", goal="nmap 入口 top-100",
        expected_observable="开放端口列表", stop_condition="三组端口都过滤就停",
        coverage_key="recon:ports",
    )
    assert step and step["id"].startswith("stp_")
    board.record_result(
        ws, step, kind="fact", text="80/tcp open http nginx",
        evidence=["loot/nmap.txt"],
    )
    rows = board.records(ws)
    assert [r["type"] for r in rows] == ["step", "result"]
    assert rows[1]["kind"] == "fact"
    assert rows[1]["step"] == step["id"]
    # L1 阶段：worker 的自我陈述一律不算已验
    assert rows[1]["verified"] is False

    text = board.project(ws)
    assert "共享事实板" in text
    assert "80/tcp open http nginx" in text
    assert "不要重新验证已确认的事实" in text


def test_projection_is_bounded(tmp_path):
    ws = str(tmp_path)
    for i in range(40):
        step = board.new_step(ws, role="web-exploit", goal=f"probe {i}")
        board.record_result(ws, step, kind="fact", text="X" * 400)
    text = board.project(ws, budget_bytes=1200)
    assert len(text.encode("utf-8")) <= 1200
    # 台账本体不受投影裁剪影响
    assert len([r for r in board.records(ws) if r["type"] == "result"]) == 40


def test_board_never_raises_on_corrupt_lines(tmp_path):
    ws = str(tmp_path)
    path = tmp_path / "board.jsonl"
    path.write_text("{not json\n\n" + json.dumps({"type": "step", "id": "stp_0001"}) + "\n",
                    encoding="utf-8")
    rows = board.records(ws)
    assert rows == [{"type": "step", "id": "stp_0001"}]
    assert "stp_0001" in board.project(ws)


def test_parse_worker_report_and_evidence():
    fact = board.parse_worker_report("啰嗦半天\nFACT: upload.php 存在无扩展名上传 | 证据: loot/up.txt")
    assert fact["kind"] == "fact"
    assert "无扩展名上传" in fact["body"]
    assert "loot/up.txt" in fact["evidence"]

    dead = board.parse_worker_report("DEADEND: id=1 单引号 / 500 静态页，无注入")
    assert dead["kind"] == "deadend"
    assert "500" in dead["body"]

    assert board.parse_worker_report("我什么都没干")["kind"] == ""


def test_secret_is_redacted(tmp_path):
    ws = str(tmp_path)
    step = board.new_step(ws, role="flag-hunt", goal="读环境变量")
    board.record_result(
        ws, step, kind="fact",
        text="password=SuperSecretValue12345 泄露在 /tmp/env",
    )
    row = [r for r in board.records(ws) if r["type"] == "result"][0]
    assert "SuperSecretValue12345" not in row["text"]
    assert "脱敏" in row["text"]


def test_coverage_status_blocks_repeat(tmp_path):
    ws = str(tmp_path)
    assert board.coverage_status(ws, "upload|LFI")["taken"] is False
    step = board.new_step(ws, role="web-exploit", goal="试 upload 的 LFI", coverage_key="upload|LFI")
    assert board.coverage_status(ws, "upload|LFI")["taken"] is False  # 还没结果
    board.record_result(ws, step, kind="deadend", text="/upload?file=../../etc/passwd → 403")
    status = board.coverage_status(ws, "upload|LFI")
    assert status["taken"] is True
    assert status["kind"] == "deadend"
    assert "403" in status["summary"]


# ---------------------------------------------------------------- delegate 合约


def _ctx(tmp_path) -> SimpleNamespace:
    return SimpleNamespace(
        objective="flag",
        project={"id": "p-board", "config": {}},
        project_id="p-board",
        run_id="run-board",
        workspace_dir=str(tmp_path),
        delegated_tasks=[],
        task_subagents=[],
        fanout_roles=["recon"],
        goal_reached=False,
        cmd_inflight=0,
        http_inflight=0,
        outbound_inflight=0,
        mark_activity=lambda: None,
    )


def _delegate(ctx):
    return {t._ctfagent_name: t for t in tools_mod.build_ctfagent_tools(ctx)}["delegate"]


def test_delegate_fills_contract_and_registers_step(tmp_path, monkeypatch):
    async def fake_emit(*_a, **_kw):
        return {}

    monkeypatch.setattr(tools_mod, "emit", fake_emit)
    ctx = _ctx(tmp_path)
    result = asyncio.run(_delegate(ctx)({"role": "recon", "task": "扫入口 top-100 并记指纹"}))
    text = result["content"][0]["text"]
    assert "已排给 recon" in text
    assert "本步合约" in text
    assert ctx.delegated_tasks and ctx.delegated_tasks[0]["coverage_key"].startswith("recon:")
    step_id = ctx.delegated_tasks[0]["step_id"]
    assert step_id.startswith("stp_")
    assert any(r.get("id") == step_id for r in board.records(str(tmp_path)))


def test_delegate_explicit_contract_is_kept(tmp_path, monkeypatch):
    async def fake_emit(*_a, **_kw):
        return {}

    monkeypatch.setattr(tools_mod, "emit", fake_emit)
    ctx = _ctx(tmp_path)
    asyncio.run(_delegate(ctx)({
        "role": "web-exploit",
        "task": "在 upload.php 试无扩展名上传到 /uploads",
        "expected_observable": "上传后能 GET 到 shell.php 并执行 id",
        "stop_condition": "三种扩展名都被拦就停",
        "coverage_key": "upload.php|upload-bypass",
    }))
    item = ctx.delegated_tasks[0]
    assert item["expected_observable"].startswith("上传后能 GET")
    assert item["stop_condition"].startswith("三种扩展名")
    assert item["coverage_key"] == "upload.php|upload-bypass"


def test_delegate_rejects_already_tested_coverage(tmp_path, monkeypatch):
    async def fake_emit(*_a, **_kw):
        return {}

    monkeypatch.setattr(tools_mod, "emit", fake_emit)
    ctx = _ctx(tmp_path)
    delegate = _delegate(ctx)
    args = {"role": "web-exploit", "task": "试 SSRF 打 127.0.0.1:6379",
            "coverage_key": "ssrf|redis"}
    asyncio.run(delegate(args))
    step = ctx.delegated_tasks[0]
    from backend.ctfagent.agents import board as _board

    _board.record_result(str(tmp_path), step, kind="deadend", text="6379 拒绝连接")
    ctx.delegated_tasks = []
    again = asyncio.run(delegate({**args, "task": "再试一次 SSRF 打 redis"}))
    text = again["content"][0]["text"]
    assert again.get("is_error") or "已经测过" in text
    assert not ctx.delegated_tasks


# ---------------------------------------------------------------- 会话侧


def test_contract_text_and_worker_result_recorded(tmp_path):
    agent = object.__new__(ProjectAgent)
    agent.workspace_dir = str(tmp_path)
    step = agent._board_new_step(
        "recon", "读 robots.txt", expected_observable="路径列表",
        stop_condition="拿到 200 就停", coverage_key="recon:robots",
    )
    contract = agent._board_contract(step)
    assert "【本步合约】" in contract
    assert "预期可观察：路径列表" in contract
    assert "FACT:" in contract and "DEADEND:" in contract

    agent._note_board_result(step, {"text": "FACT: robots.txt 泄露 /admin | 证据: loot/robots.txt"})
    rows = board.records(str(tmp_path))
    result = [r for r in rows if r["type"] == "result"][0]
    assert result["kind"] == "fact"
    assert result["step"] == step["id"]
    assert "loot/robots.txt" in result["evidence"]

    # 空手而归也要留痕（no-conclusion），而不是在板上消失
    step2 = agent._board_new_step("recon", "扫目录")
    agent._note_board_result(step2, {"text": "", "error": "timeout"})
    kinds = [r["kind"] for r in board.records(str(tmp_path)) if r["type"] == "result"]
    assert kinds == ["fact", "no-conclusion"]


def test_board_disabled_is_noop(tmp_path, monkeypatch):
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "board_enabled", False, raising=False)
    assert board.new_step(str(tmp_path), role="recon", goal="x") is None
    assert board.project(str(tmp_path)) == ""
    assert not (tmp_path / "board.jsonl").exists()
