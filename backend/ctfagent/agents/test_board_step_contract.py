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
    assert "不要重新验证" in text
    # 证据文件不存在 → 只是"worker 自述"，不得渲染成已核
    assert "⚠️ 未核" in text
    assert "✅ 已核" not in text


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


# ---------------------------------------------------------------- L2：引擎侧复核


def test_evidence_file_upgrades_fact_to_verified(tmp_path):
    ws = str(tmp_path)
    (tmp_path / "loot").mkdir()
    (tmp_path / "loot" / "nmap.txt").write_text(
        "PORT   STATE SERVICE\n80/tcp open  http    nginx 1.18.0\n", encoding="utf-8")
    step = board.new_step(ws, role="recon", goal="nmap top-100")
    board.record_result(
        ws, step, kind="fact",
        text="80/tcp open http nginx 1.18.0", evidence=["loot/nmap.txt"],
    )
    board.verify_results(ws)
    text = board.project(ws)
    assert "✅ 已核" in text
    assert "引文命中" in text
    assert board.stats(ws)["verified"] == 1


def test_evidence_outside_workspace_is_not_evidence(tmp_path):
    ws = str(tmp_path)
    for ev in ("/etc/passwd", "../escape.txt"):
        (tmp_path.parent / "escape.txt").write_text("flag{outside}", encoding="utf-8")
        step = board.new_step(ws, role="rce-hunt", goal="读文件")
        board.record_result(ws, step, kind="fact", text="拿到 /etc/shadow", evidence=[ev])
    board.verify_results(ws)
    text = board.project(ws)
    assert "✅ 已核" not in text
    assert board.stats(ws)["verified"] == 0


def test_two_roles_agreeing_counts_as_verified(tmp_path):
    ws = str(tmp_path)
    body = "入口 10.0.0.5:8080 是 tomcat，/manager 可访问"
    for role in ("recon", "web-exploit"):
        step = board.new_step(ws, role=role, goal="确认入口")
        board.record_result(ws, step, kind="fact", text=body)
    board.verify_results(ws)
    text = board.project(ws)
    assert "✅ 已核" in text
    assert "两路独立报告一致" in text


def test_same_role_repeating_itself_is_not_verified(tmp_path):
    ws = str(tmp_path)
    for _ in range(3):
        step = board.new_step(ws, role="web-exploit", goal="重复确认")
        board.record_result(ws, step, kind="fact", text="存在 SQL 注入")
    board.verify_results(ws)
    assert board.stats(ws)["verified"] == 0


def test_verify_only_runs_once_per_fact(tmp_path):
    ws = str(tmp_path)
    step = board.new_step(ws, role="recon", goal="扫")
    board.record_result(ws, step, kind="fact", text="结论", evidence=["loot/x.txt"])
    assert board.verify_results(ws) == 1
    assert board.verify_results(ws) == 0
    assert len([r for r in board.records(ws) if r["type"] == "verify"]) == 1


def test_supersede_retires_fact(tmp_path):
    ws = str(tmp_path)
    (tmp_path / "loot").mkdir()
    (tmp_path / "loot" / "a.txt").write_text("首轮观测：可用", encoding="utf-8")
    step = board.new_step(ws, role="web-exploit", goal="试 upload")
    board.record_result(ws, step, kind="fact", text="upload 可写", evidence=["loot/a.txt"])
    board.verify_results(ws)
    assert "✅ 已核" in board.project(ws)

    assert board.supersede(ws, step["id"], reason="第二轮发现是只读挂载") is not None
    text = board.project(ws)
    assert "### 已作废" in text
    assert "第二轮发现是只读挂载" in text
    assert "✅ 已核" not in text
    assert board.stats(ws)["superseded"] == 1


# ---------------------------------------------------------------- L2：挑战者


def test_challenger_appears_after_n_steps_without_fact(tmp_path, monkeypatch):
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "board_challenge_after", 3, raising=False)
    ws = str(tmp_path)
    for i in range(3):
        step = board.new_step(ws, role="web-exploit", goal=f"换 payload {i}")
        board.record_result(ws, step, kind="deadend", text=f"waf 拦了 payload-{i}")
    state = board.challenge_state(ws)
    assert state["needed"] is True
    assert state["since_fact"] == 3
    assert state["roles"] == ["web-exploit"]
    text = board.project(ws)
    assert "挑战者：连续 3 步没有新事实" in text
    assert "supersedes=" in text
    assert "不在上面这些角色里" in text

    # 新事实一来，挑战者立刻消失
    step = board.new_step(ws, role="recon", goal="gd 目录爆破")
    board.record_result(ws, step, kind="fact", text="找到 /backup.zip")
    assert board.challenge_state(ws)["needed"] is False
    assert "挑战者" not in board.project(ws)


def test_delegate_supersedes_and_challenge_hint(tmp_path, monkeypatch):
    async def fake_emit(*_a, **_kw):
        return {}

    monkeypatch.setattr(tools_mod, "emit", fake_emit)
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "board_challenge_after", 2, raising=False)
    ctx = _ctx(tmp_path)
    ws = str(tmp_path)
    stale = board.new_step(ws, role="recon", goal="扫入口")
    board.record_result(ws, stale, kind="deadend", text="全端口过滤")
    stale2 = board.new_step(ws, role="recon", goal="再扫入口")
    board.record_result(ws, stale2, kind="deadend", text="还是过滤")

    result = asyncio.run(_delegate(ctx)({
        "role": "recon", "task": "换 udp 再扫一次入口",
        "supersedes": stale["id"], "supersede_reason": "已有更完整的端口结论",
    }))
    text = result["content"][0]["text"]
    assert "已作废旧结论" in text
    assert "连续" in text and "没有新事实" in text
    assert board.stats(ws)["superseded"] == 1


# ---------------------------------------------------------------- 串联：派工 → 工人收尾 → 下一回合


def test_worker_projection_hides_challenger(tmp_path, monkeypatch):
    """挑战者段落是 lead 专属指令，不能发给工人（工人调不了 delegate）。"""
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "board_challenge_after", 2, raising=False)
    ws = str(tmp_path)
    for i in range(2):
        step = board.new_step(ws, role="web-exploit", goal=f"试 payload {i}")
        board.record_result(ws, step, kind="deadend", text="waf 拦")
    assert "挑战者" in board.project(ws)
    assert "挑战者" not in board.project(ws, include_challenge=False)


def test_delegate_then_worker_report_closes_the_loop(tmp_path, monkeypatch):
    """一条完整链路：lead 派工 → 工人产出证据 + FACT → 下一回合投影与去重都生效。"""
    async def fake_emit(*_a, **_kw):
        return {}

    monkeypatch.setattr(tools_mod, "emit", fake_emit)
    ws = str(tmp_path)
    ctx = _ctx(tmp_path)
    delegate = _delegate(ctx)
    result = asyncio.run(delegate({
        "role": "web-exploit", "task": "在 upload.php 试 .phar 上传到 /uploads",
        "coverage_key": "upload.php|phar",
        "expected_observable": "/uploads/shell.phar 返回 200 且能执行 id",
    }))
    assert not result.get("is_error")
    item = ctx.delegated_tasks[0]

    # 工人真跑过：留下证据文件 + 一行 FACT
    (tmp_path / "loot").mkdir()
    (tmp_path / "loot" / "phar.txt").write_text(
        "GET /uploads/shell.phar -> 200\nuid=33(www-data) gid=33(www-data)\n",
        encoding="utf-8")
    agent = object.__new__(ProjectAgent)
    agent.workspace_dir = ws
    agent._note_board_result(item, {
        "text": "上传 .phar 成功，/uploads/shell.phar 200 且 id=www-data | 证据: loot/phar.txt",
    })

    text = board.project(ws)
    assert "✅ 已核" in text            # 证据真实存在
    assert "www-data" in text
    status = board.coverage_status(ws, "upload.php|phar")
    assert status["taken"] is True and status["kind"] == "fact"

    # 同一覆盖键再派 → 拒派，且回放刚才的结论
    again = asyncio.run(delegate({
        "role": "web-exploit", "task": "再试一次 .phar 上传拿 shell",
        "coverage_key": "upload.php|phar",
    }))
    assert again.get("is_error") is True
    assert "已经测过" in again["content"][0]["text"]
    # 且不会在台账里留下第二个 step（拒派发生在登记之前）
    assert len([r for r in board.records(ws) if r["type"] == "step"]) == 1


# ---------------------------------------------------------------- 度量：重复动作率


def test_metrics_empty_board(tmp_path):
    m = board.metrics(str(tmp_path))
    assert m["steps"] == 0 and m["repeat_rate"] == 0.0 and m["verified_ratio"] == 0.0
    assert m["challenge_needed"] is False


def test_metrics_counts_repeats_and_blocks(tmp_path, monkeypatch):
    async def fake_emit(*_a, **_kw):
        return {}

    monkeypatch.setattr(tools_mod, "emit", fake_emit)
    ws = str(tmp_path)
    ctx = _ctx(tmp_path)
    delegate = _delegate(ctx)

    # 同角色同任务派两次 → 第二次被队列去重（记 duplicate_task）
    args = {"role": "web-exploit", "task": "试 upload 的 .phar 上传"}
    asyncio.run(delegate(args))
    asyncio.run(delegate(args))
    # 覆盖键已测过后再派 → coverage_taken
    step = ctx.delegated_tasks[0]
    (tmp_path / "loot").mkdir()
    (tmp_path / "loot" / "a.txt").write_text("phar 上传成功", encoding="utf-8")
    board.record_result(ws, step, kind="fact", text="phar 上传成功", evidence=["loot/a.txt"])
    asyncio.run(delegate({
        "role": "rce-hunt", "task": "再试 phar 上传拿 shell",
        "coverage_key": step["coverage_key"],
    }))

    m = board.metrics(ws)
    assert m["steps"] == 1
    assert m["blocked_by"] == {"duplicate_task": 1, "coverage_taken": 1}
    assert m["blocked"] == 2
    # 重复动作率 = 被拦 2 / (1 步 + 2 拦)
    assert m["repeat_rate"] == round(2 / 3, 3)
    assert m["coverage_keys"] == 1 and m["reused_coverage_keys"] == 0
    assert m["verified"] == 1 and m["verified_ratio"] == 1.0


def test_metrics_flags_repeated_facts(tmp_path):
    ws = str(tmp_path)
    for role in ("recon", "web-exploit"):
        step = board.new_step(ws, role=role, goal="确认入口")
        board.record_result(ws, step, kind="fact", text="入口 8080 是 tomcat")
    m = board.metrics(ws)
    assert m["repeated_facts"] == 1
    assert m["verified"] == 2          # 两路一致 → 已核
    assert m["reused_coverage_keys"] == 0  # 没给覆盖键，不计

    # 显式复用同一个覆盖键 → reused 计数 +1（这条正是"重复动作"的直接证据）
    for _ in range(2):
        board.new_step(ws, role="web-exploit", goal="试注入", coverage_key="login|sqli")
    m2 = board.metrics(ws)
    assert m2["coverage_keys"] == 1 and m2["reused_coverage_keys"] == 1
