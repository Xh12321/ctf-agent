"""离线消融报告（2026-12-24）：从台账反算"每个机制本来有活干吗"。

开关只影响运行时；跑完之后要判断"某条机制值不值得留"，只能靠台账里留下的痕迹：
同一覆盖键被用了几次、同一结论被重复报告几次、连续多少步没有新事实、
声称的证据文件到底存不存在。这些数字是**上界**（有活干 ≠ 一定涨分），
但足以否掉"根本没有触发机会"的机制。
"""
from __future__ import annotations

import json

from backend.ctfagent import board_ablation as ab
from backend.ctfagent.agents import board


def _step(ws, role, goal, key=""):
    return board.new_step(ws, role=role, goal=goal, coverage_key=key)


def test_empty_workspace(tmp_path):
    item = ab.analyze(str(tmp_path))
    assert item["empty"] is True and item["steps"] == 0
    agg = ab.aggregate([item])
    assert agg["questions"] == 0
    assert "根本没开事实板" in ab.verdict(agg)


def test_counterfactual_blocks(tmp_path):
    ws = str(tmp_path)
    s1 = _step(ws, "web-exploit", "试 upload 的 phar", "upload|phar")
    s2 = _step(ws, "web-exploit", "试 upload 的 phar", "upload|phar")   # 同键 + 同任务
    s3 = _step(ws, "recon", "扫 top-100", "recon|ports")
    for step in (s1, s2, s3):
        board.record_result(ws, step, kind="deadend", text="什么都没发现")

    item = ab.analyze(ws, threshold=99)  # 暂不关心停滞
    assert item["would_block_coverage"] == 1      # 第二次使用同一覆盖键会被拒派
    assert item["would_block_duplicate"] == 1     # 同角色同任务也会被队列去重
    assert item["coverage_keys"] == 2


def test_plateau_windows_follow_runtime_cooldown(tmp_path):
    ws = str(tmp_path)

    def run(kind: str, n: int, tag: str) -> None:
        for i in range(n):
            board.record_result(
                ws, _step(ws, "web-exploit", f"{tag}-{i}"),
                kind=kind, text=f"{tag}-{i}",
            )

    run("deadend", 6, "a")     # 阈值 3 → 2 个窗口
    board.record_result(ws, _step(ws, "recon", "看 robots"), kind="fact", text="有 /admin")
    run("deadend", 3, "b")     # 再 1 个窗口

    assert ab._plateau_windows(board.records(ws), 3) == 3
    item = ab.analyze(ws, threshold=3)
    assert item["would_challenge"] == 3


def test_missing_evidence_is_detected(tmp_path):
    ws = str(tmp_path)
    fake = _step(ws, "rce-hunt", "打命令执行")
    board.record_result(ws, fake, kind="fact", text="拿到 shell", evidence=["loot/shell.txt"])
    real = _step(ws, "recon", "指纹")
    (tmp_path / "loot").mkdir()
    (tmp_path / "loot" / "nmap.txt").write_text("8080 open", encoding="utf-8")
    board.record_result(ws, real, kind="fact", text="8080 是 tomcat", evidence=["loot/nmap.txt"])

    item = ab.analyze(ws)
    assert item["would_flag_missing_evidence"] == 1     # 声称的证据根本不存在
    assert item["verified"] == 1                        # 真的那条复核通过
    assert item["would_flag_unverified"] == 1


def test_verdict_names_which_mechanisms_had_work(tmp_path):
    ws = str(tmp_path)
    for _ in range(3):
        board.record_result(ws, _step(ws, "web-exploit", "同一条路", "x|y"),
                            kind="deadend", text="还是 403")
    item = ab.analyze(ws, threshold=3)
    text = ab.verdict(ab.aggregate([item]))
    assert "覆盖键去重" in text or "停滞" in text or "队列去重" in text
    assert "×" in text


def test_verdict_when_nothing_would_fire(tmp_path):
    ws = str(tmp_path)
    (tmp_path / "loot").mkdir()
    for i in range(3):
        (tmp_path / "loot" / f"f{i}.txt").write_text(f"发现 {i} 的证据", encoding="utf-8")
        step = _step(ws, "recon", f"不同方向 {i}", f"k{i}")
        board.record_result(
            ws, step, kind="fact", text=f"发现 {i}", evidence=[f"loot/f{i}.txt"])
    item = ab.analyze(ws, threshold=3)
    assert item["would_flag_unverified"] == 0
    text = ab.verdict(ab.aggregate([item]))
    assert "一次都没有触发机会" in text


def test_find_boards_walks_one_level(tmp_path):
    parent = tmp_path / "parent"
    parent.mkdir()
    for name in ("q1", "q2"):
        child = parent / name
        child.mkdir()
        (child / "board.jsonl").write_text("", encoding="utf-8")
    (parent / "q3").mkdir()          # 没有台账的子项目不算
    found = ab.find_boards(str(parent))
    assert [p.split("/")[-1] for p in found] == ["q1", "q2"]
    # 自身有台账时只看自己
    (parent / "board.jsonl").write_text("", encoding="utf-8")
    assert ab.find_boards(str(parent)) == [str(parent)]


def test_render_and_cli_json(tmp_path, capsys):
    ws = tmp_path / "q1"
    ws.mkdir()
    board.record_result(ws and str(ws), _step(str(ws), "web-exploit", "试注入", "login|sqli"),
                        kind="deadend", text="被 waf 拦")

    data = ab.report([str(ws)])
    table = ab.render_table(data["items"])
    assert "合计：" in table and "反算：" in table and "结论：" in table

    assert ab.main([str(ws)]) == 0
    out = capsys.readouterr().out
    assert "反算：" in out

    assert ab.main([str(ws), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)  # noqa: F841
    assert payload["aggregate"]["questions"] == 1
    assert payload["items"][0]["steps"] == 1


def test_cli_without_args_uses_default_root(capsys, monkeypatch):
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "workspaces_dir", "/nonexistent/workspaces", raising=False)
    assert ab.main([]) == 0          # 有默认根目录 → 正常出空报告
    out = capsys.readouterr().out
    assert "合计" in out and "根本没开事实板" in out
