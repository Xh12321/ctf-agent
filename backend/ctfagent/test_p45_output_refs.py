"""P45-3 回归：大输出压缩 + `out_ref` 回读（借鉴 ACON，2026-11-28）。

## 背景

BCTF 那轮实测：一条完全相同的命令被原样重复执行 **450 次**（8.6% 的 run_cmd），
而 `outsum` 其实早就把全文落盘了——但提示语只写「用 grep/head/sed 精读」，
模型既不知道该文件的**行数**，也没有**区间回读**的正规动作，于是选择重跑。

ACON（ICML 2026）的结论：把 observation + history 压成精简表示，
peak token 降 26~54% 且任务成功率上升 —— 前提是**压缩后仍可定位**。

## 本文件锁死

1. 摘要里给出「全文已落盘 + 行数 + 短引用 + read_file 回读语法」；
2. `raw-xxxx.txt` 短引用能被 `_ws_guard` 解析到 `<workspace>/raw/`；
3. 越界仍被拦（`raw-../../etc/passwd` 之类）；
4. prompt 里明确「大输出不要重跑命令」。
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))

from backend.ctfagent.agents.tools import _ws_guard  # noqa: E402
from outsum import summarize  # noqa: E402


def _big_output() -> str:
    lines = []
    for i in range(400):
        if i % 37 == 0:
            lines.append(f"[*] 10.0.0.5:{1000+i}/tcp open service-{i}")
        else:
            lines.append(f"noise line {i} " + "x" * 40)
    return "\n".join(lines) + "\n"


def test_summary_exposes_line_count_and_readback(tmp_path):
    view, meta = summarize(_big_output(), "", command="nmap -p- 10.0.0.5",
                          task_dir=str(tmp_path))
    assert meta["saved"], "大输出必须落盘"
    assert "全文已落盘" in view
    assert "400 行" in view, "没给行数，模型无法选区间"
    ref = os.path.basename(meta["saved"])
    assert f"read_file(path='{ref}'" in view, "没给可回读的短引用+语法"
    assert "不要重跑命令" in view
    assert "grep/head/sed" not in view, "旧提示词会把模型引回 sed"


def test_short_ref_resolves_into_workspace_raw(tmp_path):
    ws = str(tmp_path)
    os.makedirs(os.path.join(ws, "raw"), exist_ok=True)
    target = os.path.join(ws, "raw", "raw-deadbeef.txt")
    Path(target).write_text("hello\n", encoding="utf-8")
    got, why = _ws_guard(ws, "raw-deadbeef.txt")
    assert got is not None, why
    assert str(got) == target


def test_short_ref_cannot_escape(tmp_path):
    ws = str(tmp_path)
    for bad in ("raw-../../etc/passwd", "raw-/etc/passwd", "../raw-x.txt"):
        got, _ = _ws_guard(ws, bad)
        assert got is None or str(got).startswith(os.path.abspath(ws) + os.sep), bad


def test_prompt_tells_not_to_rerun():
    src = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    assert "大输出不要重跑命令" in src
    assert "raw-xxxx.txt" in src


def test_html_structure_view_compresses_and_keeps_signals():
    """没有命中工具判据的大 HTML：走结构视图，保留 title/链接/表单/注释。"""
    from outsum import html_structure_view

    html = ("<html><head><title>IPTV 运维平台</title><style>" + "x" * 4000
            + "</style><script>" + "y" * 8000 + "</script></head><body>"
            + "<p>欢迎</p>" * 100
            + '<form action="/login"><input name="user" type="text"></form>'
            + "<!-- TODO internal key --></body></html>")
    view = html_structure_view(html)
    assert view, "大 HTML 应产出结构视图"
    assert len(view) < len(html) * 0.2, f"压缩不足：{len(view)}/{len(html)}"
    assert "IPTV" in view and "/login" in view and "user" in view
    assert "内部 key" in view or "TODO" in view, "注释里的线索不能丢"
    assert "yyyy" not in view, "脚本正文应被去掉"
