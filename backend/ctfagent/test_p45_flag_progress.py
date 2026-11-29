"""P45-6 回归：多 flag 进度追踪（2026-11-28）。

## 背景

托管 run-54863：总分 **6800 / 7300**，**唯一缺口**是「媒体内容平台综合渗透」的
第 2 个 flag（500 分）——它拿到第 1 个后就收工了。
平台在导入题目时已经把 `flag_count` 写进 config，但**从未进过 prompt**，
模型不知道"这题还有没有第 2 个 flag"。

## 本文件锁死

1. `flag_progress_line()` 的输出矩阵（未知/已满/还差 N）；
2. "还差 N" 必须带可执行提示（别收工 + 派 flag-hunt）；
3. 回合指令模板里真的渲染出来（从者与工人都要）；
4. 循环里两个 `_build_instruction` 调用点都传了 `flag_progress`。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.prompts import build_turn_instruction  # noqa: E402
from backend.ctfagent.objective import flag_progress_line  # noqa: E402


def _proj(n: int | None) -> dict:
    cfg = {"track": "ctf", "objective": "flag"}
    if n is not None:
        cfg["flag_count"] = n
    return {"id": "p", "name": "q", "config": cfg}


def test_unknown_count_says_nothing():
    assert flag_progress_line(_proj(None), 0) in ("", "【本题 1 个 flag，已拿 1 → 已满，可收工】")
    assert flag_progress_line(_proj(0), 0) == ""


def test_single_flag_states():
    assert flag_progress_line(_proj(1), 0) == ""
    assert "已满" in flag_progress_line(_proj(1), 1)


def test_multi_flag_partial_is_actionable():
    line = flag_progress_line(_proj(2), 1)
    assert "2 个 flag" in line and "已拿 1/2" in line and "还差 1" in line
    assert "别在第 1 个之后收工" in line
    assert "flag-hunt" in line, "没告诉它该派谁"


def test_multi_flag_full():
    line = flag_progress_line(_proj(3), 3)
    assert "3/3" in line and "已满" in line


def test_prompt_renders_progress_line():
    out = build_turn_instruction(
        turn=3, target="http://h", graph_summary="", intents="",
        objective="flag", brief="", flag_progress="【本题共 2 个 flag，已拿 1/2 → 还差 1 个】",
    )
    assert "还差 1 个" in out, "回合指令没渲染 flag 进度"


def test_loop_wires_flag_progress():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "def _flag_progress(" in src
    seg = src[src.index("def _build_instruction"):]
    assert "flag_progress=flag_progress" in seg
    calls = src.count("flag_progress=_flag_progress(project, agent)")
    assert calls >= 2, f"调用点只接了 {calls} 处（从者与工人都要）"
