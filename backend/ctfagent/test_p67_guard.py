"""P67 护栏扩展：禁止挖进程环境/调平台控制面（实测 g-22 偏航 6 次调用）。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_guard_covers_new_variants():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    for token in ("/proc/1/environ", "BENCHMARK_TOKEN", "tsecbench.py",
                  "openapi/v1/challenges", "tsecbench_status"):
        assert token in src, token


def test_guard_still_blocks_old():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "ctfagent\\.db" in src
    assert "question_list" in src
