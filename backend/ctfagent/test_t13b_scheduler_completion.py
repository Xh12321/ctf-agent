"""T13b：调度层不能把"总旗数未知"的评测题判成 completed。

审计补充发现：T13 修的是**交旗路径**，但调度层还有一条独立判定链
`benchmark._completed_sub_ids()` → `ctf_full_score(flag_count=cfg.get("flag_count"))`，
而 `ctf_needed_flags()` 在两个值都为空时回退到 **1**。
平台不给 flag_count 时，多旗题 1/9 仍被判 done，后果有四处：
容器对账不再保留、父项目被判"全部完成"、should_autoresume() 不再续跑、控制台显示 completed。

判定口径（与实测一致）：
- 评测题：平台显式 total 优先，其次本地显式有效 flag_count；两者都没有 → 不判 completed；
- 本地非评测题：保持原行为。
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import pytest  # noqa: E402

from backend.ctfagent import benchmark as bm  # noqa: E402


@pytest.fixture(autouse=True)
def _restore_benchmark_db():
    """`bm.db = _FakeDB()` 改的是**模块全局**，不还原就会漏给同进程后面所有用例。

    漏出去的后果不是"多跑一会儿"，而是一堆看起来毫不相干的失败：调度/挂载/交旗
    那几个文件全都报 `_FakeDB object has no attribute 'execute'/'ensure_alive'`,
    而且只在 `pytest-randomly` 把本文件排到它们前面时才出现 —— 追起来极费时间。
    """
    saved = bm.db
    try:
        yield
    finally:
        bm.db = saved


class _FakeDB:
    async def fetchall(self, _sql, _params=()):
        return [{"flag_index": 1, "awarded": 100}]


def _sub(pid: str, **cfg) -> dict:
    return {
        "id": pid, "kind": "single", "parent_id": "p-parent", "status": "idle",
        "config": json.dumps(cfg, ensure_ascii=False),
    }


def _completed(project: dict) -> bool:
    bm.db = _FakeDB()
    done = asyncio.run(bm._completed_sub_ids([project]))
    return project["id"] in done


def test_eval_unknown_total_is_not_completed() -> None:
    """评测题总旗数未知：1 旗不得被判 completed。"""
    p = _sub("p-unknown", benchmark={"unique_code": "com-2-001", "correct_flag_count": 1})
    assert _completed(p) is False


def test_eval_known_nine_is_not_completed() -> None:
    p = _sub(
        "p-nine",
        benchmark={"unique_code": "com-2-001", "correct_flag_count": 1},
        flag_count=9,
    )
    assert _completed(p) is False


def test_eval_known_one_is_completed() -> None:
    p = _sub(
        "p-one",
        benchmark={"unique_code": "com-2-001", "correct_flag_count": 1},
        flag_count=1,
    )
    assert _completed(p) is True


def test_eval_platform_total_nine_is_not_completed() -> None:
    p = _sub("p-pnine", benchmark={
        "unique_code": "com-2-001", "correct_flag_count": 1, "total_flag_count": 9,
    })
    assert _completed(p) is False


def test_eval_platform_total_one_is_completed() -> None:
    p = _sub("p-pone", benchmark={
        "unique_code": "com-2-001", "correct_flag_count": 1, "total_flag_count": 1,
    })
    assert _completed(p) is True


def test_local_non_eval_keeps_single_flag_behavior() -> None:
    """本地非评测题不受影响（没有 unique_code，按默认 1 面处理）。"""
    p = _sub("p-local")
    assert _completed(p) is True
