"""P49-5 回归：pi 的 usage 落库（token/成本计量，2026-11-29）。

背景：体检时全仓 0 处采集 usage —— `run_report` 的「往返」只是 thought+tool
事件数，不是 LLM 调用数，P45-7 的「往返 +8%」因此无法判断是话变多还是调用变多。
pi 的 assistant message 带 `usage: {input,output,cacheRead,cacheWrite,totalTokens,cost}`。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.pi_runtime import PiSession  # noqa: E402


class _Fake:
    role = "lead"

    def __init__(self) -> None:
        self.got = None

    async def _emit_safe(self, kind, payload):  # noqa: ANN001
        self.got = (kind, payload)


def _run(msg, typ="message_end"):
    fake = _Fake()
    asyncio.run(PiSession._note_usage(fake, msg, typ))
    return fake.got


def test_usage_recorded_once():
    got = _run({
        "role": "assistant",
        "usage": {
            "input": 1000, "output": 200, "cacheRead": 800, "cacheWrite": 0,
            "totalTokens": 1200,
            "cost": {"input": 0.00014, "output": 0.000056},
        },
    })
    assert got is not None and got[0] == "usage"
    p = got[1]
    assert p["input"] == 1000
    assert p["output"] == 200
    assert p["cache_read"] == 800
    assert p["total"] == 1200
    assert p["cost_usd"] > 0
    assert p["role"] == "lead"


def test_usage_ignores_non_message_end_and_empty():
    assert _run({"role": "assistant", "usage": {"input": 5}}, typ="turn_end") is None
    assert _run({"role": "user", "usage": {"input": 5}}) is None
    assert _run({"role": "assistant", "usage": {"input": 0, "output": 0}}) is None
    assert _run({"role": "assistant"}) is None
    assert _run({}) is None


def test_usage_total_fallback():
    got = _run({"role": "assistant", "usage": {"input": 7, "output": 3}})
    assert got[1]["total"] == 10  # 没给 totalTokens 时用 input+output
