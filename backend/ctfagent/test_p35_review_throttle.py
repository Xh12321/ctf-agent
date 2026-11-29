"""P35-6 回归：复核进度广播去重与限流（2026-11-26）。

## 缺陷（三大试题集实测）

`finding_review` 事件 **8970 条**，涉及 109 题，**单条 finding 最多 218 次广播**；
而真正二次验证成功（`secondary_verified=1`）只有 30/173 = **17%**。

payload 样本显示绝大多数广播内容一模一样（`{"status":"running","titles":["等待模型回复"]}`），
等于每轮都在往 DB 和 WebSocket 里灌同样的行。

## 本文件锁死的行为

1. payload 与上次完全相同 → **不再发**；
2. payload 不同也要至少隔 0.5s（真实状态跳变最多延迟 0.5s，后台复核够用）；
3. 广播只能走 `_emit_review`，不许再有裸 `emit(..., "finding_review", ...)`。
"""
from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import backend.ctfagent.agents.session as S  # noqa: E402
from backend.ctfagent.agents.session import ProjectAgent  # noqa: E402

_P = {"status": "running", "count": 3, "ids": ["f1"], "role": "finding-review"}


def _agent(monkeypatch, sink: list) -> ProjectAgent:
    obj = object.__new__(ProjectAgent)   # 跳过 __init__：只测广播本身
    obj.project_id = "p_test"
    obj.ctx = SimpleNamespace(run_id="run_test")

    async def _fake_emit(pid, etype, payload, run_id=None, **_kw):
        sink.append((pid, etype, payload))

    monkeypatch.setattr(S, "emit", _fake_emit)
    return obj


def test_identical_payload_broadcast_once(monkeypatch):
    sink: list = []
    agent = _agent(monkeypatch, sink)

    async def main():
        for _ in range(200):
            await agent._emit_review(dict(_P))

    asyncio.run(main())
    assert len(sink) == 1, f"同一 payload 广播了 {len(sink)} 次"
    assert sink[0][1] == "finding_review"


def test_state_change_is_throttled_but_delivered(monkeypatch):
    sink: list = []
    agent = _agent(monkeypatch, sink)
    changed = dict(_P, count=0, status="done")

    async def main():
        await agent._emit_review(dict(_P))
        await agent._emit_review(dict(changed))   # 与上次不同，但 <0.5s
        first = len(sink)
        await asyncio.sleep(0.6)
        await agent._emit_review(dict(changed))   # 过了限流窗口
        return first

    first = asyncio.run(main())
    assert first == 1, "0.5s 内的状态变化被立刻发出了（限流没生效）"
    assert len(sink) == 2, f"限流窗口过后状态变化没发出来：{len(sink)}"


def test_deep_state_change_eventually_sent(monkeypatch):
    """重复的「等待模型回复」被折叠，但最终 done 一定会到。"""
    sink: list = []
    agent = _agent(monkeypatch, sink)

    async def main():
        for _ in range(20):
            await agent._emit_review(dict(_P))
        await asyncio.sleep(0.6)
        await agent._emit_review(dict(_P, status="done", count=0))
        await asyncio.sleep(0.6)
        await agent._emit_review(dict(_P, status="done", count=0))

    asyncio.run(main())
    assert len(sink) == 2, [s[2] for s in sink]
    assert sink[-1][2]["status"] == "done"


def test_no_raw_finding_review_emit_left():
    src = (REPO / "backend/ctfagent/agents/session.py").read_text(encoding="utf-8")
    raw = 'await emit(self.project_id, "finding_review"'
    # 只允许 _emit_review 内部那一处
    assert src.count(raw) == 1, f"还有 {src.count(raw)} 处裸广播绕过了去重"
    assert src.count("self._emit_review(") >= 4, "调用点没全部切到 _emit_review"


def test_emit_review_keeps_signature_and_timestamp(monkeypatch):
    sink: list = []
    agent = _agent(monkeypatch, sink)

    async def main():
        await agent._emit_review(dict(_P))
        return agent._review_sig

    sig = asyncio.run(main())
    assert isinstance(sig, tuple) and len(sig) == 2
    assert isinstance(sig[0], str) and sig[0]
    assert abs(time.monotonic() - sig[1]) < 5.0
