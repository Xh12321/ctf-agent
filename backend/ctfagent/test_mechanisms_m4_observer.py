"""M4 观察者（模型版，2026-12-11 机制移植）。

## 依据

BreachWeave 的 `Manager / Solver / **Observer**`：Observer 不替 Solver 解题，
只读最近几轮执行轨迹，发现低效/偏移就轻量纠偏。它列的问题清单
（执行路径偏移 / 状态混杂 / 过早结束 / 上下文变重）逐条命中我们的症状。

我们原有两层都不覆盖它：
- `antispin`/`stoploss` 是**规则层**（命令重复、同类失败）；
- `supervisor` 是**会诊**（下一步打哪，360s 超时、要抢 pi 槽）。

## 本文件锁死

1. **规则先筛**：`should_observe()` 只看「轨迹够长 + 有打转苗头」，
   不成立就完全跳过 —— 观察者的成本必须小于它省下的时间；
2. **默认只警告不打断**：连续命中 `observer_interrupt_after` 次才在文本里提示
   "下次会被打断"，代码里不做任何 interrupt；
3. **只读**：`tools=False`，不碰图、不写 finding，只产出一句话；
4. **绝不阻塞**：超时/解析失败/模型不可用都返回 None（fail-open）；
5. 注入进 lead 与 worker 两条指令链。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import observer as O  # noqa: E402


# ---------------------------------------------------------------- 规则前置闸

def _trace(n=6, text="HTTP/1.1 403 Forbidden", tool="http_request", url="http://h/a"):
    return [{"tool": tool, "text": text, "url": url} for _ in range(n)]


def test_short_trace_is_not_observed():
    assert O.should_observe(_trace(2)) is False
    assert O.should_observe([]) is False
    assert O.should_observe(None) is False


def test_no_signal_trace_is_not_observed():
    """六条正常输出（没有失败词、没有重复签名）→ 不请模型。"""
    rows = [{"tool": "http_request", "text": f"200 OK page {i}", "url": f"http://h/p{i}"}
            for i in range(8)]
    assert O.should_observe(rows) is False


def test_repeated_failures_trigger_observation():
    assert O.should_observe(_trace(8)) is True


def test_repeated_failing_signature_triggers_observation():
    """同一签名的**失败**重复 → 请观察者。"""
    rows = [{"tool": "http_request", "text": "HTTP/1.1 403 Forbidden", "url": "http://h/same"}
            for _ in range(6)]
    assert O.should_observe(rows) is True


def test_repeated_success_signature_does_not_trigger_observation():
    """D-2（2026-12-16 审计）：同一路径反复成功 = 健康行为，不该请观察者。

    原来 by_sig 不分成功/失败，目录枚举/登录成功后复用同一 URL 都会被误请，
    每回合多一次 ≤20s 的模型调用。
    """
    rows = [{"tool": "http_request", "text": "200 OK welcome", "url": "http://h/same"}
            for _ in range(8)]
    assert O.should_observe(rows) is False


# ---------------------------------------------------------------- 输出解析

def test_parse_plain_json():
    r = O.parse_reply('{"verdict":"loop","advice":"换入口，别只改参数"}')
    assert r == {"verdict": "loop", "advice": "换入口，别只改参数"}


def test_parse_fenced_and_chatty_reply():
    r = O.parse_reply('好的，我的判断是：\n```json\n{"verdict":"drift","advice":"回去打入口"}\n```')
    assert r["verdict"] == "drift" and "入口" in r["advice"]


def test_parse_garbage_returns_none():
    assert O.parse_reply("") is None
    assert O.parse_reply("我觉得还行") is None
    assert O.parse_reply("{not json}") is None


def test_parse_unknown_verdict_treated_as_ok():
    r = O.parse_reply('{"verdict":"weird","advice":"x"}')
    assert r == {"verdict": "ok", "advice": ""}


def test_ok_verdict_drops_advice():
    r = O.parse_reply('{"verdict":"ok","advice":"继续"}')
    assert r["advice"] == "", "ok 不该带建议（省 token，也别干扰主线）"


def test_parse_caps_advice_length():
    long = "字" * 500
    r = O.parse_reply('{"verdict":"loop","advice":"%s"}' % long)
    assert len(r["advice"]) <= 120


# ---------------------------------------------------------------- 渲染

def test_format_note_empty_cases():
    assert O.format_note(None) == ""
    assert O.format_note({"verdict": "ok", "advice": "x"}) == ""
    assert O.format_note({"verdict": "loop", "advice": ""}) == ""


def test_format_note_labels_verdicts():
    assert "原地打转" in O.format_note({"verdict": "loop", "advice": "换入口"})
    assert "方向偏移" in O.format_note({"verdict": "drift", "advice": "回入口"})
    assert "无新信息" in O.format_note({"verdict": "stuck", "advice": "换协议"})


def test_format_note_warns_after_repeated_hits():
    note = O.format_note({"verdict": "loop", "advice": "换入口"}, hits=2, interrupt_after=2)
    assert "打断" in note, "连续命中要给升级提示"
    first = O.format_note({"verdict": "loop", "advice": "换入口"}, hits=1, interrupt_after=2)
    assert "打断" not in first, "第一次只警告"


# ---------------------------------------------------------------- prompt 与 fail-open

def test_prompt_includes_context_and_lines():
    p = O.build_prompt(_trace(3), context_line="10.0.0.5 第 2 遍 第 3 回合")
    assert "第 2 遍" in p and "最近工具调用" in p
    assert p.count("\n1. ") >= 1


def test_prompt_caps_trace_lines():
    p = O.build_prompt(_trace(30), limit=5)
    assert p.count("[http_request]") == 5, "轨迹没截断，输入会爆"


def test_observe_is_fail_open_on_model_error(monkeypatch):
    """模型挂了/超时 → 返回 None，绝不把异常抛进回合装配。"""
    import backend.ctfagent.agents.pi_runtime as pr
    async def boom(**_kw):
        raise RuntimeError("model down")
    monkeypatch.setattr(pr, "query_text", boom)
    assert asyncio.run(O.observe(_trace(6), project_id="p1")) is None


def test_observe_respects_disabled_flag(monkeypatch):
    from backend.ctfagent.config import settings
    monkeypatch.setattr(settings, "observer_enabled", False, raising=False)
    called = {"n": 0}
    import backend.ctfagent.agents.pi_runtime as pr
    async def spy(**_kw):
        called["n"] += 1
        return "{}"
    monkeypatch.setattr(pr, "query_text", spy)
    assert asyncio.run(O.observe(_trace(6))) is None
    assert called["n"] == 0, "关掉开关还在调模型"


# ---------------------------------------------------------------- 接线

def test_wired_into_both_chains_after_stoploss():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "should_observe" in src and "_observer_text" in src
    assert src.count('+ (("\\n" + _observer_text) if _observer_text else "")') == 2
    # 观察者在同族派卡之前（先纠偏，再给可用牌）
    i_obs = src.index('+ (("\\n" + _observer_text)')
    assert i_obs < src.index('+ (("\\n" + _kin_text)')
    # 不许有 interrupt 副作用
    seg = src[src.index("from ..agents.observer import"):][:2500]
    assert "interrupt(" not in seg, "观察者默认不许打断"


def test_agent_ctx_has_observer_hits_field():
    from backend.ctfagent.agents.context import AgentContext
    import dataclasses
    assert "observer_hits" in {f.name for f in dataclasses.fields(AgentContext)}
