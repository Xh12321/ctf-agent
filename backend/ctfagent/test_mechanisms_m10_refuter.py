"""M10 反驳者（Refuter，2026-12-12）。

## 缺口

验收全靠 lead 自己判「这算不算拿下了」。实测三类典型假阳性：
① 把 403 当"打进去了"；② 把 CVE 指纹当利用成功（版本命中 ≠ 打通）；
③ 把一条回显当稳定 shell。

M5 管"同一路撞几次"，M4 管"整体跑偏"，都不管**单条结论的证据强度**。

## 本文件锁死

1. **只挑战、不裁决**：不删 finding、不改图（断言注入区无 DELETE/UPDATE findings）；
2. 一次只挑一条，同一 finding 只反驳一次（记项目 config `refuted_findings`）；
3. **fail-open**：模型失败返回 None，渲染空串；
4. `solid` 结论不产生任何文本（不给模型添噪声）；
5. 有开关与超时配置。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import refuter as R  # noqa: E402


CLAIM = {"id": "f2", "category": "rce", "title": "Tomcat RCE 落地 shell",
         "description": "版本命中 9.0.31", "evidence": "Server: Apache Tomcat/9.0.31"}


# ---------------------------------------------------------------- 选谁反驳

def test_pick_skips_low_value():
    rows = [{"id": "f1", "category": "info", "title": "枚举"},
            {"id": "f2", "category": "rce", "title": "RCE"}]
    assert R.pick_claim(rows)["id"] == "f2"


def test_pick_skips_already_refuted():
    rows = [{"id": "f2", "category": "rce", "title": "RCE"},
            {"id": "f3", "category": "admin_access", "title": "后台"}]
    assert R.pick_claim(rows, refuted={"f2": {"verdict": "weak"}})["id"] == "f3"


def test_pick_returns_none_when_nothing_left():
    assert R.pick_claim([{"id": "f2", "category": "rce"}], refuted={"f2": {}}) is None
    assert R.pick_claim([]) is None
    assert R.pick_claim(None) is None


# ---------------------------------------------------------------- 解析

def test_parse_plain_and_fenced():
    assert R.parse_reply('{"verdict":"weak","why":"只有指纹","need":"回显"}')["verdict"] == "weak"
    got = R.parse_reply('```json\n{"verdict":"wrong","why":"403 不是成功","need":"真回显"}\n```')
    assert got["verdict"] == "wrong" and "403" in got["why"]


def test_parse_garbage_and_unknown():
    assert R.parse_reply("") is None
    assert R.parse_reply("我觉得还行") is None
    assert R.parse_reply('{"verdict":"???"}')["verdict"] == "weak"


def test_parse_caps_fields():
    got = R.parse_reply('{"verdict":"weak","why":"%s","need":"%s"}' % ("字" * 300, "字" * 300))
    assert len(got["why"]) <= 120 and len(got["need"]) <= 80


# ---------------------------------------------------------------- 渲染

def test_solid_produces_no_noise():
    assert R.render_note({"verdict": "solid", "why": "证据闭合"}, CLAIM) == ""
    assert R.render_note(None, CLAIM) == ""


def test_weak_and_wrong_render_guidance():
    text = R.render_note({"verdict": "weak", "why": "只有版本号", "need": "id 的输出"}, CLAIM)
    assert "反驳者" in text and "证据不足" in text
    assert "只有版本号" in text and "id 的输出" in text
    assert "别把它当已拿下" in text
    wrong = R.render_note({"verdict": "wrong", "why": "403", "need": "回显"}, CLAIM)
    assert "结论存疑" in wrong


def test_render_caps_length():
    text = R.render_note({"verdict": "weak", "why": "z" * 500, "need": "y" * 500}, CLAIM)
    assert len(text) <= 360


def test_prompt_includes_evidence():
    p = R.build_prompt(CLAIM)
    assert "Tomcat/9.0.31" in p and "只判断证据是否支撑结论" in p


# ---------------------------------------------------------------- fail-open

def test_refute_fail_open(monkeypatch):
    import backend.ctfagent.agents.pi_runtime as pr

    async def boom(**_kw):
        raise RuntimeError("model down")
    monkeypatch.setattr(pr, "query_text", boom)
    assert asyncio.run(R.refute(CLAIM, project_id="p1")) is None


def test_refute_respects_switch(monkeypatch):
    from backend.ctfagent.config import settings
    monkeypatch.setattr(settings, "refuter_enabled", False, raising=False)
    called = {"n": 0}
    import backend.ctfagent.agents.pi_runtime as pr

    async def spy(**_kw):
        called["n"] += 1
        return "{}"
    monkeypatch.setattr(pr, "query_text", spy)
    assert asyncio.run(R.refute(CLAIM)) is None
    assert called["n"] == 0


# ---------------------------------------------------------------- 接线

def test_wired_and_read_only():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "agents.refuter" in src and "_refute_text" in src
    assert src.count('+ (("\\n" + _refute_text) if _refute_text else "")') == 2
    seg = src[src.index("M10 反驳者"):][:2600]
    assert "DELETE FROM findings" not in seg and "UPDATE findings" not in seg, \
        "反驳者不许改 finding（只挑战、不裁决）"
    assert "refuted_findings" in seg or "REFUTED_KEY" in seg, "没记已反驳状态（会重复花钱）"
