"""响应里出现图形码时，直接指路 `tools/captcha.py`（别手搓 PIL）。

出处（CourseCrack 第二轮开局）：图形码放在 JSON 的 base64 字段里返回，
模型从零手搓了十几次 run_cmd 才读出 5 个字符 —— 而仓库里早就有现成工具。
"""
from __future__ import annotations

import base64
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import captcha_hint as ch  # noqa: E402

PNG_B64 = ("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")


def test_data_uri_is_recognised():
    body = '{"code":200,"data":{"image":"data:image/png;base64,' + PNG_B64 + '"}}'
    assert ch.looks_like_captcha(body) is True


def test_bare_base64_png_is_recognised():
    body = '{"img":"' + PNG_B64 + '"}'
    assert ch.looks_like_captcha(body) is True


def test_image_content_type_is_recognised():
    assert ch.looks_like_captcha("....", {"Content-Type": "image/png"}) is True


def test_normal_json_and_html_are_not_flagged():
    assert ch.looks_like_captcha('{"code":200,"items":[1,2,3]}') is False
    assert ch.looks_like_captcha("<html><body>hello</body></html>") is False
    assert ch.looks_like_captcha("") is False
    assert ch.looks_like_captcha(None) is False


def test_short_base64_does_not_trigger():
    """短串（比如一个 hash）不该被当成图形码：要求至少 200 字符的 base64 负载。"""
    body = '{"thumb":"data:image/png;base64,' + base64.b64encode(b"x" * 8).decode() + '"}'
    assert ch.looks_like_captcha(body) is False


def test_hint_names_the_existing_tools():
    text = ch.note('{"image":"data:image/png;base64,' + PNG_B64 + '"}')
    assert "tools/captcha.py" in text
    assert "--learn" in text and "authloop.py" in text
    assert ch.note('{"ok":true}') == ""


def test_http_request_wires_the_hint():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    i = src.index("from ..engine import captcha_hint as _ch")
    assert "_ch.note(res.get(\"body\") or \"\"" in src[i:i + 300]
    # 仍然原样追加给模型，同时记一笔"回合中提示"（`_tool_hint` 原样返回文本）
    assert 'body = body + _tool_hint(ctx, "captcha-hint", _cap_note)' in src[i:i + 500]
