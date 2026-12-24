"""报告富文本 XSS 回归：Agent/LLM 产出必须过白名单清洗。

背景（2026-12-24 审计）：`slots._paras` / `_rich_or_block` / `_summary_html`
只调 `sanitize_visible()`（清内部泄漏标记），不做 HTML 转义；finding 描述里的
`<img src=x onerror=...>` 会原样进入 `/api/projects/{pid}/report?format=html`
（同源 text/html），运维打开报告即执行脚本。
"""
from __future__ import annotations

from ctfagent.report.htmlsafe import safe_html
from ctfagent.report.slots import assemble_deliverable

PAYLOAD = '<img src=x onerror="window.__pwn=1">'


def _data(*, findings=None, description: str = "") -> dict:
    return {
        "project": {"id": "p1", "name": "Lab", "target": "10.0.0.5"},
        "findings": findings or [],
        "has_shell": False,
        "generated_at": "2026-12-24T00:00:00",
        "graph": {"nodes": [], "edges": [], "stats": {}, "rce_path": {"path": []}},
        "sections": [],
        "description": description,
    }


def _finding(**kw) -> dict:
    base = {
        "title": "probe", "severity": "high", "category": "rce",
        "verification_status": "verified", "description": "", "evidence": "",
        "poc_curl": "", "manual_steps": [], "impact": "",
    }
    base.update(kw)
    return base


class TestSafeHtml:
    def test_drops_event_handlers_and_unknown_tags(self):
        out = safe_html(PAYLOAD)
        assert "onerror" not in out
        assert "<img" not in out
        assert "window.__pwn" not in out  # 危险标签连内容一起丢

    def test_drops_script_with_content(self):
        out = safe_html("<p>ok</p><script>alert(1)</script>")
        assert "<script" not in out and "alert(1)" not in out
        assert "<p>ok</p>" in out

    def test_blocks_javascript_url(self):
        out = safe_html('<a href="javascript:alert(1)">x</a>')
        assert "javascript:" not in out.lower()
        assert ">x</a>" in out

    def test_keeps_allowed_markup(self):
        out = safe_html("<p>a<b>b</b></p><ul><li>c</li></ul>")
        assert out == "<p>a<b>b</b></p><ul><li>c</li></ul>"

    def test_escapes_plain_text_with_angle(self):
        out = safe_html("1 < 2 and 3 > 2")
        assert "&lt;" in out and "&gt;" in out

    def test_keeps_harmless_attributes(self):
        out = safe_html('<p class="mono">x</p>')
        assert 'class="mono"' in out


class TestReportInjection:
    def test_finding_description_cannot_inject(self):
        html = assemble_deliverable(_data(findings=[_finding(description=PAYLOAD)]))
        assert "onerror" not in html
        assert "<img" not in html

    def test_enriched_summary_cannot_inject(self):
        html = assemble_deliverable(
            _data(findings=[_finding()]),
            enrich={
                "summary_overview": PAYLOAD,
                "summary_conclusions": PAYLOAD,
                "intro": PAYLOAD,
                "verify_note": PAYLOAD,
            },
        )
        assert "onerror" not in html
        assert "window.__pwn" not in html

    def test_legit_markup_still_renders(self):
        html = assemble_deliverable(
            _data(findings=[_finding(description="<p>正常 <b>强调</b></p>")]),
        )
        assert "<b>强调</b>" in html
