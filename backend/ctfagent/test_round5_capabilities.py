"""2026-11-10 第五轮：错误驱动 schema 还原 + WAF 分层归因 的回归测试。

## 这两个能力解决什么

**schemawalk**（NexusPoint ToolShell 类）：
参考解的关键动作是「按服务端报错逐字段补齐 Web Part JSON」
（解压失败 → 缺 CompressedWebPart → 缺字段 X → 类型不对）。
实战里 agent 卡在这一步，因为手工一次改多个字段无法归因。
本工具每轮只动一个位置，用「报错是否前进」决定保留还是回退。

**wafstage**（SENTINEL / NEXUS-7 类）：
最容易走错的是把「200 但结果没变」当成"还要再换编码"，
继续试第 5、6 种编码 —— 而真正该做的是换解析器层（libpq 多字节前导字节）。
本工具把「被拦 / 放行无效 / 被删 / 打通 / oracle」分开归因。
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TOOLS = REPO / "tools" / "webprobe"


def _run(script: str, *args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(TOOLS / script), *args],
        capture_output=True, text=True, timeout=timeout,
    )


class TestSchemawalk:
    def test_selftest_passes(self):
        r = _run("schemawalk.py", "climb", "--url", "x", "--selftest")
        assert r.returncode == 0, r.stdout + r.stderr
        assert "全部通过" in r.stdout

    def test_error_extraction_from_json(self):
        sys.path.insert(0, str(TOOLS))
        import importlib

        m = importlib.import_module("schemawalk")
        body = '{"ok":false,"error":"Malformed web part: missing CompressedWebPart"}'
        assert "missing CompressedWebPart" in m.extract_error_text(body)

    def test_error_extraction_from_html(self):
        sys.path.insert(0, str(TOOLS))
        import importlib

        m = importlib.import_module("schemawalk")
        html = "<html><body><p>Web part payload failed to decompress.</p></body></html>"
        assert "failed to decompress" in m.extract_error_text(html)

    def test_non_schema_errors_are_excluded(self):
        """401/403/429 不是结构错误，不应触发爬结构。"""
        sys.path.insert(0, str(TOOLS))
        import importlib

        m = importlib.import_module("schemawalk")
        for text in ("403 Forbidden", "Unauthorized", "Too Many Requests rate limit"):
            assert m.looks_like_schema_error(text) is False, text

    def test_signature_ignores_concrete_values(self):
        """签名必须忽略具体值，否则每轮都被判成「前进」。"""
        sys.path.insert(0, str(TOOLS))
        import importlib

        m = importlib.import_module("schemawalk")
        a = m.error_signature("field 'TypeName' must be string, got 123")
        b = m.error_signature("field 'Source' must be string, got 456")
        assert a == b

    def test_progress_verdicts(self):
        sys.path.insert(0, str(TOOLS))
        import importlib

        m = importlib.import_module("schemawalk")
        assert m.classify_progress("", "x") == "FORWARD"
        assert m.classify_progress("abc", "abc") == "STUCK"
        assert m.classify_progress("abc", "abcd") == "FORWARD"
        assert m.classify_progress("abcd", "ab") == "BACKWARD"

    def test_wrapper_variants_include_webpart(self):
        """必须会爬外层封装 —— 只递裸 JSON 会永远停在「解压失败」。"""
        sys.path.insert(0, str(TOOLS))
        import importlib

        m = importlib.import_module("schemawalk")
        names = [n for n, _ in m._wrap_variants("abc")]
        assert "bare" in names
        assert any("WebPart" in n for n in names)
        wrapped = dict(m._wrap_variants("abc"))["WebPart"]
        assert "<CompressedWebPart>abc</CompressedWebPart>" in wrapped


class TestWafstage:
    def test_selftest_passes(self):
        r = _run("wafstage.py", "--selftest")
        assert r.returncode == 0, r.stdout + r.stderr
        assert "全部通过" in r.stdout

    def test_blocked_vs_inert_are_distinguished(self):
        """核心判据：被拦 ≠ 放行无效。这两者下一步完全不同。"""
        sys.path.insert(0, str(TOOLS))
        import importlib

        m = importlib.import_module("wafstage")
        base = '{"results":[{"id":1,"title":"hello"}]}'
        blen, bfp = m._fingerprint(base)

        assert m.classify(403, "Forbidden", blen, bfp) == m.STAGE_EDGE
        assert m.classify(200, base, blen, bfp) == m.STAGE_INERT
        assert m.classify(200, "", blen, bfp) == m.STAGE_DELETED
        assert m.classify(500, "syntax error", blen, bfp) == m.STAGE_ERROR

    def test_effective_detected(self):
        sys.path.insert(0, str(TOOLS))
        import importlib

        m = importlib.import_module("wafstage")
        base = '{"results":[{"id":1,"title":"hello"}]}'
        blen, bfp = m._fingerprint(base)
        changed = '{"results":[{"id":1,"title":"SECRET"},{"id":2,"title":"all"}]}'
        assert m.classify(200, changed, blen, bfp) == m.STAGE_EFFECT

    def test_encoding_variants_cover_double_encoding(self):
        """双重编码是绕「边缘解一次、应用再解一次」的关键通道。"""
        sys.path.insert(0, str(TOOLS))
        import importlib

        m = importlib.import_module("wafstage")
        encs = dict(m.encode_variants("' OR 1=1--"))
        assert "url2" in encs and "%25" in encs["url2"]
        assert "pct25" in encs and encs["pct25"].startswith("%25")

    def test_advice_points_to_parser_layer(self):
        """出现 INERT 时，建议必须是「换解析器层」而不是继续换编码。"""
        sys.path.insert(0, str(TOOLS))
        import importlib

        m = importlib.import_module("wafstage")
        s = m._summarize([{"verdict": m.STAGE_INERT}])
        assert any("解析器层" in a for a in s["advice"])


class TestRoutesRegistered:
    def test_both_tools_in_capability_index(self):
        sys.path.insert(0, str(REPO / "backend"))
        from ctfagent.agents.capability_index import capability_index, live_routes

        idx = capability_index()
        for tool in ("tools/webprobe/schemawalk.py", "tools/webprobe/wafstage.py"):
            assert tool in idx, f"{tool} 没进能力索引"

    def test_routes_files_exist(self):
        sys.path.insert(0, str(REPO / "backend"))
        from ctfagent.agents.capability_index import live_routes

        for _s, rel, _c, _w in live_routes(str(REPO)):
            assert (REPO / rel).is_file(), rel

    def test_workers_see_new_tools(self):
        """工人提示词里也必须能看到这两个新工具。"""
        sys.path.insert(0, str(REPO / "backend"))
        from ctfagent.agents.prompts import build_subagents

        joined = "\n".join((c.get("prompt") or "")
                           for c in build_subagents("flag").values())
        assert "schemawalk.py" in joined
        assert "wafstage.py" in joined
