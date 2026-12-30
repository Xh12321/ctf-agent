"""令牌已通却靠猜路径判死：提示"去读服务自己的路由清单"（engine/token_enum.py）。

依据（T-Vuls 12-30）：诊断转发题 3.4 分钟拿到 core 凭据、3.5 分钟 `X-Core-Token` 打通
`/healthz` 200，随后只试了 5 个猜出来的路径全 404 就把这一面收掉，第二旗丢在"再枚举一层"。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import token_enum as te  # noqa: E402

TOKENED = "curl -s -H 'X-Core-Token: abc123' http://t:8080/healthz"


@pytest.fixture(autouse=True)
def _clean():
    te.reset()
    yield
    te.reset()


def _guessing(host="t", n=3, pid="p1"):
    out = ""
    for i in range(n):
        out = te.observe(pid, host=host, status=404,
                         command=f"curl -s -H 'X-Core-Token: abc123' http://{host}:8080/nope{i}")
    return out


def test_fires_after_three_guesses_once_token_works():
    assert te.observe("p1", host="t", status=200, command=TOKENED) == ""
    assert _guessing(n=2) == ""
    note = _guessing(n=1)
    assert "令牌已通" in note and "3 发路径全是 404" in note
    assert "/openapi.json" in note and "proxy_pass" in note
    assert "不构成" in note                      # 那句"别给这层判死"
    # 每项目只提示一次
    assert _guessing(n=5) == ""


def test_silent_without_a_working_token():
    assert _guessing(n=10) == ""                  # 从没带凭据成功过，不是这条的事


def test_token_that_did_not_work_is_not_authed():
    te.observe("p1", host="t", status=401, command=TOKENED)   # 凭证被拒
    assert _guessing(n=5) == ""


def test_reading_the_docs_suppresses_the_nudge():
    te.observe("p1", host="t", status=200, command=TOKENED)
    te.observe("p1", host="t", status=404, command="curl http://t:8080/openapi.json")
    assert _guessing(n=5) == ""
    assert "t" in te.stats()["p1"]["docs"]


def test_hosts_are_counted_separately():
    te.observe("p1", host="a", status=200, command=TOKENED)
    assert te.observe("p1", host="b", status=404, command="curl http://b:8080/nope") == ""
    assert te.observe("p1", host="b", status=404, command="curl http://b:8080/nope2") == ""
    assert te.observe("p1", host="b", status=404, command="curl http://b:8080/nope3") == ""


def test_two_hundred_does_not_reset_the_misses():
    """令牌通了以后偶尔一个 200（比如打到别的已知端点）不该把账抹掉 ——
    这里数的是"猜路径的 404"，不是"连击"。"""
    te.observe("p1", host="t", status=200, command=TOKENED)
    te.observe("p1", host="t", status=404, command="curl http://t/nope1")
    te.observe("p1", host="t", status=200, command=TOKENED)
    te.observe("p1", host="t", status=404, command="curl http://t/nope2")
    assert te.observe("p1", host="t", status=404, command="curl http://t/nope3")


def test_carries_token_forms():
    for blob in (
        "curl -H 'Authorization: Bearer eyJhbGciOi' http://t/x",
        "curl -H 'X-Core-Token: abc' http://t/x",
        "curl -H 'X-Api-Key: abc' http://t/x",
        "http GET http://t/x?token=abc",
        "curl -b 'JSESSIONID=abc' http://t/x",
    ):
        assert te.carries_token(blob), blob
    for blob in ("curl http://t/x", "curl -H 'Accept: json' http://t/healthz", ""):
        assert not te.carries_token(blob), blob


def test_is_doc_source_forms():
    for blob in ("curl http://t/openapi.json", "http GET http://t/swagger",
                 "curl http://t/v2/api-docs", "http GET http://t/docs",
                 "curl http://t/routes", "curl http://t/robots.txt",
                 "curl http://t/actuator/env"):
        assert te.is_doc_source(blob), blob
    for blob in ("curl http://t/api/flag", "curl http://t/nope", "http GET http://t/"):
        assert not te.is_doc_source(blob), blob


def test_not_found_from_text_when_status_missing():
    assert te.is_not_found(0, 'HTTP 404 Not Found\n{"error":"not found"}')
    assert te.is_not_found(404)
    assert not te.is_not_found(200, "ok")
    assert not te.is_not_found(500, "internal error")


def test_stats_shape():
    assert te.stats() == {}
    te.observe("p1", host="t", status=200, command=TOKENED)
    _guessing(n=3)
    st = te.stats()["p1"]
    assert st["authed"] == ["t"] and st["nudged"] == ["t"] and st["miss"]["t"] == 3
    te.reset()
    assert te.stats() == {}


def test_wired_into_three_tool_paths():
    """接线锚定：run_cmd / http_request / interactive_session 三条路径各挂一次。

    第三条（2026-12-24 补）：会话里 `curl -H 'X-*-Token: …'` 也要算"带凭据"。
    """
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert src.count('_tool_hint(ctx, "token-enum", _te_note)') == 2
    assert src.count("from ..engine import token_enum as _te") == 3
    assert src.count('_tool_hint(ctx, "token-enum", note)') == 1
