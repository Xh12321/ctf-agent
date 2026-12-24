"""test12 复核的 D-10 修复（2026-12-16）。

对照 `test12-review.md`：

| 项 | 修法 |
|---|---|
| 裸 `200` / `301`（`curl -w '%{http_code}'`）被当失败 | 命令是 HTTP 客户端且 stdout 整体是裸三位码时解析 |
| `100 Continue…200 OK` 取成 100 | 多条状态行取**最后一条** |
| `grep "HTTP/1.1 200"` 被当成功 | 状态解析 + 文本兜底都绑定 HTTP 客户端命令 |
| 报告更正：OOB 无僵尸泄漏 | 无代码改动（上一轮已加固） |
| `test_service_survives_caller_kill` 环境 skip | 新增 `_need_port_stack()` |
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import stoploss as S  # noqa: E402
from backend.ctfagent.agents.http_status import (  # noqa: E402
    http_status_from_stdout,
    looks_like_http_cmd,
)


def _rows(text, command, n=3):
    return [{"type": "tool_result",
             "payload": {"tool": "run_cmd", "stdout_preview": text,
                         "command": command}} for _ in range(n)]


CURL_W = "curl -s -o /dev/null -w '%{http_code}' http://h/x"


# ---------------------------------------------------------------- 状态解析

def test_bare_status_code_for_curl():
    assert http_status_from_stdout("200", CURL_W) == 200
    assert http_status_from_stdout("301", CURL_W) == 301


def test_last_status_line_wins():
    out = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK"
    assert http_status_from_stdout(out, "curl -i http://h/x") == 200


def test_status_requires_http_client_command():
    assert http_status_from_stdout("200", "grep -r 200 /var/log") is None
    assert http_status_from_stdout('HTTP/1.1 200 OK', 'grep -r "HTTP/1.1 200" /var/log') is None
    assert looks_like_http_cmd("curl -s http://h/x") is True
    assert looks_like_http_cmd("sqlmap -u http://h/x") is False
    # 绝对路径 / 复合命令
    assert looks_like_http_cmd("/usr/bin/curl -s http://h/x") is True
    assert looks_like_http_cmd("cd /ws && curl -s http://h/x") is True


def test_status_passes_command_through_payload():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert '_http_status_from_stdout(res.stdout, command)' in src


# ---------------------------------------------------------------- 停损端到端

def test_curl_http_code_repeats_are_not_failure_signature():
    sig = S.collect_signals(_rows("200", CURL_W))
    assert sig["repeat_count"] == 0, sig
    assert S.stop_note(sig) == ""


def test_continue_chain_is_success():
    sig = S.collect_signals(_rows(
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK", "curl -i http://h/x"))
    assert sig["repeat_count"] == 0, sig


def test_grep_log_line_is_not_success():
    sig = S.collect_signals(_rows('HTTP/1.1 200 OK', 'grep -r "HTTP/1.1 200" /var/log'))
    assert sig["repeat_count"] == 3, sig


def test_sqlmap_still_counts():
    sig = S.collect_signals(_rows("sqlmap: not injectable", "sqlmap -u http://h/x"))
    assert sig["repeat_count"] == 3, sig


def test_clear_success_text_fallback_flag():
    assert S._clear_success("HTTP/1.1 200 OK") is True
    assert S._clear_success("HTTP/1.1 200 OK", text_fallback=False) is False


# ---------------------------------------------------------------- bgserve port skip

def test_bgserve_has_port_stack_guard():
    src = (REPO / "backend/ctfagent/test_round8_bgserve.py").read_text(encoding="utf-8")
    assert "def _need_port_stack" in src
    assert "_need_port_stack()" in src
