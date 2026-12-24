"""test14 复核的 D-11 / D-12 修复（2026-12-16）。

对照 `test14-review.md`：

| 项 | 修法 |
|---|---|
| D-11（P1）`timeout/sudo/env/bash -c/VAR= curl` 被闸挡在外 | `looks_like_http_cmd` 改 token 判据 + reader 反排除；补 `://` + 裸三位码启发 |
| D-12（P2）OOB 测试断言在重载下偶发 | `_wait_no_live` 有界轮询（≤2s，50ms） |
| D-12（P2）bgserve survival 偶发 | 等 listener 就绪的 5s 有界轮询（原固定 0.5s sleep） |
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

CURL_W = "curl -s -o /dev/null -w '%{http_code}' http://h/x"


def _rows(text, command, n=3):
    return [{"type": "tool_result",
             "payload": {"tool": "run_cmd", "stdout_preview": text,
                         "command": command}} for _ in range(n)]


# ---------------------------------------------------------------- D-11

def test_prefixed_curl_variants_are_http_cmds():
    for cmd in (
        "timeout 30 curl -s -o /dev/null -w '%{http_code}' http://h/x",
        "sudo curl -s http://h/x",
        "env curl -s http://h/x",
        "bash -c 'curl -i http://h/x'",
        "URL=http://t/a curl -i $URL",
        "curl -i http://h/x",
        "/usr/bin/curl -i http://h/x",
        "wget -S -O /dev/null http://h/x",
    ):
        assert looks_like_http_cmd(cmd) is True, cmd


def test_readers_are_definitely_not_http_cmds():
    for cmd in (
        "grep -r 'HTTP/1.1 200' /var/log",
        "grep curl notes.txt",
        "cat x | grep http",
        "tail -n 100 access.log",
        "journalctl -u web | grep 200",
    ):
        assert looks_like_http_cmd(cmd) is False, cmd


def test_prefixed_curl_bare_code_parses():
    cmd = "timeout 30 curl -s -o /dev/null -w '%{http_code}' http://h/x"
    assert http_status_from_stdout("200", cmd) == 200
    assert http_status_from_stdout("HTTP/1.1 200 OK", "bash -c 'curl -i http://h/x'") == 200
    assert http_status_from_stdout("HTTP/1.1 200 OK", "URL=http://t/a curl -i $URL") == 200


def test_non_curl_client_with_url_and_bare_code():
    cmd = 'python3 -c "import requests;print(requests.get(\'http://h/x\').status_code)"'
    assert http_status_from_stdout("200", cmd) == 200
    # 日志读取被 reader 排除
    assert http_status_from_stdout("200", "grep -r 200 /var/log") is None


def test_prefixed_curl_repeats_not_stop_note():
    cmd = "timeout 30 curl -s -o /dev/null -w '%{http_code}' http://h/x"
    sig = S.collect_signals(_rows("200", cmd))
    assert sig["repeat_count"] == 0, sig
    assert S.stop_note(sig) == ""


def test_timeout_curl_status_line_repeats_not_stop_note():
    sig = S.collect_signals(_rows("HTTP/1.1 200 OK", "bash -c 'curl -i http://h/x'"))
    assert sig["repeat_count"] == 0, sig


def test_grep_still_failure():
    assert S.collect_signals(_rows(
        'HTTP/1.1 200 OK', 'grep -r "HTTP/1.1 200" /var/log'))["repeat_count"] == 3


# ---------------------------------------------------------------- D-12 测试侧

def test_oob_test_polls_instead_of_one_shot():
    src = (REPO / "backend/ctfagent/test_relay_oob.py").read_text(encoding="utf-8")
    assert "def _wait_no_live" in src
    assert "_wait_no_live(pgid)" in src
    assert src.count("assert _group_live(pgid) == []") == 0, "还有一次性断言"


def test_bgserve_survival_waits_for_listener():
    src = (REPO / "backend/ctfagent/test_round8_bgserve.py").read_text(encoding="utf-8")
    seg = src[src.index("def test_service_survives_caller_kill"):][:1200]
    assert "while time.monotonic() < deadline and not bgserve.port_listening(port)" in seg
    assert "time.sleep(0.1)" in seg
