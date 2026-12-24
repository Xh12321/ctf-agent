"""test11 复核的 D-9 与 OOB / fuser 加固（2026-12-16）。

对照 `test11-review.md`：

| 编号 | 缺陷 | 修法 |
|---|---|---|
| D-9 | `_SUCCESS_RE` 漏 HTTP/2 与 3xx；`run_cmd` payload 无 status → curl 成功被当失败 | 正则扩到 HTTP/[123] + [23]xx；run_cmd payload 补 status（从 curl 状态行解析） |
| — | OOB 清理竞态（报告称组内僵尸没人 reap） | `_group_live_members`（排除僵尸）+ waitpid(-pgid, WNOHANG) reap + 测试断言改为「无活进程」 |
| — | bgserve 两条 fuser 依赖用例漏 skip | 统一 `_need_fuser()` guard |
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import stoploss as S  # noqa: E402


def _rows(text, n=3, tool="run_cmd", **extra):
    return [{"type": "tool_result",
             "payload": {"tool": tool, "stdout_preview": text,
                         "command": "curl -i http://h/x", **extra}}
            for _ in range(n)]


# ---------------------------------------------------------------- D-9

def test_success_regex_covers_http2_and_3xx():
    for text in ("HTTP/2 200", "HTTP/2 200 OK", "HTTP/3 200",
                 "HTTP/1.1 200 OK", "HTTP/1.1 302 Found", "HTTP/1.1 301 Moved"):
        assert S._clear_success(text) is True, f"{text} 应判成功"
    for text in ("HTTP/1.1 404 Not Found", "HTTP/1.1 403 Forbidden",
                 "sqlmap: parameter is not injectable"):
        assert S._clear_success(text) is False, f"{text} 不应判成功"


def test_http2_repeats_do_not_trigger_stoploss():
    sig = S.collect_signals(_rows("HTTP/2 200 OK body"))
    assert sig["repeat_count"] == 0, sig
    assert S.stop_note(sig) == ""


def test_302_repeats_do_not_trigger_stoploss():
    sig = S.collect_signals(_rows("HTTP/1.1 302 Found\nlocation: /login"))
    assert sig["repeat_count"] == 0, sig


def test_unclassified_failures_still_count():
    assert S.collect_signals(_rows("sqlmap: not injectable"))["repeat_count"] == 3


def test_status_field_wins_for_run_cmd_payload():
    sig = S.collect_signals(_rows("some body", status=302))
    assert sig["repeat_count"] == 0, sig


def test_run_cmd_payload_has_status_from_stdout():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "_http_status_from_stdout" in src
    assert '"status": _http_status_from_stdout(res.stdout, command)' in src
    from backend.ctfagent.agents.tools import _http_status_from_stdout
    # D-10：解析绑定 HTTP 客户端命令
    assert _http_status_from_stdout("HTTP/2 200\ncontent-length: 5", "curl -i http://h/x") == 200
    assert _http_status_from_stdout("HTTP/1.1 302 Found", "curl -i http://h/x") == 302
    assert _http_status_from_stdout("plain output", "curl -i http://h/x") is None
    assert _http_status_from_stdout("200", "curl -w '%{http_code}' http://h/x") == 200
    assert _http_status_from_stdout("200", "grep -r 200 /var/log") is None


def test_clear_success_has_no_dead_exit_code_param():
    import inspect
    sig = inspect.signature(S._clear_success)
    assert "exit_code" not in sig.parameters, "D-9：exit_code 参数是死参数"


# ---------------------------------------------------------------- OOB 加固

def test_oob_group_live_helper_excludes_zombies():
    src = (REPO / "backend/ctfagent/oob.py").read_text(encoding="utf-8")
    assert "def _group_live_members" in src
    assert 'rest[0] not in ("Z", "X")' in src
    assert "os.waitpid(-pgid, os.WNOHANG)" in src


def test_oob_tests_assert_no_live_process():
    src = (REPO / "backend/ctfagent/test_relay_oob.py").read_text(encoding="utf-8")
    assert "_wait_no_live(pgid)" in src, "D-12：应改有界轮询等清理完成"
    assert "pytest.raises(ProcessLookupError)" not in src, "断言仍用 killpg(0)，僵尸会骗过它"


# ---------------------------------------------------------------- fuser skip

def test_bgserve_fuser_guard_covers_both_cases():
    src = (REPO / "backend/ctfagent/test_round8_bgserve.py").read_text(encoding="utf-8")
    assert "def _need_fuser" in src
    # D-13 起 stop 改按 pid kill，不再依赖 fuser；只有 selftest 内部用 fuser。
    assert "_need_fuser()" in src
