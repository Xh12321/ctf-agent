"""test10 复核的 D-7 / D-8 / OOB 清理（2026-12-16）。

对照 `test10-review.md`：

| 编号 | 缺陷 | 修法 |
|---|---|---|
| D-7 | D-1 的副作用：未分类失败的重复信号全丢（sqlmap not injectable / hydra 0 valid / gobuster 0 results） | by_sig 改成「不是明确成功就计」；observer 去掉 kinds 非空闸 |
| D-8 | 时钟幂等判据把 `... (UTC+8)` 结尾的结果误判成已贴过 | 改「最后一行整行匹配 ⏱ HH:MM(UTC+8)」 |
| — | OOB 清理竞态（killpg 后不等进程组消失） | SIGKILL 后有界轮询等进程组真正消失（≤1s） |
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import stoploss as S  # noqa: E402
from backend.ctfagent.agents import observer as O  # noqa: E402
from backend.ctfagent import clock as C  # noqa: E402


def _rows(text, n=12, tool="run_cmd"):
    return [{"type": "tool_result",
             "payload": {"tool": tool, "stdout_preview": text,
                         "command": "sqlmap -u http://h/x"}} for _ in range(n)]


# ---------------------------------------------------------------- D-7

def test_unclassified_failures_still_count_as_repeats():
    """D-7：未分类失败（sqlmap/hydra/gobuster 零结果）重复要能出停损提示。"""
    for text in ("sqlmap: parameter is not injectable",
                 "hydra: 0 valid passwords found",
                 "gobuster: Finished 0 results"):
        sig = S.collect_signals(_rows(text))
        assert sig["repeat_count"] >= 3, f"{text} -> {sig}"
        assert S.stop_note(sig) != "", f"{text} 不出停损提示"
        assert sig["kinds"] == {}


def test_clear_success_is_still_excluded():
    """D-1 的修复不能回退：200 OK 重复仍不计。

    D-10 起文本兜底要绑定 HTTP 客户端命令，这里用 curl 命令。
    """
    for text in ("HTTP/1.1 200 OK welcome",
                 "200 OK welcome"):
        rows = [{"type": "tool_result",
                 "payload": {"tool": "run_cmd", "stdout_preview": text,
                             "command": "curl -i http://h/x"}}
                for _ in range(12)]
        sig = S.collect_signals(rows)
        assert sig["repeat_count"] == 0, f"{text} -> {sig}"
        assert S.stop_note(sig) == ""


def test_http_2xx_status_payload_is_success():
    """http_request 事件带 status 字段：2xx 不算失败签名。"""
    rows = [{"type": "tool_result",
             "payload": {"tool": "http_request", "url": "http://h/a", "status": 200,
                         "body": "welcome admin panel"}} for _ in range(5)]
    sig = S.collect_signals(rows)
    assert sig["repeat_count"] == 0, sig


def test_http_4xx_payload_counts():
    rows = [{"type": "tool_result",
             "payload": {"tool": "http_request", "url": "http://h/a", "status": 403,
                         "body": "forbidden"}} for _ in range(5)]
    sig = S.collect_signals(rows)
    assert sig["repeat_count"] >= 3, sig


def test_observer_sees_unclassified_repeats_again():
    """D-7 提醒：observer 的 repeat 条件读同一个 repeat_count，改一处两边都恢复。"""
    rows = [{"tool": "run_cmd", "text": "sqlmap: parameter is not injectable",
             "command": "sqlmap -u x"} for _ in range(8)]
    assert O.should_observe(rows) is True


def test_observer_still_skips_healthy_repeats():
    rows = [{"tool": "http_request", "text": "200 OK", "url": "http://h/same"}
            for _ in range(8)]
    assert O.should_observe(rows) is False


# ---------------------------------------------------------------- D-8

def test_clock_not_skipped_when_text_ends_with_utc8_paren():
    """D-8：`... (UTC+8)` 结尾的普通文本不能被误判成"已贴过时钟"。"""
    for text in ("Wed Dec 16 10:48:00 CST 2026 (UTC+8)",
                 "scan done at 2026-12-16 10:48 (UTC+8)"):
        out = C.append_clock(text)
        assert out != text, f"没贴时钟：{text!r}"
        assert out.splitlines()[-1].strip().startswith("⏱ ")


def test_clock_is_still_idempotent():
    once = C.append_clock("hello")
    assert C.append_clock(once) == once


def test_clock_line_format():
    line = C.clock_line()
    assert line.startswith("⏱ ") and line.endswith("(UTC+8)")
    assert len(line) <= 20


# ---------------------------------------------------------------- OOB 清理

def test_oob_kill_waits_for_group_to_vanish():
    src = (REPO / "backend/ctfagent/oob.py").read_text(encoding="utf-8")
    seg = src[src.index("async def _kill_group"):][:2200]
    assert "os.killpg(pgid, 0)" in seg or "killpg(pgid, 0)" in seg
    assert "await asyncio.sleep(0.02)" in seg, "SIGKILL 后没轮询等进程组消失"
    assert "deadline" in seg
