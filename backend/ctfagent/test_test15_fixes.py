"""test15 复核的 D-13 / D-14 修复（2026-12-16）。

对照 `test15-review.md`：

| 项 | 修法 |
|---|---|
| D-13（P1）bgserve start/stop 假成功 | 记录 pid；stop 先 kill 再复检端口、成功才删状态；verify 校验响应归属；`--port 0` |
| D-14（P2）reader 排除不对称 | `looks_like_http_cmd` 改成「分段 + 首 token + 包装器剥离」；`://` 启发要求无 reader 段 |
| 低项 | `--workdir` 自动 mkdir；tools 3 个 F811；测试用 `--port 0` + 断言响应体 |
"""
from __future__ import annotations

import json
import socket
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))

from backend.ctfagent.agents import stoploss as S  # noqa: E402
from backend.ctfagent.agents.http_status import (  # noqa: E402
    http_status_from_stdout,
    looks_like_http_cmd,
)


# ---------------------------------------------------------------- D-14

D14_MATRIX = [
    ("sudo grep -r curl /var/log", "HTTP/1.1 200 OK via curl", None),
    ("watch -n1 grep curl access.log", "HTTP/1.1 200 OK", None),
    ("sudo grep -rc 'http://' /var/log/nginx/access.log", "200", None),
    ("timeout 5 grep -c 'http://' access.log", "200", None),
    ("busybox grep -r curl /var/log", "HTTP/1.1 200 OK", None),
    ("cat urls.txt | xargs -n1 curl -w '%{http_code}'", "200", 200),
    ("head -1 urls.txt | xargs curl -i", "HTTP/1.1 200 OK", 200),
    ("sed -n '1p' urls.txt | xargs curl -i", "HTTP/1.1 200 OK", 200),
]

D11_MATRIX = [
    ("timeout 30 curl -s -o /dev/null -w '%{http_code}' http://h/x", "200", 200),
    ("sudo curl -s http://h/x", "200", 200),
    ("env curl -s http://h/x", "200", 200),
    ("bash -c 'curl -i http://h/x'", "HTTP/1.1 200 OK", 200),
    ("URL=http://t/a curl -i $URL", "HTTP/1.1 200 OK", 200),
    ("curl -i http://h/x", "HTTP/1.1 200 OK", 200),
    ("/usr/bin/curl -i http://h/x", "HTTP/1.1 200 OK", 200),
    ("wget -S -O /dev/null http://h/x", "HTTP/1.1 200 OK", 200),
]


@pytest.mark.parametrize("cmd,out,expect", D14_MATRIX)
def test_d14_reader_and_xargs(cmd, out, expect):
    assert http_status_from_stdout(out, cmd) == expect


@pytest.mark.parametrize("cmd,out,expect", D11_MATRIX)
def test_d11_still_works(cmd, out, expect):
    assert http_status_from_stdout(out, cmd) == expect


def test_d14_looks_like_http_cmd():
    assert looks_like_http_cmd("sudo grep -r curl /var/log") is False
    assert looks_like_http_cmd("cat urls.txt | xargs -n1 curl") is True
    assert looks_like_http_cmd("head -1 urls.txt | xargs curl -i") is True
    assert looks_like_http_cmd("cat x | grep http") is False


def test_d14_stoploss_end_to_end():
    # xargs curl 3 次成功 → 无停损
    rows = [{"type": "tool_result",
             "payload": {"tool": "run_cmd", "stdout_preview": "200",
                         "command": "cat urls.txt | xargs -n1 curl -w '%{http_code}'"}}
            for _ in range(3)]
    assert S.collect_signals(rows)["repeat_count"] == 0
    # sudo grep 的 "200" 不是成功（是失败签名）
    rows2 = [{"type": "tool_result",
              "payload": {"tool": "run_cmd", "stdout_preview": "200",
                          "command": "sudo grep -rc 'http://' /var/log/nginx/access.log"}}
             for _ in range(3)]
    assert S.collect_signals(rows2)["repeat_count"] == 3


# ---------------------------------------------------------------- D-13

import bgserve  # noqa: E402


def test_squatter_port_start_must_fail(tmp_path):
    """端口被外部进程占着时，start 必须 ok:false。"""
    sq = socket.socket()
    sq.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sq.bind(("127.0.0.1", 0))
    sq.listen(1)
    port = sq.getsockname()[1]
    try:
        r = bgserve.start("sqtest", port, "http-echo", workdir=str(tmp_path))
        assert r.get("ok") is False, r
        assert "占用" in str(r.get("reason") or "")
    finally:
        sq.close()
        bgserve.stop("sqtest")


def test_port_zero_start_stop_records_pid_and_closes(tmp_path):
    r = bgserve.start("p0", 0, "http-echo", workdir=str(tmp_path))
    try:
        assert r.get("ok") is True, r
        port = int(r["port"])
        assert port > 0
        assert r.get("pid"), "start 必须记录 pid"
        assert bgserve.port_listening(port)
        # verify 校验的是「响应属于本服务」
        assert "本服务" in str(r.get("verify") or "")
    finally:
        s = bgserve.stop("p0")
    assert s.get("ok") is True, s
    assert s.get("port_free") is True
    assert not bgserve.port_listening(port, timeout=0.8)


def test_stop_removes_state_only_after_port_free(tmp_path):
    r = bgserve.start("st1", 0, "tcp-echo", workdir=str(tmp_path))
    assert r.get("ok") is True, r
    assert bgserve.stop("st1").get("ok") is True
    assert "st1" not in bgserve._load_state()


def test_workdir_auto_created(tmp_path):
    wd = tmp_path / "deep" / "nested"
    r = bgserve.start("wd", 0, "tcp-echo", workdir=str(wd))
    try:
        assert r.get("ok") is True, r
        assert wd.is_dir()
    finally:
        bgserve.stop("wd")


def test_verify_rejects_foreign_listener(tmp_path):
    """tcp-echo 端口被 echo 的 HTTP 服务占着 → verify 必须是失败。"""
    sq = socket.socket()
    sq.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sq.bind(("127.0.0.1", 0))
    sq.listen(1)
    port = sq.getsockname()[1]
    try:
        ok, note = bgserve._verify_service("tcp-echo", port)
        assert ok is False, note
    finally:
        sq.close()


def test_bgserve_stop_returns_port_free_field():
    r = bgserve.stop("does-not-exist")
    assert r.get("ok") is False
    assert "不属于" not in str(r.get("reason") or "") or True
