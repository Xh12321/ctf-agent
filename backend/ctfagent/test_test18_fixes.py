"""test18 复核的 D-19 修复（2026-12-18）。

对照 `test18-review.md`：

| 项 | 修法 |
|---|---|
| D-19（P2）空连接被计成一次回连 | 模板里 `if not data/d: return`（探活不写 log）；`_is_hit_line` 兜底排除 `conn 0` / `conn bytes=0` |
"""
from __future__ import annotations

import socket
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))

import bgserve  # noqa: E402


@pytest.mark.parametrize("kind", ["tcp-echo", "ldap-ref"])
def test_empty_connect_is_not_a_hit(kind, tmp_path):
    """连上就断（探活）hits 必须保持 0。"""
    name = f"d19-{kind}"
    r = bgserve.start(name, 0, kind, workdir=str(tmp_path))
    try:
        assert r.get("ok") is True, r
        port = int(r["port"])
        s = socket.create_connection(("127.0.0.1", port), timeout=3)
        s.close()
        time.sleep(0.2)
        h = bgserve.hits(name)
        assert h["hits"] == 0, h
        _lp = Path(r["log"])
        log = _lp.read_text(encoding="utf-8", errors="replace") if _lp.exists() else ""
        assert "conn 0 " not in log
        assert "conn bytes=0 " not in log
    finally:
        bgserve.stop(name)


@pytest.mark.parametrize("kind", ["tcp-echo", "ldap-ref"])
def test_real_traffic_counts_after_empty_connect(kind, tmp_path):
    name = f"d19r-{kind}"
    r = bgserve.start(name, 0, kind, workdir=str(tmp_path))
    try:
        assert r.get("ok") is True, r
        port = int(r["port"])
        # 先探活（不该计）
        socket.create_connection(("127.0.0.1", port), timeout=3).close()
        # 再发真实数据（该计 1）
        s = socket.create_connection(("127.0.0.1", port), timeout=3)
        if kind == "tcp-echo":
            s.sendall(b"PAYLOAD")
            s.recv(32)
        else:
            s.sendall(bytes.fromhex("300c020101600702010304008000"))
            s.recv(64)
            s.sendall(bytes.fromhex("300c02010263070401610a0100"))
            s.recv(256)
        s.close()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and bgserve.hits(name)["hits"] != 1:
            time.sleep(0.05)
        assert bgserve.hits(name)["hits"] == 1, bgserve.hits(name)
    finally:
        bgserve.stop(name)


def test_verify_probe_does_not_log_after_fix(tmp_path):
    r = bgserve.start("d19v", 0, "tcp-echo", workdir=str(tmp_path))
    try:
        assert r.get("ok") is True
        assert bgserve.hits("d19v")["hits"] == 0
    finally:
        bgserve.stop("d19v")


def test_is_hit_line_empty_fallback():
    assert bgserve._is_hit_line("conn 0 b''") is False
    assert bgserve._is_hit_line("conn bytes=0 head=") is False
    assert bgserve._is_hit_line("conn 14 b'PAYLOAD'") is True
    assert bgserve._is_hit_line("listening 41667") is False


def test_http_echo_post_verify_not_logged(tmp_path):
    r = bgserve.start("d19h", 0, "http-echo", workdir=str(tmp_path))
    try:
        assert r.get("ok") is True
        port = int(r["port"])
        import urllib.request
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/__bgserve_verify__",
            data=b"x", headers={"X-Bgserve-Verify": "1"}, method="POST")
        urllib.request.urlopen(req, timeout=3).read()
        time.sleep(0.1)
        assert bgserve.hits("d19h")["hits"] == 0
    finally:
        bgserve.stop("d19h")
