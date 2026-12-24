"""test16 复核的 D-15 / D-16 修复（2026-12-16）。

对照 `test16-review.md`：

| 项 | 修法 |
|---|---|
| D-15（P2）`docker exec` / `kubectl exec` / `ssh host '…'` 判成 non-client | 包装器加位置参数元数（子命令+容器名）、`--` 分隔、引号子命令递归 |
| D-16（P1）verify 请求写进 OOB 证据日志 | 三种模板跳过 verify 探针的日志；新增 `bgserve hits` 只数真实回连 |
| 低项 | `prune` 空项目名按 6h 兜底；测试补 D-15/D-16 回归与 state 断言 |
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

import bgserve  # noqa: E402


# ---------------------------------------------------------------- D-15

D15_MATRIX = [
    ("docker exec app curl -i http://t", "HTTP/1.1 200 OK", 200),
    ("kubectl exec pod -- curl -i http://t", "HTTP/1.1 200 OK", 200),
    ("ssh host 'curl -i http://t'", "HTTP/1.1 200 OK", 200),
]


@pytest.mark.parametrize("cmd,out,expect", D15_MATRIX)
def test_d15_container_remote_curl(cmd, out, expect):
    assert http_status_from_stdout(out, cmd) == expect


def test_d15_more_container_forms():
    for cmd in (
        "docker exec -it app curl -i http://t",
        "podman exec app curl -i http://t",
        "kubectl exec -n ns pod -- curl -i http://t",
        "ssh -p 2222 host curl -i http://t",
        "ssh -i key user@host 'curl -i http://t'",
        "su -c 'curl -i http://t'",
        "doas curl -i http://t",
        "watch -n 1 curl -i http://t",
    ):
        assert looks_like_http_cmd(cmd) is True, cmd


def test_d15_readers_still_excluded():
    for cmd in (
        "sudo grep -r curl /var/log",
        "watch -n1 grep curl access.log",
        "busybox grep -r curl /var/log",
        "kubectl logs pod | grep curl",
    ):
        assert looks_like_http_cmd(cmd) is False, cmd


def test_d15_repeat_curl_in_docker_is_success():
    rows = [{"type": "tool_result",
             "payload": {"tool": "run_cmd", "stdout_preview": "HTTP/1.1 200 OK",
                         "command": "docker exec app curl -i http://t"}}
            for _ in range(3)]
    assert S.collect_signals(rows)["repeat_count"] == 0


# ---------------------------------------------------------------- D-16

def _make_hit(kind, port):
    if kind == "http-echo":
        import urllib.request
        urllib.request.urlopen(f"http://127.0.0.1:{port}/real", timeout=3).read()
    elif kind == "tcp-echo":
        s = socket.create_connection(("127.0.0.1", port), timeout=3)
        s.sendall(b"real")
        s.recv(16)
        s.close()
    else:
        # D-17：真实 JNDI 流程 = 匿名 bind + searchRequest（不是伪造的 7 字节 bind）
        s = socket.create_connection(("127.0.0.1", port), timeout=3)
        s.sendall(bytes.fromhex("300c020101600702010304008000"))
        s.recv(64)
        s.sendall(bytes.fromhex("300c02010263070401610a0100"))
        s.recv(1024)
        s.close()


@pytest.mark.parametrize("kind", ["http-echo", "tcp-echo", "ldap-ref"])
def test_verify_probe_is_not_logged_as_hit(kind, tmp_path):
    name = f"v16-{kind}"
    r = bgserve.start(name, 0, kind, workdir=str(tmp_path))
    try:
        assert r.get("ok") is True, r
        port = int(r["port"])
        # start 之后：verify 已打过，hits 必须为 0
        assert bgserve.hits(name).get("hits") == 0, bgserve.hits(name)
        _lp = Path(r["log"])
        log_text = _lp.read_text(encoding="utf-8", errors="replace") if _lp.exists() else ""
        assert "__bgserve_verify__" not in log_text
        assert "bgserve-verify" not in log_text
        # 真打一次 → hits 变 1
        _make_hit(kind, port)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and bgserve.hits(name).get("hits") != 1:
            time.sleep(0.05)
        assert bgserve.hits(name).get("hits") == 1, bgserve.hits(name)
    finally:
        bgserve.stop(name)


def test_hits_cli_subcommand(tmp_path):
    r = bgserve.start("hcli", 0, "http-echo", workdir=str(tmp_path))
    try:
        assert r.get("ok") is True
        out = json.loads(json.dumps(bgserve.hits("hcli")))
        assert out.get("ok") is True and out.get("hits") == 0
    finally:
        bgserve.stop("hcli")


# ---------------------------------------------------------------- 低项

def test_prune_empty_project_falls_back_to_age(monkeypatch, tmp_path):
    """空项目名 + 未给 max_age → 按 6h 兜底，能清掉老服务。"""
    calls = []

    def fake_stop(nm):
        calls.append(nm)
        return {"ok": True}

    st = {"old": {"port": 0, "project": "", "started_at": time.time() - 7 * 3600},
          "new": {"port": 0, "project": "", "started_at": time.time()}}
    monkeypatch.setattr(bgserve, "_load_state", lambda: st)
    monkeypatch.setattr(bgserve, "stop", fake_stop)
    r = bgserve.prune(project="", max_age_sec=0)
    assert r["matched"] == ["old"], r
    assert calls == ["old"]


def test_stop_removes_state_key(tmp_path):
    r = bgserve.start("st16", 0, "tcp-echo", workdir=str(tmp_path))
    assert r.get("ok") is True
    assert "st16" in bgserve._load_state()
    assert bgserve.stop("st16").get("ok") is True
    assert "st16" not in bgserve._load_state()
