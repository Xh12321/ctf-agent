"""test17 复核的 D-17 / D-18 修复（2026-12-16）。

对照 `test17-review.md`：

| 项 | 修法 |
|---|---|
| D-17（P1）ldap verify 把真实 JNDI 匿名 bind 吞掉 | verify 改用哨兵 `bgserve-verify`；真实 bind 照常记日志；searchRequest 也记一行 |
| D-18（P2）`ssh -o K=V` / `docker compose exec` / `su - user -c` | 环境变量只削前缀；容器多级子命令；su 的 `-`→user→`-c` |
| 低项 | `hits` 不把 search 行计为新回连；http POST verify 闸；`listening` 仅行首排除 |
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

from backend.ctfagent.agents.http_status import (  # noqa: E402
    http_status_from_stdout,
    looks_like_http_cmd,
)

import bgserve  # noqa: E402


# ---------------------------------------------------------------- D-18

D18_MATRIX = [
    ("ssh -o StrictHostKeyChecking=no host 'curl -i http://t'", "HTTP/1.1 200 OK", 200),
    ("docker compose exec web curl -i http://t", "HTTP/1.1 200 OK", 200),
    ("su - postgres -c 'curl -i http://t'", "HTTP/1.1 200 OK", 200),
]


@pytest.mark.parametrize("cmd,out,expect", D18_MATRIX)
def test_d18_forms(cmd, out, expect):
    assert http_status_from_stdout(out, cmd) == expect


def test_d18_env_assignment_not_eaten_inside_ssh_option():
    # ssh -o KEY=VAL 的值不能被当环境变量前缀删掉（否则 -o 把 host 吃掉）
    assert looks_like_http_cmd("ssh -o StrictHostKeyChecking=no host 'curl -i http://t'") is True
    # 真正的前缀赋值仍然削
    assert looks_like_http_cmd("URL=http://t/a curl -i $URL") is True


def test_d18_su_forms():
    for cmd in (
        "su - postgres -c 'curl -i http://t'",
        "su postgres -c 'curl -i http://t'",
        "su -c 'curl -i http://t'",
    ):
        assert looks_like_http_cmd(cmd) is True, cmd


def test_d18_container_compose_forms():
    for cmd in (
        "docker compose exec web curl -i http://t",
        "docker compose -f x.yml exec web curl -i http://t",
        "podman compose exec web curl -i http://t",
    ):
        assert looks_like_http_cmd(cmd) is True, cmd


def test_d18_regressions_kept():
    # D-14 / D-15 的既有判断不能回退
    for cmd in (
        "sudo grep -r curl /var/log",
        "watch -n1 grep curl access.log",
        "busybox grep -r curl /var/log",
        "kubectl logs pod | grep curl",
    ):
        assert looks_like_http_cmd(cmd) is False, cmd
    for cmd in (
        "docker exec app curl -i http://t",
        "kubectl exec pod -- curl -i http://t",
        "ssh host 'curl -i http://t'",
    ):
        assert looks_like_http_cmd(cmd) is True, cmd


# ---------------------------------------------------------------- D-17

def _real_jndi(port: int):
    """真实 JNDI 流量：匿名 bind + searchRequest。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=3)
    try:
        s.sendall(bytes.fromhex("300c020101600702010304008000"))
        bind_reply = s.recv(64)
        s.sendall(bytes.fromhex("300c02010263070401610a0100"))
        search_reply = s.recv(1024)
        return bind_reply, search_reply
    finally:
        s.close()


def test_ldap_verify_does_not_swallow_real_jndi(tmp_path):
    r = bgserve.start("j17", 0, "ldap-ref", workdir=str(tmp_path))
    try:
        assert r.get("ok") is True, r
        port = int(r["port"])
        # start 之后（verify 已打）：hits 必须是 0
        assert bgserve.hits("j17")["hits"] == 0, bgserve.hits("j17")
        # 真实 JNDI 流程
        bind_reply, search_reply = _real_jndi(port)
        assert bind_reply[:1] == b"\x30", bind_reply[:8]
        assert len(search_reply) > 100, len(search_reply)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and bgserve.hits("j17")["hits"] != 1:
            time.sleep(0.05)
        h = bgserve.hits("j17")
        assert h["hits"] == 1, h
        text = "\n".join(h["lines"])
        assert "300c020101600702010304008000" in text, "真实匿名 bind 被吞了（D-17）"
        assert "search bytes=" in text, "searchRequest 没记证据"
    finally:
        bgserve.stop("j17")


def test_ldap_verify_probe_sentinel_not_logged(tmp_path):
    r = bgserve.start("j17b", 0, "ldap-ref", workdir=str(tmp_path))
    try:
        assert r.get("ok") is True
        h = bgserve.hits("j17b")
        assert h["hits"] == 0
        assert h["lines"] == []
        assert "bgserve-verify" not in Path(r["log"]).read_text(encoding="utf-8")
    finally:
        bgserve.stop("j17b")


def test_ldap_via_start_still_passes_verify(tmp_path):
    r = bgserve.start("j17c", 0, "ldap-ref", workdir=str(tmp_path))
    try:
        assert r.get("ok") is True, r
        assert "LDAP" in str(r.get("verify") or "")
    finally:
        bgserve.stop("j17c")


# ---------------------------------------------------------------- 低项

def test_noise_markers_are_not_substring_swallowed():
    # 行首 listening 是启动行，要排除
    assert bgserve._is_hit_line("listening 41667") is False
    # payload 里带 "listening" 的真实行不能被吞
    assert bgserve._is_hit_line('{"path": "/listening", "method": "GET"}') is True


def test_hits_counts_connection_not_search_line(tmp_path):
    r = bgserve.start("j17d", 0, "ldap-ref", workdir=str(tmp_path))
    try:
        assert r.get("ok") is True
        _real_jndi(int(r["port"]))
        time.sleep(0.2)
        h = bgserve.hits("j17d")
        assert h["hits"] == 1, h
        assert any("search bytes=" in ln for ln in h["lines"]), h["lines"]
    finally:
        bgserve.stop("j17d")
