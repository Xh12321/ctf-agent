"""P77 开局探测：靶场一起来，代码先把入口认一遍再让模型开工。

为什么值得防回归：
首轮有几个回合是花在"摸入口"上的（`http_request /` → `curl -I` → `nc` 看端口），
这些是**确定性**的事，模型做既慢又容易漏。rui-ctf-agent 就是靶场就绪即由代码探测
（端口/服务/HTTP 标题/banner），结果作为"经工具确认的事实"进图。依据 PrivEscalate
2609.09087（给通用执行者加确定性枚举，不改模型就超过基线）、KaliBench 2610.02206。

这里钉五件事：
1. 只探 scope 里已有的 host:port（不扩范围）——`entries_from_project`；
2. HTTP 取到状态码 / Server / title；SSH 之类读 banner；连不上的记 closed 不抛；
3. 总时长有上限（超时返回空，绝不拖住开局）；
4. 探测结果写 service 节点 + 落日志；
5. 同一入口只探一次（入口指纹进 config，`_entry_probe_note` 幂等）。
"""
from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import db as db_mod  # noqa: E402
from backend.ctfagent import entry_probe as P  # noqa: E402

PID = "p77_probe"

_LOOP = None


def _run(coro):
    global _LOOP
    if _LOOP is None or _LOOP.is_closed():
        _LOOP = asyncio.new_event_loop()
    return _LOOP.run_until_complete(coro)


@pytest.fixture(scope="session", autouse=True)
def _close_loop_at_end():
    yield
    global _LOOP
    if _LOOP is not None and not _LOOP.is_closed():
        _LOOP.close()


@pytest.fixture()
def tmpdb(tmp_path, monkeypatch):
    d = db_mod.Database(str(tmp_path / "t.db"))
    _run(d.connect())
    for name, mod in list(sys.modules.items()):
        if not name.startswith("backend.ctfagent"):
            continue
        cur = getattr(mod, "db", None)
        if isinstance(cur, db_mod.Database) and cur is not d:
            monkeypatch.setattr(mod, "db", d, raising=False)
    yield d
    _run(d.close())


# ---------------------------------------------------------------------------
# 1. 入口解析：只取 scope 里的，不扩范围
# ---------------------------------------------------------------------------


def _project(targets, ports=None):
    return {"id": PID, "target": targets[0] if targets else "",
            "scope": json.dumps({"targets": list(targets), "ips": [],
                                 "ports": list(ports or []), "mode": "strict"}),
            "config": {}}


def test_entries_from_scope():
    proj = _project(["10.0.0.5"], ports=[80, 8080])
    assert P.entries_from_project(proj) == [("10.0.0.5", 80), ("10.0.0.5", 8080)]


def test_entries_from_hostport_target():
    proj = _project(["10.0.0.6:9000"])
    assert P.entries_from_project(proj) == [("10.0.0.6", 9000)]


def test_entries_empty_without_scope():
    assert P.entries_from_project({"id": PID, "scope": "{}", "config": {}}) == []


def test_entries_capped():
    proj = _project(["10.0.0.7"], ports=list(range(1, 21)))
    assert len(P.entries_from_project(proj, max_entries=6)) == 6


# ---------------------------------------------------------------------------
# 2. 真探：HTTP / 连不上 / banner
# ---------------------------------------------------------------------------


async def _http_server():
    async def handle(reader, writer):
        try:
            await reader.read(1024)
            body = b"<html><head><title>FlowLab  |  Workflows</title></head><body>ok</body></html>"
            writer.write(b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n"
                         b"Content-Type: text/html; charset=utf-8\r\n"
                         b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


async def _banner_server(banner: bytes):
    async def handle(reader, writer):
        try:
            writer.write(banner)
            await writer.drain()
            await asyncio.sleep(0.5)
        finally:
            writer.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


@pytest.fixture()
def http_port():
    srv, port = _run(_http_server())
    yield port
    srv.close()


@pytest.fixture()
def ssh_port():
    srv, port = _run(_banner_server(b"SSH-2.0-OpenSSH_9.0p1 Ubuntu-3\r\n"))
    yield port
    srv.close()


def test_probe_http_captures_status_server_title(http_port):
    rec = _run(P.probe_entry("127.0.0.1", http_port, timeout=2))
    assert rec["state"] == "open"
    assert rec["status"] == 200
    assert rec["server"] == "nginx/1.24.0"
    assert rec["title"] == "FlowLab | Workflows"


def test_probe_ssh_banner(ssh_port):
    rec = _run(P.probe_entry("127.0.0.1", ssh_port, timeout=2))
    assert rec["state"] == "open"
    assert rec["banner"].startswith("SSH-2.0-")


def test_probe_closed_port_does_not_raise():
    # 挑一个几乎不可能有服务的端口
    rec = _run(P.probe_entry("127.0.0.1", 9, timeout=1))
    assert rec["state"] == "closed"
    assert rec["error"]


def test_render_has_entries():
    text = P.render([
        {"host": "10.0.0.5", "port": 80, "state": "open", "status": 200,
         "server": "nginx", "title": "X", "banner": "", "ctype": "", "error": ""},
        {"host": "10.0.0.5", "port": 22, "state": "closed", "status": 0,
         "server": "", "title": "", "banner": "", "ctype": "", "error": "ConnectionRefused"},
    ])
    assert "10.0.0.5:80" in text and "HTTP 200" in text and "nginx" in text
    assert "10.0.0.5:22" in text and "连不上" in text
    assert "已确认事实" in text


# ---------------------------------------------------------------------------
# 3. 进图 + 幂等
# ---------------------------------------------------------------------------


def _mk_project(d, targets, ports):
    _run(d.execute(
        "INSERT INTO projects(id, name, kind, target, ports, scope, config, status,"
        " created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (PID, PID, "single", targets[0] if targets else None, None,
         json.dumps({"targets": list(targets), "ips": [], "ports": list(ports),
                     "mode": "strict"}),
         json.dumps({}), "idle", 1.0, 1.0)))


def test_probe_and_record_writes_service_nodes(tmpdb, http_port, monkeypatch):
    _mk_project(tmpdb, ["127.0.0.1"], [http_port])
    proj = {"id": PID, "target": "127.0.0.1",
            "scope": json.dumps({"targets": ["127.0.0.1"], "ips": [],
                                 "ports": [http_port], "mode": "strict"}),
            "config": {}}
    text = _run(P.probe_and_record(proj, PID, "run_x"))
    assert "127.0.0.1" in text and "HTTP 200" in text
    assert proj["config"].get("entry_probe_sig"), "内存里也要标记，否则同回合 worker 会再探一遍"
    rows = _run(tmpdb.fetchall(
        "SELECT payload FROM events WHERE project_id=? AND type='node'", (PID,)))
    keys = [json.loads(r["payload"]).get("key") or "" for r in rows]
    assert any(k.startswith("service:127.0.0.1:") for k in keys), keys
    row = _run(tmpdb.fetchone("SELECT config FROM projects WHERE id=?", (PID,)))
    assert json.loads(row["config"]).get("entry_probe_sig"), "入口指纹没落库，下一轮会重复探"


def test_loop_hook_probes_once(tmpdb, http_port, monkeypatch):
    from backend.ctfagent.engine import loop as loop_mod

    _mk_project(tmpdb, ["127.0.0.1"], [http_port])
    proj = {"id": PID, "target": "127.0.0.1",
            "scope": json.dumps({"targets": ["127.0.0.1"], "ips": [],
                                 "ports": [http_port], "mode": "strict"}),
            "config": {}}
    # 实测：循环里第一次拼指令时 turn 已经是 1（不是 0）
    first = _run(loop_mod._entry_probe_note(proj, PID, "run_x", 1, 0))
    assert "开局探测" in first
    # 同一入口第二次（哪怕换了 run）不再探
    proj2 = dict(proj)
    proj2["config"] = json.loads(
        _run(tmpdb.fetchone("SELECT config FROM projects WHERE id=?", (PID,)))["config"])
    assert _run(loop_mod._entry_probe_note(proj2, PID, "run_y", 1, 0)) == ""
    # 本片第 3 回合起不探（第 1~2 回合都算开头）
    assert _run(loop_mod._entry_probe_note(proj, PID, "run_x", 3, 0)) == ""


def test_total_timeout_bounds(tmpdb, monkeypatch):
    """慢入口不能拖住开局：总超时到了就返回空。"""
    async def _slow(host, port, timeout=2.0):
        await asyncio.sleep(5)
        return {"host": host, "port": port, "state": "open"}

    monkeypatch.setattr(P, "probe_entry", _slow)
    proj = _project(["10.0.0.9"], ports=[80])
    t0 = time.perf_counter()
    recs = _run(P.probe_project(proj, total_timeout=0.5))
    assert recs == []
    assert time.perf_counter() - t0 < 2.0


def test_inflight_guard_prevents_double_probe(tmpdb, http_port, monkeypatch):
    """同一回合 lead 与 worker 各调一次，不能把同一入口探两遍。"""
    _mk_project(tmpdb, ["127.0.0.1"], [http_port])
    proj = {"id": PID, "target": "127.0.0.1",
            "scope": json.dumps({"targets": ["127.0.0.1"], "ips": [],
                                 "ports": [http_port], "mode": "strict"}),
            "config": {}}
    calls = {"n": 0}
    real = P.probe_project

    async def _counting(p, **kw):
        calls["n"] += 1
        return await real(p, **kw)

    monkeypatch.setattr(P, "probe_project", _counting)

    async def _race():
        return await asyncio.gather(
            P.probe_and_record(proj, PID, "run_a"),
            P.probe_and_record(proj, PID, "run_a"),
        )

    out = _run(_race())
    assert calls["n"] == 1, f"同一入口被探了 {calls['n']} 次"
    assert sum(1 for x in out if x) == 1, "两次调用只该有一次返回文本"
    # 探过之后（同一回合的第二次调用）直接跳过，不再依赖 config 能否落库
    assert _run(P.probe_and_record(proj, PID, "run_a")) == ""
    assert calls["n"] == 1


def test_utf8_title_is_decoded():
    """中文标题按 utf-8 解，别解成乱码（mock/真实站都常见）。"""
    async def _server():
        async def handle(reader, writer):
            try:
                await reader.read(1024)
                body = "<html><head><title>内部审批台</title></head><body>x</body></html>".encode()
                writer.write(b"HTTP/1.1 200 OK\r\nServer: Acme/1.0\r\n"
                             b"Content-Type: text/html; charset=utf-8\r\n"
                             b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
                await writer.drain()
            finally:
                writer.close()

        srv = await asyncio.start_server(handle, "127.0.0.1", 0)
        return srv, srv.sockets[0].getsockname()[1]

    srv, port = _run(_server())
    try:
        rec = _run(P.probe_entry("127.0.0.1", port, timeout=2))
        assert rec["title"] == "内部审批台", rec["title"]
    finally:
        srv.close()
