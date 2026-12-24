"""P90 scout：SSH 小字典与 Redis PING/AUTH 三态的行为测试。"""
from __future__ import annotations

import asyncio
import os
import stat
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import db as db_mod  # noqa: E402
from backend.ctfagent import scout as S  # noqa: E402

PID = "p90_scout"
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


def _fake_sshpass(tmp_path, monkeypatch, *, body: str):
    """在 PATH 前置一个假 sshpass：body 是它要打印的内容（$? 由 exit 决定）。"""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    p = bin_dir / "sshpass"
    p.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ.get('PATH','')}")
    return p


def _project(host="10.0.0.5", port=22):
    return {"id": PID, "scope": {"targets": [f"{host}:{port}"]}, "config": {}}


class _FakeRedisReader:
    def __init__(self, replies):
        self.replies = list(replies)

    async def readline(self):
        if not self.replies:
            await asyncio.sleep(10)
            return b""
        item = self.replies.pop(0)
        if isinstance(item, BaseException):
            raise item
        if isinstance(item, tuple):
            delay, value = item
            await asyncio.sleep(delay)
            return value
        return item


class _FakeRedisWriter:
    def __init__(self):
        self.writes: list[bytes] = []
        self.closed = False

    def write(self, data):
        self.writes.append(bytes(data))

    async def drain(self):
        return None

    def close(self):
        self.closed = True


def _redis_opener(reader, writer, calls):
    async def open_fake(host, port):
        calls.append((host, port))
        return reader, writer
    return open_fake


def test_six_quick_base_creds_remain_bounded():
    assert len(S.QUICK_CREDS) == 6
    assert ("root", "root") in S.QUICK_CREDS


def test_wordlist_safe_parse_dedup_cap_without_historical_samples():
    assert S.parse_credential_line("# comment") is None
    assert S.parse_credential_line("not-a-credential") is None
    assert S.parse_credential_line(
        "sysadmin:Pr0d#Secure!2023 # 核心业务系统"
    ) == ("sysadmin", "Pr0d#Secure!2023")
    loaded = S.load_credentials()
    assert ("admin", "P@ssword") in loaded
    assert ("admin", "Weaver@2023") in loaded
    assert ("redis", "12345678") in loaded
    assert len(loaded) == len(set(loaded))

    creds = S.credential_candidates(cap=999)
    assert len(creds) == S.MAX_CREDS == 6
    assert len(creds) == len(set(creds))
    assert S.DOCUMENTED_SSH_CREDS == ()
    assert set(creds).intersection(S.QUICK_CREDS), "仍要结合原 QUICK_CREDS"


def test_explicit_credentials_get_priority_without_historical_reserved_slots():
    related = S.credential_candidates({"name": "普通 SSH 服务"})
    assert 0 < len(related) <= S.MAX_CREDS
    explicit = S.credential_candidates(
        {"name": "B-02 Weaver"},
        extra_creds=[("alice", "s3cr#t"), ("alice", "s3cr#t"), ("root", "root")],
        cap=6,
    )
    assert explicit[0] == ("alice", "s3cr#t")
    assert len(explicit) == len(set(explicit)) <= 6
    assert set(explicit).isdisjoint(S.DOCUMENTED_SSH_CREDS)


def test_ok_records_cred_and_stops(tmpdb, tmp_path, monkeypatch):
    _fake_sshpass(tmp_path, monkeypatch, body='echo "uid=0(root) gid=0(root)"; exit 0')
    res = _run(S.probe_and_record(_project(), budget_sec=10))
    assert res and res[0]["status"] == "ok"
    rows = _run(tmpdb.fetchall("SELECT key, title, type FROM nodes WHERE project_id=?", (PID,)))
    assert any(r["key"].startswith("scout:cred:") and "SSH 可登录" in (r["title"] or "") for r in rows)


def test_refused_records_negative_once(tmpdb, tmp_path, monkeypatch):
    _fake_sshpass(tmp_path, monkeypatch, body='echo "Permission denied (publickey,password)."; exit 255')
    first = _run(S.probe_and_record(_project(host="10.0.0.6"), budget_sec=10))
    assert first and first[0]["status"] == "refused"
    second = _run(S.probe_and_record(_project(host="10.0.0.6"), budget_sec=10))
    assert second == [], "每主机整场只试一次"
    rows = _run(tmpdb.fetchall("SELECT title FROM nodes WHERE project_id=?", (PID,)))
    assert sum(1 for r in rows if "常见口令速试都不行" in (r["title"] or "")) == 1


def test_unavailable_is_not_a_dead_end(tmpdb, tmp_path, monkeypatch):
    _fake_sshpass(tmp_path, monkeypatch, body='echo "Connection refused"; exit 255')
    res = _run(S.probe_and_record(_project(host="10.0.0.7"), budget_sec=10))
    assert res and res[0]["status"] == "unavailable"
    rows = _run(tmpdb.fetchall("SELECT key FROM nodes WHERE project_id=?", (PID,)))
    assert not any("negative" in (r["key"] or "") for r in rows), "连不上不能记死路（下轮还要重试）"


def test_probe_and_record_ssh_total_deadline_is_not_per_credential(tmpdb, monkeypatch):
    """六组各自 timeout 的旧写法会累计超预算；这里用真实异步等待卡住它。"""
    spawned = []

    class SlowProcess:
        returncode = 255

        def __init__(self):
            self.killed = False

        async def communicate(self):
            await asyncio.sleep(0.04)
            return b"Permission denied (publickey,password).\n", None

        def kill(self):
            self.killed = True

    async def slow_spawn(*args, **kwargs):
        spawned.append((args, kwargs))
        return SlowProcess()

    monkeypatch.setattr(S.shutil, "which", lambda _: "/usr/bin/sshpass")
    monkeypatch.setattr(S.asyncio, "create_subprocess_shell", slow_spawn)
    project = {
        "id": PID,
        "scope": {"targets": ["10.0.0.8:22", "10.0.0.11:22"]},
        "config": {},
    }
    started = time.monotonic()
    res = _run(S.probe_and_record(project, budget_sec=0.10))
    elapsed = time.monotonic() - started
    assert elapsed < 0.25, f"总 deadline 被六组累计等待突破：{elapsed:.3f}s"
    assert len(res) == 1 and res[0]["status"] == "unavailable"
    assert 1 <= res[0]["attempts"] < S.MAX_CREDS
    assert len(spawned) == res[0]["attempts"], "预算耗尽后不能再创建下个候选/目标进程"


def test_redis_ping_noauth_is_ok_and_sends_no_auth_or_reads():
    reader = _FakeRedisReader([b"+PONG\r\n"])
    writer = _FakeRedisWriter()
    calls = []
    res = _run(S.redis_quick(
        "10.0.0.9", opener=_redis_opener(reader, writer, calls), budget_sec=0.5,
    ))
    assert res["status"] == "ok" and res["auth_required"] is False
    blob = b"".join(writer.writes)
    assert b"PING" in blob and b"AUTH" not in blob
    assert b"INFO" not in blob and b"GET" not in blob
    assert writer.closed and calls == [("10.0.0.9", 6379)]


def test_redis_auth_success_stops_and_never_runs_info_or_get():
    reader = _FakeRedisReader([
        b"-NOAUTH Authentication required.\r\n",
        b"-WRONGPASS invalid username-password pair or user is disabled.\r\n",
        b"+OK\r\n",
    ])
    writer = _FakeRedisWriter()
    res = _run(S.redis_quick(
        "10.0.0.9", opener=_redis_opener(reader, writer, []),
        creds=[("redis", "bad"), ("redis", "12345678"), ("redis", "never-tried")],
        budget_sec=0.5, timeout=0.1,
    ))
    assert res["status"] == "ok" and res["auth_required"] is True
    assert res["password"] == "12345678" and res["attempts"] == 2
    blob = b"".join(writer.writes)
    assert blob.count(b"AUTH") == 2
    assert b"never-tried" not in blob
    assert b"INFO" not in blob and b"GET" not in blob


def test_redis_refused_is_bounded_and_distinct_from_network_failure():
    replies = [b"-NOAUTH Authentication required.\r\n"] + [
        b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"
    ] * S.REDIS_MAX_AUTH
    reader = _FakeRedisReader(replies)
    writer = _FakeRedisWriter()
    res = _run(S.redis_quick(
        "10.0.0.9", opener=_redis_opener(reader, writer, []),
        creds=[("redis", f"bad-{i}") for i in range(20)], max_attempts=999,
        budget_sec=0.5, timeout=0.1,
    ))
    assert res["status"] == "refused"
    assert res["attempts"] == S.REDIS_MAX_AUTH == 4
    assert b"".join(writer.writes).count(b"AUTH") == S.REDIS_MAX_AUTH


def test_redis_timeout_is_unavailable_not_refused():
    reader = _FakeRedisReader([(0.5, b"+PONG\r\n")])
    writer = _FakeRedisWriter()
    res = _run(S.redis_quick(
        "10.0.0.9", opener=_redis_opener(reader, writer, []),
        budget_sec=0.04, timeout=0.02,
    ))
    assert res["status"] == "unavailable"
    assert res["reason"] == "超时"
    assert writer.closed


def test_redis_record_respects_scope_and_network_error_is_not_dead_end(tmpdb):
    calls = []

    async def refused_connection(host, port):
        calls.append((host, port))
        raise OSError("connection refused")

    project = {
        "id": PID,
        "scope": {"targets": ["10.0.0.10:6379", "10.0.0.10:22"]},
        "config": {},
    }
    res = _run(S.redis_probe_and_record(project, budget_sec=0.2, opener=refused_connection))
    assert res and res[0]["status"] == "unavailable"
    assert calls == [("10.0.0.10", 6379)], "只打 scope 内的 Redis 端口"
    rows = _run(tmpdb.fetchall("SELECT key FROM nodes WHERE project_id=?", (PID,)))
    assert not any("negative" in (r["key"] or "") for r in rows)
