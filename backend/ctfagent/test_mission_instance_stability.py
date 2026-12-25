from __future__ import annotations

import asyncio
import hashlib
import json
from copy import deepcopy

import pytest

from backend.ctfagent import benchmark as bm
from backend.ctfagent import db as db_mod
from backend.ctfagent import events as events_mod
from backend.ctfagent import hosted
from backend.ctfagent import projects as projects_mod
from backend.ctfagent.chain import chain_brief, chain_status, write_checkpoint
from backend.ctfagent.config import settings
from backend.ctfagent.graph import store as graph_store
from backend.ctfagent.instance import is_dynamic_node
from backend.ctfagent.mission import matching_parent_id, mission_fingerprint
from backend.ctfagent.platform_stability import observe_catalog, observe_container


def _run(coro):
    return asyncio.run(coro)


async def _test_db(path, monkeypatch):
    database = db_mod.Database(str(path))
    await database.connect()
    for module in (db_mod, bm, projects_mod, graph_store, events_mod):
        monkeypatch.setattr(module, "db", database, raising=False)
    return database


async def _insert_project(database, pid: str, config: dict, *, kind="single", parent_id=None):
    await database.execute(
        """INSERT INTO projects(id, name, kind, target, ports, scope, config, status, parent_id, created_at, updated_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (pid, pid, kind, "10.0.0.10" if kind == "single" else None, None, "{}",
         json.dumps(config), "idle", parent_id, 1.0, 1.0),
    )


async def _insert_node(database, pid: str, key: str, ntype: str, *, tags=None, detail=None):
    await database.execute(
        """INSERT INTO nodes(id, project_id, key, type, title, detail, severity, is_rce,
                             risk_score, tags, status, created_at, updated_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            f"n-{key}", pid, key, ntype, key, json.dumps(detail), "info", 0, 0,
            json.dumps(tags or []), "verified", 1.0, 1.0,
        ),
    )


def test_dynamic_classification_preserves_static_vuln_cve_and_flag():
    assert not is_dynamic_node({"key": "vuln:sqli", "type": "vuln"})
    assert not is_dynamic_node({"key": "source:backup", "type": "info"})
    assert not is_dynamic_node({"key": "cve:CVE-2024-12345", "type": "info"})
    assert not is_dynamic_node({"key": "goal:flag:1", "type": "goal", "tags": ["getflag"]})
    assert is_dynamic_node({"key": "session:admin", "type": "info"})
    assert is_dynamic_node({"key": "vuln:ssrf", "type": "vuln", "detail": {"channel": {}}})


def test_chain_ignores_findings_and_pivots_derived_from_stale_access():
    shell_key = "foothold:shell@10.0.0.10"
    graph = {
        "nodes": [
            {"key": "target:10.0.0.10", "type": "target", "tags": ["host:10.0.0.10"]},
            {"key": "target:10.0.0.20", "type": "target", "tags": ["host:10.0.0.20"]},
            {
                "key": shell_key, "type": "foothold", "status": "stale",
                "tags": ["stale", "retest_required", "instance_epoch:3", "host:10.0.0.10"],
                "detail": {"instance_epoch": 3, "retest_required": True},
            },
        ],
        "findings": [{"node_key": shell_key, "category": "rce", "status": "verified"}],
        "edges": [{"from": shell_key, "to": "target:10.0.0.20", "relation": "PIVOTS_TO"}],
    }
    status = chain_status(graph)
    assert status["hosts"]["10.0.0.10"]["phase"] == "recon"
    assert status["hosts"]["10.0.0.20"]["phase"] == "recon"
    assert status["stale"] == [{
        "key": shell_key, "instance_epoch": 3, "retest_required": True,
    }]
    assert "STALE" in chain_brief(graph)


def test_successful_restarts_epoch_stale_graph_and_keep_accepted_flag(tmp_path, monkeypatch):
    async def scenario():
        database = await _test_db(tmp_path / "instance.db", monkeypatch)
        pid = "p-instance"
        try:
            await _insert_project(database, pid, {
                "benchmark": {"unique_code": "web-1", "container_addr": ["10.0.0.10:80"]},
                "flag_count": 1,
            })
            nodes = [
                ("target:10.0.0.10", "target", ["entry", "host:10.0.0.10"], None),
                ("foothold:shell@10.0.0.10", "foothold", ["getshell", "host:10.0.0.10"], {"proof": "id"}),
                ("cred:db@10.0.0.10", "credential", ["host:10.0.0.10"], {"proof": "credential"}),
                ("session:admin@10.0.0.10", "info", ["session", "host:10.0.0.10"], {"cookie": "old"}),
                ("vuln:sqli@10.0.0.10", "vuln", ["sqli", "host:10.0.0.10"], {"proof": "static vuln"}),
                ("source:backup@10.0.0.10", "info", ["source", "host:10.0.0.10"], {"proof": "source"}),
                ("cve:CVE-2024-12345@10.0.0.10", "info", ["host:10.0.0.10"], {"proof": "CVE"}),
                ("goal:flag:1@10.0.0.10", "goal", ["getflag", "host:10.0.0.10"], {"accepted": True}),
            ]
            for key, ntype, tags, detail in nodes:
                await _insert_node(database, pid, key, ntype, tags=tags, detail=detail)
            await database.execute(
                """INSERT INTO flags(id, project_id, unique_code, flag_index, value, submitted, correct, awarded, created_at)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                ("f-accepted", pid, "web-1", 1, "flag{accepted}", 1, 1, 100, 1.0),
            )

            class Client:
                def __init__(self):
                    self.starts = 0

                async def start(self, _uc):
                    self.starts += 1
                    return {"container_addr": ["10.0.0.10:80"], "instance_id": f"box-{self.starts}"}

            client = Client()

            async def fake_client(_sub):
                return client, "web-1"

            async def fake_bind(_sub, addrs):
                return {"addrs": addrs, "target": "10.0.0.10", "scope": {}}

            monkeypatch.setattr(bm, "_client_for_sub", fake_client)
            monkeypatch.setattr(bm, "_bind_container", fake_bind)
            project = await projects_mod.get_project(pid)
            first = await bm.start_challenge(project)
            assert first["instance_epoch"] == 1
            second = await bm.start_challenge(project)
            assert second["instance_epoch"] == 2
            assert second["platform_instance_id"] == "box-2"
            assert client.starts == 2

            latest = await projects_mod.get_project(pid)
            assert latest["config"]["instance_epoch"] == 2
            assert latest["config"]["benchmark"]["instance_epoch"] == 2
            assert latest["config"]["benchmark"]["instance_id"] == "box-2"
            snapshot = await graph_store.get_graph(pid)
            by_key = {n["key"]: n for n in snapshot["nodes"]}
            for key in (
                "foothold:shell@10.0.0.10", "cred:db@10.0.0.10", "session:admin@10.0.0.10",
            ):
                node = by_key[key]
                assert node["status"] == "stale"
                assert "stale" in node["tags"]
                assert "instance_epoch:2" in node["tags"]
                assert node["detail"]["instance_epoch"] == 2
                assert node["detail"]["fact_instance_epoch"] == 1
                assert node["detail"]["retest_required"] is True
            for key in (
                "vuln:sqli@10.0.0.10", "source:backup@10.0.0.10",
                "cve:CVE-2024-12345@10.0.0.10", "goal:flag:1@10.0.0.10",
            ):
                assert by_key[key]["status"] == "verified"
                assert "stale" not in by_key[key]["tags"]
            assert snapshot["stats"]["has_shell"] is False
            flag = await database.fetchone("SELECT * FROM flags WHERE id='f-accepted'")
            assert flag["value"] == "flag{accepted}" and flag["correct"] == 1

            status = chain_status(snapshot)
            assert {x["key"] for x in status["stale"]} == {
                "foothold:shell@10.0.0.10", "cred:db@10.0.0.10", "session:admin@10.0.0.10",
            }
            assert status["hosts"]["10.0.0.10"]["phase"] == "complete"  # accepted flag survives
            brief = chain_brief(snapshot)
            assert "STALE" in brief and "retest_required=true" in brief
            checkpoint = write_checkpoint(tmp_path / "workspace", snapshot, run_id="r-instance")
            assert len(checkpoint["stale"]) == 3
            assert checkpoint["hosts"]["10.0.0.10"]["stage"] == "complete"
        finally:
            await database.close()

    _run(scenario())


def test_hosted_same_token_recovers_and_different_token_isolates(tmp_path, monkeypatch, capsys):
    async def scenario():
        database = await _test_db(tmp_path / "hosted.db", monkeypatch)
        token_a = "token-A-do-not-log"
        token_b = "token-B-do-not-log"
        monkeypatch.setattr(hosted, "hosted_enabled", lambda: True)
        monkeypatch.setattr(settings, "benchmark_base_url", "https://platform.invalid", raising=False)
        monkeypatch.setattr(settings, "benchmark_focus_codes", "", raising=False)

        async def no_selftest(_pid):
            return None

        monkeypatch.setattr(hosted, "_maybe_platform_self_check", no_selftest)
        try:
            monkeypatch.setattr(settings, "benchmark_token", token_a, raising=False)
            parent_a = await hosted.ensure_hosted_benchmark()
            aid = parent_a["id"]
            await _insert_project(database, "child-A", {
                "benchmark": {"unique_code": "a", "container_status": "running"},
            }, parent_id=aid)
            await database.execute(
                """INSERT INTO flags(id, project_id, unique_code, flag_index, value, submitted, correct, awarded, created_at)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                ("flag-A", "child-A", "a", 1, "flag{A}", 1, 1, 10, 1.0),
            )
            assert await hosted.ensure_hosted_benchmark() is None

            monkeypatch.setattr(settings, "benchmark_token", token_b, raising=False)
            parent_b = await hosted.ensure_hosted_benchmark()
            bid = parent_b["id"]
            assert bid != aid
            monkeypatch.setattr(settings, "benchmark_token", token_a, raising=False)
            assert await hosted.ensure_hosted_benchmark() is None

            parents = await database.fetchall("SELECT * FROM projects WHERE kind='benchmark'")
            assert len(parents) == 2
            assert not await database.fetchall("SELECT * FROM projects WHERE parent_id=?", (bid,))
            assert not await database.fetchall(
                "SELECT f.* FROM flags f JOIN projects p ON p.id=f.project_id WHERE p.parent_id=?", (bid,),
            )
            old_children = await database.fetchall("SELECT * FROM projects WHERE parent_id=?", (aid,))
            assert len(old_children) == 1
            assert (json.loads(old_children[0]["config"])["benchmark"]["container_status"]) == "running"
            old_flags = await database.fetchall("SELECT * FROM flags WHERE project_id='child-A'")
            assert len(old_flags) == 1 and old_flags[0]["value"] == "flag{A}"
            cfg_a = json.loads(next(p["config"] for p in parents if p["id"] == aid))
            cfg_b = json.loads(next(p["config"] for p in parents if p["id"] == bid))
            assert cfg_a["mission_fingerprint"] == hashlib.sha256(token_a.encode()).hexdigest()[:16]
            assert cfg_b["mission_fingerprint"] == hashlib.sha256(token_b.encode()).hexdigest()[:16]
            assert cfg_a["mission_namespace"] != cfg_b["mission_namespace"]
            captured = capsys.readouterr()
            assert token_a not in captured.out + captured.err
            assert token_b not in captured.out + captured.err
        finally:
            await database.close()

    _run(scenario())


def test_legacy_parent_matching_requires_same_token():
    token = "legacy-secret"
    legacy = {"id": "p-legacy", "config": json.dumps({"benchmark": {"token": token}})}
    other = {"id": "p-other", "config": {"benchmark": {"token": "other"}}}
    assert matching_parent_id([other, legacy], token) == "p-legacy"
    assert matching_parent_id([other], token) == ""
    assert mission_fingerprint(token) == hashlib.sha256(token.encode()).hexdigest()[:16]


class _SyncClient:
    def __init__(self, challenges):
        self.challenges = challenges
        self.error = False
        self.start_calls = 0

    async def list_challenges(self):
        if self.error:
            raise bm.BenchmarkError("network_error", "temporary")
        return deepcopy(self.challenges)

    async def start(self, _uc):
        self.start_calls += 1
        return {}


def test_sync_missing_and_available_boundaries_and_recovery(tmp_path, monkeypatch):
    async def scenario():
        database = await _test_db(tmp_path / "sync.db", monkeypatch)
        parent_id = "parent-sync"
        try:
            await _insert_project(database, parent_id, {
                "benchmark": {"base_url": "https://platform.invalid", "token": "not-logged"},
                "challenges": [{"unique_code": "a"}, {"unique_code": "b"}],
            }, kind="benchmark")
            for code in ("a", "b"):
                await _insert_project(database, f"child-{code}", {
                    "benchmark": {"unique_code": code, "container_status": "running"},
                    "flag_count": 1,
                }, parent_id=parent_id)
            # 2026-12-24：available 现在是"已就绪"，不再算掉线。这里的场景是
            # 「本地记着 running，平台却回 stopped」——那才是真的容器没了。
            client = _SyncClient([{"unique_code": "a", "container_status": "stopped"}])

            async def fake_client(_parent):
                return client

            monkeypatch.setattr(bm, "_client_for_parent", fake_client)
            first = await bm.import_challenges(parent_id)
            assert first["missing_pending"] == {"b": 1}
            assert first["reopen_suggested"] == []
            cached_first = (await projects_mod.get_project(parent_id))["config"]["challenges"]
            assert {c["unique_code"] for c in cached_first} == {"a", "b"}
            child_a = await projects_mod.get_project("child-a")
            assert child_a["config"]["benchmark"]["container_status"] == "running"
            assert child_a["config"]["container_reopen_suggested"] is False
            assert "platform_missing" not in (await projects_mod.get_project("child-b"))["config"]

            second = await bm.import_challenges(parent_id)
            assert second["reopen_suggested"] == ["a"]
            assert second["new_reopen_suggestions"] == ["a"]
            cached_second = (await projects_mod.get_project(parent_id))["config"]["challenges"]
            assert {c["unique_code"] for c in cached_second} == {"a", "b"}
            child_a = await projects_mod.get_project("child-a")
            assert child_a["config"]["benchmark"]["container_status"] == "stopped"
            assert child_a["config"]["container_reopen_suggested"] is True
            assert client.start_calls == 0  # suggestion only, never an automatic reopen
            assert "platform_missing" not in (await projects_mod.get_project("child-b"))["config"]

            third = await bm.import_challenges(parent_id)
            assert third["missing_confirmed"] == ["b"]
            assert third["newly_confirmed_missing"] == ["b"]
            cached_third = (await projects_mod.get_project(parent_id))["config"]["challenges"]
            assert {c["unique_code"] for c in cached_third} == {"a"}
            assert (await projects_mod.get_project("child-b"))["config"]["platform_missing"] is True

            client.challenges = [
                {"unique_code": "a", "container_status": "running"},
                {"unique_code": "b", "container_status": "running"},
            ]
            recovered = await bm.import_challenges(parent_id)
            assert recovered["recovered_missing"] == ["b"]
            parent = await projects_mod.get_project(parent_id)
            catalog = parent["config"]["platform_stability"]["catalog"]
            assert catalog["empty_streak"] == 0
            assert catalog["missing_streaks"] == {}
            assert catalog["missing_confirmed"] == []
            child_a = await projects_mod.get_project("child-a")
            assert child_a["config"]["container_stability"]["unhealthy_streak"] == 0
            assert child_a["config"]["container_reopen_suggested"] is False
            assert child_a["config"]["benchmark"]["container_status"] == "running"
            assert "platform_missing" not in (await projects_mod.get_project("child-b"))["config"]
            assert client.start_calls == 0
        finally:
            await database.close()

    _run(scenario())


def test_empty_catalog_three_strikes_preserves_cache_and_error_state(tmp_path, monkeypatch):
    async def scenario():
        database = await _test_db(tmp_path / "empty.db", monkeypatch)
        parent_id = "parent-empty"
        try:
            await _insert_project(database, parent_id, {
                "benchmark": {"base_url": "https://platform.invalid", "token": "not-logged"},
                "challenges": [{"unique_code": "a", "container_status": "running"}],
            }, kind="benchmark")
            client = _SyncClient([])

            async def fake_client(_parent):
                return client

            monkeypatch.setattr(bm, "_client_for_parent", fake_client)
            first = await bm.import_challenges(parent_id)
            assert first["empty_pending"] is True and first["empty_streak"] == 1
            assert first["cache_preserved"] is True
            before_error = (await projects_mod.get_project(parent_id))["config"]
            client.error = True
            with pytest.raises(bm.BenchmarkError):
                await bm.import_challenges(parent_id)
            assert (await projects_mod.get_project(parent_id))["config"] == before_error
            client.error = False
            second = await bm.import_challenges(parent_id)
            assert second["empty_pending"] is True and second["empty_streak"] == 2
            assert (await projects_mod.get_project(parent_id))["config"]["challenges"] == before_error["challenges"]
            third = await bm.import_challenges(parent_id)
            assert third["empty_confirmed"] is True and third["empty_streak"] == 3
            assert (await projects_mod.get_project(parent_id))["config"]["challenges"] == []

            client.challenges = [{"unique_code": "a", "container_status": "running"}]
            recovered = await bm.import_challenges(parent_id)
            assert recovered["empty_confirmed"] is False
            parent = await projects_mod.get_project(parent_id)
            assert parent["config"]["platform_stability"]["catalog"]["empty_streak"] == 0
            assert parent["config"]["platform_stability"]["catalog"]["empty_confirmed"] is False
            assert len(parent["config"]["challenges"]) == 1
        finally:
            await database.close()

    _run(scenario())


def test_autopilot_empty_catalog_waits_for_third_poll(tmp_path, monkeypatch):
    async def scenario():
        database = await _test_db(tmp_path / "autopilot-empty.db", monkeypatch)
        parent_id = "parent-autopilot-empty"
        try:
            await _insert_project(database, parent_id, {
                "autopilot": True,
                "benchmark": {"base_url": "https://platform.invalid", "token": "not-logged"},
                "challenges": [{"unique_code": "a"}],
            }, kind="benchmark")
            client = _SyncClient([])

            async def fake_client(_parent):
                return client

            async def no_orphans(_parent_id):
                return {"closed": 0}

            monkeypatch.setattr(bm, "_client_for_parent", fake_client)
            monkeypatch.setattr(bm, "reconcile_orphan_containers", no_orphans)
            first = await bm.autopilot_tick(parent_id)
            second = await bm.autopilot_tick(parent_id)
            third = await bm.autopilot_tick(parent_id)
            assert first["skipped"] == "no_challenges_pending"
            assert first["empty_streak"] == 1 and first["empty_confirmed"] is False
            assert second["skipped"] == "no_challenges_pending"
            assert second["empty_streak"] == 2 and second["empty_confirmed"] is False
            assert third["skipped"] == "no_challenges"
            assert third["empty_streak"] == 3 and third["empty_confirmed"] is True
        finally:
            await database.close()

    _run(scenario())


def test_pure_observers_are_non_mutating_and_reset_on_recovery():
    original = {"empty_streak": 2, "missing_streaks": {"a": 2}, "missing_confirmed": []}
    snapshot = deepcopy(original)
    state, report = observe_catalog(original, [], ["a"])
    assert original == snapshot
    assert report["empty_confirmed"] is True
    state, _ = observe_catalog(state, [{"unique_code": "a"}], ["a"])
    assert state["empty_streak"] == 0 and state["missing_streaks"] == {}

    # 2026-12-24 更正：available 是"已就绪"，不再算掉线；掉线必须用真正关闭的状态演。
    container_original = {"unhealthy_streak": 1, "stable_status": "running"}
    container_snapshot = deepcopy(container_original)
    container, report = observe_container(container_original, "stopped")
    assert container_original == container_snapshot
    assert report["reopen_suggested"] is True
    container, report = observe_container(container, "available")
    assert report["recovered"] is True
    assert container["unhealthy_streak"] == 0 and container["reopen_suggested"] is False
