"""Real regression tests for per-host chain state and resumable checkpoints."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from .chain import (
    PHASES,
    chain_brief,
    chain_status,
    required_foothold_tasks,
    write_checkpoint,
)
from .agents.memory_layers import build_successor_brief

TACTICS = {
    "chain_access_replay",
    "chain_local_state",
    "chain_credential_review",
    "chain_network_discovery",
}


def target(host: str) -> dict:
    return {"key": f"target:{host}", "type": "target", "title": host, "tags": [f"host:{host}"]}


def foothold(host: str) -> dict:
    return {
        "key": f"foothold:shell@{host}", "type": "foothold", "title": "confirmed shell",
        "is_rce": True, "status": "open", "tags": ["getshell", f"host:{host}"],
    }


def test_two_hosts_have_independent_phases_and_credentials_drive_analysis():
    graph = {"nodes": [
        target("10.0.0.10"),
        {"key": "cred:db", "type": "credential", "title": "database credential", "host": "10.0.0.10"},
        target("10.0.0.20"),
    ]}
    status = chain_status(graph)
    assert PHASES == ("recon", "analysis", "exploitation", "foothold", "lateral", "complete")
    assert status["hosts"]["10.0.0.10"]["phase"] == "analysis"
    assert status["hosts"]["10.0.0.20"]["phase"] == "recon"
    assert status["hosts"]["10.0.0.20"]["evidence"] == []
    assert status["multi_stage"] is True


def test_confirmed_rce_is_foothold_but_candidate_rce_is_not():
    graph = {"nodes": [target("10.0.0.10"), foothold("10.0.0.10")]}
    assert chain_status(graph)["hosts"]["10.0.0.10"]["phase"] == "foothold"
    assert chain_status(graph)["multi_stage"] is True
    graph["nodes"].append({
        "key": "foothold:candidate@10.0.0.20", "type": "foothold", "is_rce": True,
        "host": "10.0.0.20", "tags": ["candidate"],
    })
    status = chain_status(graph)
    assert status["hosts"]["10.0.0.10"]["phase"] == "foothold"
    assert "10.0.0.20" not in status["hosts"]


def test_multi_flag_goal_count_must_reach_declared_total_before_complete():
    def goal(n: int) -> dict:
        node = foothold("10.0.0.10")
        node.update({
            "type": "goal", "key": f"goal:flag:{n}@10.0.0.10",
            "title": f"flag {n}", "tags": ["getflag"], "is_rce": False,
        })
        return node

    graph = {"stats": {"flag_count": 3}, "nodes": [target("10.0.0.10"), goal(1)]}
    assert chain_status(graph)["hosts"]["10.0.0.10"]["phase"] != "complete"
    graph["nodes"].extend([goal(2), goal(3)])
    assert chain_status(graph)["hosts"]["10.0.0.10"]["phase"] == "complete"


def test_multi_flag_alone_enables_chain_mode_in_status_and_checkpoint(tmp_path: Path):
    graph = {"nodes": [target("10.0.0.10")], "stats": {"flags_needed": 2}}
    assert chain_status(graph)["multi_stage"] is True
    saved = write_checkpoint(tmp_path, graph)
    assert saved["multi_stage"] is True


def test_verified_pivot_moves_source_to_lateral_and_new_target_stays_recon():
    graph = {
        "nodes": [target("10.0.0.10"), foothold("10.0.0.10"), target("10.0.0.20")],
        "edges": [{
            "from": "foothold:shell@10.0.0.10", "to": "target:10.0.0.20", "relation": "PIVOTS_TO",
        }],
    }
    status = chain_status(graph)
    assert status["hosts"]["10.0.0.10"]["phase"] == "lateral"
    assert status["hosts"]["10.0.0.20"]["phase"] == "recon"
    assert status["multi_stage"] is True


def test_foothold_tasks_are_complete_deterministic_and_idempotent_across_hosts():
    graph = {"nodes": [
        target("10.0.0.10"), foothold("10.0.0.10"),
        target("10.0.0.20"), foothold("10.0.0.20"),
    ]}
    first = required_foothold_tasks(graph)
    assert len(first) == 8
    assert {t["strategy_key"] for t in first} == TACTICS
    assert {t["host"] for t in first} == {"10.0.0.10", "10.0.0.20"}
    assert all(set(t) == {"key", "strategy_key", "description", "host", "phase"} for t in first)
    assert required_foothold_tasks(graph) == first

    # This is the actual namespaced IntentIn form used by the runtime adapter.
    graph["intents"] = [{
        "strategy_key": f"chain:{t['host']}::{t['strategy_key']}",
        "description": t["description"], "status": "open",
    } for t in first]
    assert required_foothold_tasks(graph) == []


def test_existing_same_key_and_negative_fact_do_not_regenerate_task():
    graph = {"nodes": [target("10.0.0.10"), foothold("10.0.0.10")], "intents": [
        {"key": "chain:10.0.0.10:chain_local_state", "status": "verified"},
        {
            "strategy_key": "chain:10.0.0.10::chain_credential_review",
            "description": "no reusable credential on 10.0.0.10", "status": "disproved",
        },
    ]}
    tasks = required_foothold_tasks(graph)
    assert {t["strategy_key"] for t in tasks} == TACTICS - {
        "chain_local_state", "chain_credential_review",
    }


def test_chain_brief_is_bounded_and_per_host():
    graph = {"nodes": [target("10.0.0.10"), foothold("10.0.0.10"), target("10.0.0.20")]}
    brief = chain_brief(graph, max_chars=300)
    assert len(brief) <= 300
    assert brief.startswith("CHAIN multi_stage=true")
    assert "10.0.0.10" in brief
    assert chain_brief(graph, max_chars=0) == ""


def test_checkpoint_persists_stage_evidence_and_artifact_references_only(tmp_path: Path):
    raw = "large raw proof\n" * 100 + "flag{old-flag-must-not-be-copied}"
    digest = hashlib.sha256(raw.encode()).hexdigest()
    evidence = tmp_path / "evidence" / digest[:2] / f"{digest}.txt"
    evidence.parent.mkdir(parents=True)
    evidence.write_text(raw, encoding="utf-8")
    (tmp_path / "shells.json").write_text(json.dumps([
        {"host": "10.0.0.10", "access": "ssh", "evidence": "secret shell password"}
    ]), encoding="utf-8")
    creds = tmp_path / "post-exploit" / "creds_10.0.0.10.json"
    creds.parent.mkdir()
    creds.write_text(json.dumps([{"detail": "secret credential value"}]), encoding="utf-8")
    (tmp_path / "replay_rce.sh").write_text("id\n", encoding="utf-8")
    (tmp_path / "handoff.md").write_text("private old flag{old-flag-must-not-be-copied}", encoding="utf-8")

    shell = foothold("10.0.0.10")
    shell["detail"] = {"evidence_path": evidence.relative_to(tmp_path).as_posix(), "evidence_sha": digest}
    graph = {"nodes": [
        target("10.0.0.10"), shell, target("10.0.0.20"),
        {"key": "goal:flag:old", "type": "goal", "title": "flag{old-flag-must-not-be-copied}",
         "detail": "flag{old-flag-must-not-be-copied}", "host": "10.0.0.20"},
    ]}
    saved = write_checkpoint(tmp_path, graph, run_id="run-chain", extra={
        "note": "small metadata", "old_flag": "flag{old-flag-must-not-be-copied}", "stdout": "X" * 10000,
    })
    on_disk = json.loads((tmp_path / "chain.json").read_text(encoding="utf-8"))
    assert on_disk == saved
    assert saved["run_id"] == "run-chain"
    assert saved["hosts"]["10.0.0.10"]["stage"] == "foothold"
    assert saved["hosts"]["10.0.0.20"]["stage"] == "complete"
    assert saved["hosts"]["10.0.0.10"]["evidence"] == [{"path": evidence.relative_to(tmp_path).as_posix(), "hash": digest}]
    assert len(saved["hosts"]["10.0.0.10"]["next"]) == 4
    assert saved["hosts"]["10.0.0.20"]["next"] == []
    assert saved["artifacts"] == {
        "shells": "shells.json", "credentials": ["post-exploit/creds_10.0.0.10.json"],
        "replay": ["replay_rce.sh"], "handoff": ["handoff.md"],
    }
    serialized = json.dumps(saved)
    assert "flag{old-flag-must-not-be-copied}" not in serialized
    assert "secret shell password" not in serialized
    assert "secret credential value" not in serialized
    assert "X" * 1000 not in serialized


def test_checkpoint_atomic_failure_keeps_old_file_and_cleans_temp(tmp_path: Path, monkeypatch):
    target_path = tmp_path / "chain.json"
    target_path.write_text('{"old":true}', encoding="utf-8")

    def fail_replace(_src, _dst):
        raise OSError("simulated replace failure")

    monkeypatch.setattr("backend.ctfagent.chain.os.replace", fail_replace)
    with pytest.raises(OSError, match="simulated"):
        write_checkpoint(tmp_path, {"nodes": [target("10.0.0.10")]}, run_id="new")
    assert target_path.read_text(encoding="utf-8") == '{"old":true}'
    assert list(tmp_path.glob(".chain.*.tmp")) == []


def test_layered_handoff_includes_compact_chain_and_never_exceeds_budget(tmp_path: Path):
    graph = {"nodes": [target("10.0.0.10"), foothold("10.0.0.10"), target("10.0.0.20")]}
    graph["nodes"].extend({
        "key": f"service:{i}@10.0.0.20", "type": "service", "title": "S" * 500,
        "host": "10.0.0.20",
    } for i in range(40))
    write_checkpoint(tmp_path, graph, run_id="run-long")
    (tmp_path / "FINDINGS.md").write_text("\n".join(
        f"[CONFIRMED] conclusion {i} " + "C" * 500 for i in range(30)
    ), encoding="utf-8")
    brief = build_successor_brief(
        tmp_path, graph, current_progress="P" * 1000,
        recent_conclusions=["R" * 2000 for _ in range(20)], max_chars=700,
    )
    assert len(brief) <= 700
    assert "chain_checkpoint" in brief
    assert "10.0.0.10" in brief
    assert "stage=lateral" not in brief  # no pivot was invented by the handoff
    assert "stage=foothold" in brief
