"""遍内无进展检查点：900 秒边界、证据重置、续跑去重与跨遍重评。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine.loop import (  # noqa: E402
    _stall_checkpoint_lead_note,
    _verified_evidence_keys,
    stall_checkpoint_decision,
)


def _markers(event):
    return {
        "checkpoint_pass_n": event["pass_n"],
        "checkpoint_evidence_revision": event["evidence_revision"],
    }


def test_899_seconds_is_silent_and_900_emits_complete_event():
    kwargs = dict(last_progress_at=1_000.0, pass_n=1, evidence_revision=7)
    assert stall_checkpoint_decision(now_ts=1_899.0, **kwargs) is None

    event = stall_checkpoint_decision(now_ts=1_900.0, **kwargs)
    assert event == {
        "pass_n": 1,
        "stalled_sec": 900.0,
        "last_progress_at": 1_000.0,
        "evidence_revision": 7,
    }


def test_same_pass_restart_does_not_reset_already_sent_checkpoint():
    first = stall_checkpoint_decision(
        now_ts=2_000.0, last_progress_at=1_000.0,
        pass_n=2, evidence_revision=3,
    )
    assert first is not None
    restored = _markers(first)

    # 模拟同遍进程重启：从 hunt 恢复同一 pass/revision 已发标记。
    assert stall_checkpoint_decision(
        now_ts=2_001.0, last_progress_at=1_000.0,
        pass_n=2, evidence_revision=3, **restored,
    ) is None
    assert stall_checkpoint_decision(
        now_ts=9_000.0, last_progress_at=1_000.0,
        pass_n=2, evidence_revision=3, **restored,
    ) is None


def test_evidence_progress_rearms_state_and_requires_a_new_900_seconds():
    first = stall_checkpoint_decision(
        now_ts=1_900.0, last_progress_at=1_000.0,
        pass_n=1, evidence_revision=0,
    )
    assert first is not None

    # last_progress_at 推进且 revision +1：旧检查点不再抑制后续新停滞，
    # 但新的 900 秒窗口从本次证据推进重新计时。
    progressed = dict(
        last_progress_at=2_000.0, pass_n=1, evidence_revision=1,
        **_markers(first),
    )
    assert stall_checkpoint_decision(now_ts=2_000.0, **progressed) is None
    assert stall_checkpoint_decision(now_ts=2_899.0, **progressed) is None
    second = stall_checkpoint_decision(now_ts=2_900.0, **progressed)
    assert second is not None
    assert second["evidence_revision"] == 1
    assert second["stalled_sec"] == 900.0


def test_pass_change_re_evaluates_even_with_same_evidence_revision():
    first = stall_checkpoint_decision(
        now_ts=1_900.0, last_progress_at=1_000.0,
        pass_n=1, evidence_revision=4,
    )
    assert first is not None

    second_pass = stall_checkpoint_decision(
        now_ts=1_900.0, last_progress_at=1_000.0,
        pass_n=2, evidence_revision=4, **_markers(first),
    )
    assert second_pass is not None
    assert second_pass["pass_n"] == 2


def test_lead_note_is_not_stop_or_extra_time_and_requests_course_correction():
    note = _stall_checkpoint_lead_note({
        "pass_n": 3,
        "stalled_sec": 900.0,
        "last_progress_at": 1_000.0,
        "evidence_revision": 2,
    })
    assert "不是停止信号" in note
    assert "20/40/60" in note
    assert "第三遍自动加时" in note
    assert "新证据" in note
    assert "结束同族重复" in note
    assert "低成本提示" in note
    assert "让位" in note


def test_verified_evidence_keys_exclude_pending_and_keep_stable_identity():
    graph = {
        "findings": [
            {"id": "f-verified", "verification_status": "verified"},
            {"id": "f-pending", "verification_status": "pending"},
            {"node_key": "vuln:legacy", "verification_status": ""},
        ],
        "nodes": [
            {"key": "vuln:ssti", "tags": ["verified"]},
            {"key": "vuln:guess", "tags": ["candidate"]},
            {"id": "n-verified", "verification_status": "verified"},
        ],
    }
    assert _verified_evidence_keys(graph) == {
        "finding:f-verified",
        "finding:vuln:legacy",
        "node:vuln:ssti",
        "node:n-verified",
    }
