"""错旗纪律：连错 2 次就要求换独立判据，而不是再仿真一遍。"""
from __future__ import annotations

from pathlib import Path

from ctfagent.engine import flag_discipline as fd

REPO = Path(__file__).resolve().parents[3]


def _proj(*verdicts, surface=""):
    rows = [{"h": f"h{i}", "v": v, "surface": surface, "awarded": 0.0, "ts": 100.0 + i}
            for i, v in enumerate(verdicts)]
    return {"config": {"flag_ledger": rows}}


def test_no_ledger_means_no_noise():
    assert fd.rejected_streak({}) == 0
    assert fd.note({}) == ""
    assert fd.note(_proj("rejected")) == ""


def test_two_consecutive_rejections_trigger_the_discipline():
    p = _proj("rejected", "rejected")
    assert fd.rejected_streak(p) == 2
    text = fd.note(p)
    assert "判错 2 次" in text
    assert "独立判据" in text and "同一个错法" in text


def test_accepted_resets_the_streak():
    p = _proj("rejected", "rejected", "accepted", "rejected")
    assert fd.rejected_streak(p) == 1
    assert fd.note(p) == ""


def test_duplicate_and_error_are_not_rejections():
    p = _proj("duplicate", "error", "duplicate")
    assert fd.rejected_streak(p) == 0
    assert fd.note(p) == ""


def test_surfaces_rejected_lists_distinct_surfaces_most_recent_first():
    rows = [
        {"v": "rejected", "surface": "search-form"},
        {"v": "rejected", "surface": "api-export"},
        {"v": "rejected", "surface": "search-form"},
    ]
    p = {"config": {"flag_ledger": rows}}
    assert fd.surfaces_rejected(p) == ["search-form", "api-export"]


def test_wiring_injects_the_note_and_debounces():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_flag_note = await _flag_discipline_note(project_id, project)" in src
    assert "instruction = f\"{_hint_mark(project_id, 'flag-discipline', _flag_note)}" in src
    i = src.index("async def _flag_discipline_note")
    block = src[i:i + 1200]
    assert "flag_discipline" in block and "_FLAG_NOTE_AT[pid] = now" in block


def test_verdicts_observed_counts_platform_receipts():
    assert fd.verdicts_observed({}) == 0
    assert fd.verdicts_observed(_proj("rejected", "accepted", "duplicate")) == 3
