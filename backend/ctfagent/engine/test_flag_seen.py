"""候选旗记账（engine/flag_seen.py）：交旗回执的第二半。

账本补不出"平台多出来的那几面是哪几个"，但工具输出里其实留着一批没交过的候选值。
这里只锚定"记不记得住、对不对得上账本哈希、会不会替人做判断"三件事。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent import flag_ledger as fl  # noqa: E402
from backend.ctfagent.engine import flag_seen as fs  # noqa: E402

A = "flag{alpha-1}"
B = "flag{bravo-2}"


@pytest.fixture(autouse=True)
def _clean():
    fs.reset()
    yield
    fs.reset()


def test_hash_matches_the_ledger():
    """同一口径才谈得上对账：候选值的哈希必须等于账本里 `h` 的算法。"""
    fs.note("p1", [A])
    rows = fs.pending("p1")
    assert rows and rows[0]["h"] == fl.value_hash(A)


def test_new_values_are_counted_once():
    assert fs.note("p1", [A, B, A]) == 2
    assert fs.note("p1", [A]) == 0
    assert fs.stats()["p1"]["count"] == 2


def test_pending_skips_what_the_ledger_already_knows():
    fs.note("p1", [A, B])
    rows = fs.pending("p1", {fl.value_hash(A)})
    assert [r["h"] for r in rows] == [fl.value_hash(B)]


def test_pending_is_ordered_by_first_seen_and_capped():
    for i in range(9):
        fs.note("p1", [f"flag{{v{i}}}"], now=1000.0 + i)
    rows = fs.pending("p1")
    assert len(rows) == fs.MAX_SHOWN
    assert rows[0]["ts"] == 1000.0


def test_where_is_kept_but_can_be_filled_later():
    fs.note("p1", [A])
    fs.note("p1", [A], where="http http://10.0.171.18:80/api/flag")
    rows = fs.pending("p1")
    assert "10.0.171.18" in rows[0]["where"]


def test_projects_and_noise_are_independent():
    fs.note("p1", [A])
    fs.note("p2", [B])
    assert fs.pending("p1")[0]["h"] == fl.value_hash(A)
    assert fs.note("p1", []) == 0
    assert fs.note("", [A]) == 0
    assert fs.stats()["p2"]["count"] == 1


def test_cap_per_project():
    for i in range(fs.MAX_PER_PROJECT + 20):
        fs.note("p1", [f"flag{{x{i}}}"])
    assert fs.stats()["p1"]["count"] == fs.MAX_PER_PROJECT


def test_original_text_is_not_stored():
    """只存哈希：`stats()` 里不该出现旗原文。"""
    fs.note("p1", [A], where="run_cmd")
    assert A not in str(fs.stats())
    assert A not in str(fs.pending("p1"))
