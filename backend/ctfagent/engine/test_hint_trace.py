"""提示可观测：这一回合注入了哪几条提示，必须能读出来。

## 一句话

「日志里 grep 得到」≠「模型看见了」≠「照做了」。以前三种情况在日志里长得一样：
没注入、注入了没照做、注入了照做。这里只解决最前面那一刀：**把注入这件事记成一行**。

断言：

1. `mark()` 原样返回提示文本（调用方 `instruction = f"{_hint_mark(...)}..."` 不能改语义）；
2. 同一回合同一 key 只算一次，字数取最长的那次；
3. 每个项目各记一份，`take()` 取空后不残留（否则下一回合会复读上一回合的提示）；
4. 空项目 / 空 key / 没提示时返回原文本、且不产生日志行；
5. loop 里真的在拼指令处包了 `_hint_mark`，且回合开场打了那行日志。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import hint_trace as ht  # noqa: E402


def setup_function(_fn):
    ht.reset()


def test_mark_returns_text_unchanged():
    text = "⏱ 本回合预算约 600 秒"
    assert ht.mark("p1", "budget", text) is text
    assert ht.mark("p1", "budget") == ""


def test_take_dedupes_same_key_and_counts_chars():
    ht.mark("p1", "tail-resume", "abcdef")
    ht.mark("p1", "tail-resume", "abcdefgh")     # 同 key 再来一次 → 仍一条，取最长
    ht.mark("p1", "entry-drift", "xy")
    items = ht.take("p1")
    assert [k for k, _ in items] == ["tail-resume", "entry-drift"]
    assert dict(items)["tail-resume"] == 8
    # 取空后不残留：否则下一回合会把上一回合的提示再报一遍
    assert ht.take("p1") == []


def test_projects_are_isolated():
    ht.mark("p1", "budget", "a")
    ht.mark("p2", "tooling-cost", "bb")
    assert [k for k, _ in ht.take("p1")] == ["budget"]
    assert [k for k, _ in ht.take("p2")] == ["tooling-cost"]


def test_empty_inputs_are_noise_free():
    assert ht.mark("", "budget", "x") == "x"
    assert ht.mark("p1", "  ", "x") == "x"
    assert ht.take("") == []
    assert ht.line([]) == ""
    assert ht.line([("", 3)]) == ""


def test_line_names_keys_and_total_chars():
    text = ht.line([("budget", 100), ("entry-drift", 200)])
    assert text.startswith(ht.LINE_PREFIX)
    assert "budget" in text and "entry-drift" in text and "300 字" in text
    # 超过上限时收成"等 N 条"，不把一行写成一屏
    many = [(f"k{i}", 1) for i in range(ht.MAX_KEYS + 3)]
    line = ht.line(many)
    assert f"等 {len(many)} 条" in line


def test_loop_marks_each_hint_and_emits_one_line():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    for key in ("tail-resume", "entry-drift", "tooling-cost", "flag-discipline"):
        assert f"_hint_mark(project_id, '{key}'" in src, key
    i = src.index("_hint_line = _ht.line(_ht.take(project_id))")
    assert '"message": _hint_line' in src[i:i + 300]
