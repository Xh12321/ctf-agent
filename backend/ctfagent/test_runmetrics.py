"""runmetrics（2026-12-24）：跨场次可比的"解题效率"口径。

## 为什么要这个工具

复盘里那串数字（0 动作会话 121,390 tok、静默尾巴 111.5 分钟、重复签名 14.9%）
是手写脚本一次性算出来的。手写脚本每换一道题就换一套口径，于是"这轮是不是比上轮好"
永远说不清 —— 机制改动的效果只能靠印象。这里把口径固定下来并测住。

## 本文件锁死

1. 签名重复分两档：严格（一字不差的重打）/ 宽松（数字归一后的同形）；
   只有严格那档能算"省下多少"，宽松那档把 `/p/1` 与 `/p/2` 算同形，不代表浪费；
2. 0 动作会话要单独算钱（那 23 个会话烧了 121,390 tok，却一条命令都没跑）；
3. 静默尾巴 = 最后一条活动 → last_active_at，按会话累加；
4. 对比基线时按方向判好坏（token/空隙/重复越低越好，flag 见得多越高越好）；
5. 日志已脱敏（`flag{***REDACTED***}`），只能数"看到旗"的次数，数不出真旗 ——
   想算 tok/旗 得自己 `--flags N`。
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("runmetrics", REPO / "tools" / "runmetrics.py")
rm = importlib.util.module_from_spec(_spec)
sys.modules["runmetrics"] = rm
_spec.loader.exec_module(rm)


def _log(task="t1", calls=1, out=100, first="2026-12-08T10:00:00Z",
         last="2026-12-08T10:10:00Z", args=None, text=None, error=None) -> dict:
    steps = [{
        "captured_at": first, "usage": {"output": out, "input": 10},
        "items": [{"kind": "tool_call", "name": "run_cmd", "args": args or {"command": "id"}}] * calls,
        "error": error or "",
    }]
    if text:
        steps.append({"captured_at": last, "usage": {"output": 0},
                      "items": [{"kind": "tool_result", "text": text}]})
    return {"session": {"task_code": task, "id": 1, "first_captured_at": first,
                        "last_active_at": last}, "steps": steps}


def _run(tmp_path, logs) -> dict:
    d = tmp_path / "logs"
    d.mkdir(exist_ok=True)
    for i, lg in enumerate(logs):
        (d / f"{i}.json").write_text(json.dumps(lg), encoding="utf-8")
    return rm.summarize(rm.load_logs(str(d)))


def test_counts_tokens_calls_and_zero_action_sessions(tmp_path):
    res = _run(tmp_path, [_log(calls=2, out=300), _log(calls=0, out=900)])
    assert res["sessions"] == 2
    assert res["calls"] == 2
    assert res["out_tok"] == 1200
    assert res["zero_action"] == 1
    assert res["zero_action_tok"] == 900        # 一条没跑却烧了 900 tok：这才是要治的那种会话


def test_strict_and_loose_duplicates_are_different_numbers(tmp_path):
    logs = [_log(calls=1, args={"command": "curl /p/1"}),
            _log(calls=1, args={"command": "curl /p/1"}),
            _log(calls=1, args={"command": "curl /p/2"})]
    res = _run(tmp_path, logs)
    assert res["dup_calls"] == 1                # 只有 /p/1 第二次是"重打"
    assert res["dup_loose"] == 2                # 数字归一后三条同形，但不都是浪费
    assert 0 < res["dup_ratio"] < 1


def test_gap_and_silent_tail_are_measured_in_minutes(tmp_path):
    lg = _log(first="2026-12-08T10:00:00Z", last="2026-12-08T10:30:00Z")
    lg["steps"].append({"captured_at": "2026-12-08T10:20:00Z", "items": []})
    res = _run(tmp_path, [lg])
    assert res["dead_min"] == 20.0              # 10:00 → 10:20 的空隙
    assert res["tail_min"] == 10.0              # 10:20 → 10:30 的静默尾巴


def test_gate_and_flag_markers_are_counted(tmp_path):
    text = "⚠ 端口形态未判定：10.0.0.5:8080\n⚠ 入口换装（自动记账）：…\nflag{***REDACTED***}"
    res = _run(tmp_path, [_log(text=text)])
    assert res["gates"].get("portform") == 1
    assert res["gates"].get("hostswap") == 1
    assert res["flag_seen"] == 1
    assert res["sessions_with_flags"] == 1


def test_compare_judges_direction(tmp_path):
    better = {"out_tok": 500, "dup_calls": 1, "flag_seen": 3, "sessions": 2}
    worse = {"out_tok": 900, "dup_calls": 4, "flag_seen": 1, "sessions": 2}
    rows = {k: v for k, _o, _n, v in rm.compare(better, worse)}
    assert rows["out_tok"] == "好"
    assert rows["dup_calls"] == "好"
    assert rows["flag_seen"] == "好"
    assert rows["sessions"] == "="             # 中性指标不判好坏


def test_empty_dir_is_not_a_crash():
    res = rm.summarize([])
    assert res["sessions"] == 0
    assert res["dup_ratio"] == 0.0
    assert res["zero_action"] == 0


def test_selftest_passes():
    assert rm.selftest() == 0


def test_paginated_logs_use_session_level_usage(tmp_path):
    """20/96 份归档日志只抓了第 1 页：step 级会少一半，必须用会话级合计。"""
    lg = _log(calls=1, out=100)
    lg["session"]["usage"] = {"output": 5000, "reasoning": 400, "input": 900,
                              "cache_read": 7000}
    lg["pagination"] = {"page": 1, "page_size": 50, "total": 120}
    res = _run(tmp_path, [lg])
    assert res["out_tok"] == 5000               # 不是 step 级的 100
    assert res["reas_tok"] == 400
    assert res["paginated_sessions"] == 1


def test_http_target_duplicates_are_counted_even_when_headers_differ(tmp_path):
    logs = [_log(args={"url": "http://h/", "headers": '{"A": 1}', "method": "GET"}),
            _log(args={"url": "http://h/?x=1", "headers": '{"A": 2}', "method": "GET"})]
    for lg in logs:
        lg["steps"][0]["items"][0]["name"] = "http_request"
    res = _run(tmp_path, logs)
    assert res["dup_calls"] == 0                # 严格签名：参数不同
    assert res["dup_target"] == 1               # 但打的是同一个目标


def test_paginated_sessions_do_not_inflate_the_silent_tail(tmp_path):
    """T-Vuls 的「111.5 分钟静默尾巴」全是页边界假象：完整抓取的会话尾巴都是 0。"""
    blind = _log(first="2026-12-08T10:00:00Z", last="2026-12-08T10:30:00Z")
    blind["pagination"] = {"page": 1, "page_size": 50, "total": 300}
    whole = _log(first="2026-12-08T11:00:00Z", last="2026-12-08T11:30:00Z")
    whole["steps"][-1]["captured_at"] = "2026-12-08T11:30:00Z"   # 末步就是收尾时刻
    res = _run(tmp_path, [blind, whole])
    assert res["tail_min"] == 0.0               # 不许把页边界算成静默
    assert res["tail_blind_sessions"] == 1
    assert res["paginated_sessions"] == 1
    assert res["steps_total"] == 301 and res["steps_captured"] == 2


def test_timeout_share_is_reported(tmp_path):
    cut = _log(first="2026-12-08T10:00:00Z", last="2026-12-08T10:12:00Z")
    cut["session"]["closed_reason"] = "timeout"
    ok = _log(first="2026-12-08T11:00:00Z", last="2026-12-08T11:02:00Z")
    ok["session"]["closed_reason"] = "compacted"
    res = _run(tmp_path, [cut, ok])
    assert res["timeout_sessions"] == 1
    assert res["timeout_min"] == 12.0
    assert res["span_min"] == 14.0


# ------------------------------------------------- 按题目简报分组（T-Vuls 那轮加的）
def _brief_log(brief: str, *, calls=1, out=100, name="run_cmd", args=None, round_no=1,
               first="2026-12-30T06:00:00Z", last="2026-12-30T06:10:00Z") -> dict:
    title = f"[ctf-agent 编排器 · 第 {round_no} 轮]\n\n## 题目简报\n{brief}"
    steps = [{"captured_at": first, "usage": {"output": out},
              "items": [{"kind": "tool_call", "name": name,
                         "args": args or {"command": "id"}}] * calls}]
    return {"pagination": {"total": 1}, "session": {"task_code": "t1", "id": 1, "title": title,
                                                    "first_captured_at": first,
                                                    "last_active_at": last}, "steps": steps}


def test_split_by_brief_groups_truncated_titles_together():
    """同一道题的题面在标题里会被截在不同位置 —— 分组必须把它们并到一起。"""
    logs = [_brief_log("对外仅有一个 URL 预览服务，请利用 SSRF 与中转代理访问内层。"),
            _brief_log("对外仅有一个 URL 预", out=50),
            _brief_log("A native loader unwraps a seeded pack", out=70, round_no=3)]
    rows = rm.split_by_brief(logs)
    assert len(rows) == 2, rows
    first = next(r for r in rows if r["brief"].startswith("对外仅有一个"))
    assert first["sessions"] == 2 and first["out_tok"] == 150
    # 展示用最长那份题面，不要用被截得最短的
    assert len(first["brief"]) > 10
    third = next(r for r in rows if r["brief"].startswith("A native"))
    assert third["rounds"] == [3] and third["passes"] == 1


def test_split_counts_report_flag_and_passes():
    logs = [_brief_log("题面一", name="report_flag", args={"flag": "f"}, round_no=2),
            _brief_log("题面一", name="report_flag", args={"flag": "g"}, round_no=5)]
    row = rm.split_by_brief(logs)[0]
    assert row["report_flag"] == 2
    assert row["rounds"] == [2, 5]       # 出现在第 2、5 遍
    assert row["passes"] == 2
    text = rm.render_split(rm.split_by_brief(logs), rm.attention_split(logs))
    assert "报旗" in text and "出现的遍" in text


def test_attention_split_separates_target_from_local():
    """打目标 vs 读盘：混在一起看会出现"调用很多但寸步未进"。"""
    logs = [
        _brief_log("题", calls=3, args={"command": "curl http://10.0.1.5/x"}),
        _brief_log("题", calls=2, args={"path": "FINDINGS.md"}, name="read_file"),
        _brief_log("题", calls=1, args={"command": "curl https://a.example.com/"}, ),
        _brief_log("题", calls=1, args={"command": "grep -r flag ."}),
    ]
    hit = rm.attention_split(logs)
    assert hit["target"] == 4          # 3 + 1
    assert hit["local"] == 3           # 2 读盘 + 1 grep
    assert 0.5 < hit["target_ratio"] < 0.6
    assert "碰到题的比例" in rm.render_split([], hit)
