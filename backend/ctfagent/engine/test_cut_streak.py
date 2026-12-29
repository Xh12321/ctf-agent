"""同一条命令反复被砍断时的升级（2026-12-24）。

## 为什么

`tail_resume.cut_mid_action` 只会说一句"接着这一发往下"。但如果**同一条命令连着被砍**，
原样重放就是最坏选择：每回合再等一个完整超时、再把整段推理重做。T-Vuls 那轮的典型形态是
`python3 diagfuzz.py` 这类长扫描被墙钟砍掉 —— 96 份日志里 30 个会话以 timeout 关。

## 本文件锁死

1. 键是命令归一化后的指纹：**改参数就算另一条命令**（换 path 不是原样重放，不该升级）；
2. 30 分钟窗口外的账不算（换阶段了，别拿旧账压人）；
3. 只记"被砍"，普通失败（exit 1 / 连不上）不进这个账；
4. 第 1 次不给升级话术（由 `tail_resume` 本句负责），第 2 次"切成 ≤15s 采样"，
   ≥3 次"禁止再跑，换通道"；
5. 跑通即清账（`tools.run_cmd` 在 `exit_code != -1` 时 reset），免得跑通之后还被念叨。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import cut_streak as cs  # noqa: E402

CMD = "python3 diagfuzz.py --threads 8"


def test_first_cut_gets_no_escalation():
    assert cs.escalation(1, CMD) == ""
    assert cs.escalation(0, CMD) == ""


def test_second_cut_demands_sampling_not_replay(tmp_path):
    cs.note(tmp_path, CMD, "killed(exit=-1)", now=1000.0)
    n = cs.note(tmp_path, CMD, "killed(exit=-1)", now=1000.0 + cs.DEBOUNCE_SEC + 5)
    assert n == 2
    text = cs.escalation(n, CMD)
    assert "第 2 次被砍断" in text
    assert "≤15s" in text and "原样重放" in text


def test_third_cut_forbids_running_it_again(tmp_path):
    for i in range(3):
        n = cs.note(tmp_path, CMD, "killed(exit=-1)",
                    now=2000.0 + i * (cs.DEBOUNCE_SEC + 1))
    assert n == 3
    text = cs.escalation(n, CMD)
    assert "禁止再跑" in text and "换通道" in text


def test_different_arguments_are_a_different_command(tmp_path):
    cs.note(tmp_path, CMD, "killed(exit=-1)", now=3000.0)
    assert cs.count(tmp_path, CMD, now=3001.0) == 1
    assert cs.count(tmp_path, CMD + " --path=/a", now=3001.0) == 0


def test_whitespace_and_quoting_do_not_create_new_keys(tmp_path):
    cs.note(tmp_path, "python3   diagfuzz.py", "x", now=4000.0)
    assert cs.count(tmp_path, "python3 diagfuzz.py", now=4001.0) == 1
    assert cs.count(tmp_path, "'python3 diagfuzz.py'", now=4001.0) == 1


def test_old_streaks_expire(tmp_path):
    cs.note(tmp_path, CMD, "x", now=5000.0)
    assert cs.count(tmp_path, CMD, now=5000.0 + cs.WINDOW_SEC - 1) == 1
    assert cs.count(tmp_path, CMD, now=5000.0 + cs.WINDOW_SEC + 1) == 0
    # 过期后重新记，是从 1 开始，不是接着旧账
    assert cs.note(tmp_path, CMD, "x", now=5000.0 + cs.WINDOW_SEC + 2) == 1


def test_reset_clears_only_that_command(tmp_path):
    cs.note(tmp_path, CMD, "x", now=6000.0)
    cs.note(tmp_path, "curl -sI http://h/", "x", now=6000.0)
    cs.reset(tmp_path, CMD)
    assert cs.count(tmp_path, CMD, now=6001.0) == 0
    assert cs.count(tmp_path, "curl -sI http://h/", now=6001.0) == 1


def test_reset_without_store_is_a_noop(tmp_path):
    cs.reset(tmp_path, CMD)                       # 不能建出文件来
    assert not (tmp_path / cs.STORE_NAME).exists()


def test_store_is_capped(tmp_path):
    for i in range(cs._MAX_ENTRIES + 15):
        cs.note(tmp_path, f"cmd-{i}", "x", now=7000.0 + i * (cs.DEBOUNCE_SEC + 1))
    assert len(cs.load(tmp_path)) <= cs._MAX_ENTRIES


def test_loop_and_tools_are_wired():
    loop = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    i = loop.index("cut_streak as _cs")
    assert "cut_mid_action" in loop[max(0, i - 700):i]      # 只在被砍的分支里记账
    assert "escalation" in loop[i:i + 700]
    tools = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "cut_streak as _cs" in tools
    assert "!= -1" in tools                                # 跑通才清账


def test_same_turn_asking_twice_counts_once(tmp_path):
    """一个回合里 from 者与工人两条指令都会问一次 —— 不能把一次被砍记成两次。"""
    assert cs.note(tmp_path, CMD, "x", now=8000.0) == 1
    assert cs.note(tmp_path, CMD, "x", now=8000.5) == 1      # 防抖：不涨
    assert cs.note(tmp_path, CMD, "x", now=8000.0 + cs.DEBOUNCE_SEC + 1) == 2
