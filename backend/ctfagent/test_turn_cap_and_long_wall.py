"""回合闸/长命令墙钟按实测收紧（2026-12-10 审计 R6）。

## 依据（四局实测，不是估算）

用跑过的四局数据库统计「相邻两次 `status` 事件（回合边界）的间隔」：

| 局 | 回合数 | 中位 | 最长 | 撞 900s 闸的回合 |
|---|---|---|---|---|
| p87run | 15 | 93 s | **907 s** | 1 |
| p89run | 17 | 25 s | **909 s** | 2（686/909） |
| p90run | 12 | 42 s | 741 s | 2（705/741） |
| p91run | 4 | 388 s | **907 s** | 1 |

日志原话：`本轮已满 900s，强制收口以让御主开口。`
撞闸回合一收口，本回合没跑完的派工全部作废 —— 首遍 20 分钟里一次就白掉 75%。

同时 p91run 出现过 246 s / 132 s 的静默窗口，其中 132 s 那条是
`timeout 400 python3 scan.py … tools/dirsearch/db/dicc.txt`：
**单个长命令吃掉回合**是撞闸的直接原因，而 `cmd_long_wall_timeout` 原来是 1800 s，
比首遍预算还长。

## 本文件锁死

1. `turn_must_close_sec = 420`（7 分钟），且必须小于首遍预算；
2. `cmd_long_wall_timeout = 360`（6 分钟），长命令不该超过一个回合；
3. `pass_has_room_for_turn()`：本遍剩余不足一个回合就别开新回合；
4. loop 里这条判断只在 CTF 时钟 + 首遍生效（二/三遍是专门给难题的，不设这个限制）。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.config import settings  # noqa: E402
from backend.ctfagent.project_status import pass_has_room_for_turn  # noqa: E402


def test_turn_cap_is_seven_minutes():
    assert int(settings.turn_must_close_sec) == 420


def test_turn_cap_fits_inside_first_pass():
    assert int(settings.turn_must_close_sec) < int(settings.runtime_hard_stop_sec)


def test_long_command_wall_fits_inside_a_turn():
    """一条长命令不该比一个回合还长，否则结果永远等不到。"""
    assert int(settings.cmd_long_wall_timeout) <= int(settings.turn_must_close_sec)


def test_long_command_wall_backgrounds_over_six_minutes():
    assert int(settings.cmd_long_wall_timeout) == 360


# ---------------------------------------------------------------- 剩余预算判定

def test_no_room_when_remaining_shorter_than_a_turn():
    # 首遍 1200s，已跑 950s，剩 250s < 420s 的一个回合 → 不该再开
    assert pass_has_room_for_turn(950, 1200, 420) is False


def test_room_when_enough_left():
    assert pass_has_room_for_turn(700, 1200, 420) is True
    # 正好够一个回合（剩 420s）→ 允许
    assert pass_has_room_for_turn(780, 1200, 420) is True


def test_unlimited_budget_always_has_room():
    assert pass_has_room_for_turn(10**6, 0, 420) is True
    assert pass_has_room_for_turn(10**6, -5, 420) is True


def test_zero_need_degrades_to_any_remaining():
    assert pass_has_room_for_turn(1199, 1200, 0) is True
    assert pass_has_room_for_turn(1200, 1200, 0) is False


def test_bad_inputs_fail_open():
    assert pass_has_room_for_turn("x", 1200, 420) is True


# ---------------------------------------------------------------- 接线

def test_loop_uses_room_check_before_starting_turn():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    seg = src[src.index("while pause_reason is None and ("):]
    seg = seg[:4000]      # 回合循环开头这一段（含预算耗尽与剩余判定）
    assert "pass_has_room_for_turn" in seg, "回合循环没接剩余预算判定"
    assert "不再开新回合" in seg
    # 只对首遍 + CTF 时钟生效
    assert "pass_n <= 1" in seg
    assert "ctf_clocks" in seg


def test_runner_long_wall_default_is_used():
    from backend.ctfagent.exec import runner as runner_mod
    assert float(runner_mod._class_wall_timeout(
        "nmap -p- 10.0.0.1")) == float(settings.cmd_long_wall_timeout)

def test_room_check_skipped_when_turn_cap_larger_than_pass():
    """回归（2026-12-11 实测事故）：turn_must_close_sec=900 而本遍只给 600 时，
    剩余时间永远"不够一个回合"，若照用就会一个回合都不开、直接空转收尾
    （实测三题 98 秒全部 stopped、turns=0）。所以必须先判 turn_cap < runtime_hard。
    """
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    seg = src[src.index("while pause_reason is None and ("):][:5000]
    assert "_turn_cap < float(runtime_hard or 0)" in seg, "缺少「回合闸 < 本遍预算」守卫"
    # 守卫必须在调用之前
    i_guard = seg.index("_turn_cap < float(runtime_hard or 0)")
    i_call = seg.index("pass_has_room_for_turn(")
    # 2026-12-12：need_sec 不再用回合闸全长，改用"最小有用回合"
    assert "turn_min_useful_sec" in seg, "need_sec 又变回回合闸全长了（会让每遍白扔 420s）"
    assert i_guard < i_call


def test_room_helper_still_allows_when_cap_fits():
    # 回合闸 420 < 本遍 600，已跑 30 秒 → 还有 570 秒，够一个回合
    assert pass_has_room_for_turn(30, 600, 420) is True
    # 已跑 300 秒，只剩 300 秒 → 不够，应该收口
    assert pass_has_room_for_turn(300, 600, 420) is False


def test_need_sec_is_min_useful_not_full_turn_cap():
    """回归（2026-12-12 审计核验）：need_sec 必须是"最小有用回合"，不是回合闸全长。

    旧行为：首遍 600s、回合闸 420s → 跑到 180s 就不许再开回合（白扔 420s）。
    新行为：跑到 420s 仍可开回合（剩 180s 足够一次工具调用 + 一次模型往返）。
    """
    from backend.ctfagent.project_status import pass_has_room_for_turn
    assert pass_has_room_for_turn(300, 600, 420) is False   # 旧判据
    assert pass_has_room_for_turn(300, 600, 180) is True    # 新判据
    assert pass_has_room_for_turn(420, 600, 180) is True    # 正好剩 180s 也算够
    assert pass_has_room_for_turn(480, 600, 180) is False   # 只剩 120s 才放弃


def test_min_useful_is_180_by_default():
    from backend.ctfagent.config import settings
    assert int(settings.turn_min_useful_sec) == 180
    assert int(settings.turn_min_useful_sec) < int(settings.turn_must_close_sec)
