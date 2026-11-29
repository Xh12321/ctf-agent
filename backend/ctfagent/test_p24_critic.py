"""P24-2 Critic 角色（证伪当前假设）的回归测试（2026-11-18）。

## 防的回归

1. **Critic 永远无工具**：它是旁路的怀疑者，绝不能写攻击图 ——
   `consult_critic` 必须走 `tools=False`（tools=True 会污染局面）。
2. **触发口径**：连续 N 轮无进展 / 空转方案数超限才请；一场最多 2 次；
   `critic_limit<=0` 关闭。
3. **解析不编造**：坏 JSON / 空回复必须返回保守默认（on_track + 空 steer），
   绝不能把解析失败当成"意见"注入下一轮。
4. **on_track 且无 steer 不注入**：Critic 没有可执行意见时不该占上下文。
5. **一次性注入**：critic_block 注入下一轮指令后必须清零，不能常驻成永久禁令。
6. **接入点存在**：loop.py 三处 stall 判定都要先升级、再 Critic、最后才暂停。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine.critic import (  # noqa: E402
    build_critic_prompt,
    critic_due,
    critic_enabled,
    critic_steer_block,
    parse_critic_reply,
)


# --------------------------------------------------------------------------
# 1. 无工具保证
# --------------------------------------------------------------------------

def test_consult_critic_uses_no_tools():
    """Critic 必须是 tools=False —— 它的猜测绝不能写进攻击图。"""
    src = (REPO / "backend/ctfagent/engine/critic.py").read_text(encoding="utf-8")
    assert "tools=False" in src, "consult_critic 未强制 tools=False"
    # 还要确认它走 query_text（无工具一次性查询），不是 PiSession(tools=True)
    assert "query_text(" in src


def test_critic_docstring_states_no_graph_write():
    """文档必须写明「不写攻击图」—— 这是与御主的职责边界。"""
    src = (REPO / "backend/ctfagent/engine/critic.py").read_text(encoding="utf-8")
    assert "不写攻击图" in src or "绝不写" in src


# --------------------------------------------------------------------------
# 2. 触发口径
# --------------------------------------------------------------------------

def test_critic_due_threshold():
    assert critic_due(no_progress=2, critic_limit=3) is False
    assert critic_due(no_progress=3, critic_limit=3) is True
    assert critic_due(idle_plans=3, critic_limit=3) is True


def test_critic_due_max_two_runs():
    """一场最多请 2 次：再多只是重复质疑，收益递减。"""
    assert critic_due(no_progress=99, critic_limit=3, already_ran=2) is False
    assert critic_due(no_progress=99, critic_limit=3, already_ran=1) is True


def test_critic_due_disabled():
    assert critic_due(no_progress=99, critic_limit=0) is False


def test_critic_enabled_default_and_toggle():
    assert critic_enabled({}) is True
    assert critic_enabled(None) is True
    assert critic_enabled({"critic_enabled": False}) is False
    assert critic_enabled({"critic_enabled": "off"}) is False


# --------------------------------------------------------------------------
# 3. 解析不编造
# --------------------------------------------------------------------------

def test_parse_critic_reply_good_json():
    r = parse_critic_reply(
        '{"verdict":"dead_end","repeated":["换 payload 变体"],'
        '"unexplored":["XXE"],"reason":"REJECTED 过","steer":"改测 XXE"}'
    )
    assert r["verdict"] == "dead_end"
    assert r["repeated"] == ["换 payload 变体"]
    assert r["steer"] == "改测 XXE"


def test_parse_critic_reply_markdown_wrapped():
    r = parse_critic_reply('好的：\n```json\n{"verdict":"salvageable","steer":"换观测通道"}\n```')
    assert r["verdict"] == "salvageable"
    assert r["steer"] == "换观测通道"


def test_parse_critic_reply_bad_json_is_conservative():
    """坏 JSON / 空回复 → 保守默认，不编造意见。"""
    for bad in ("", "完全不是 JSON", '{"verdict":"胡说"}', '{"verdict":123}'):
        r = parse_critic_reply(bad)
        assert r["verdict"] in ("on_track", "dead_end", "salvageable")
        if r["verdict"] == "on_track":
            assert r["steer"] == ""


def test_parse_critic_reply_invalid_verdict_falls_back():
    r = parse_critic_reply('{"verdict":"不是合法值","steer":"x"}')
    assert r["verdict"] == "on_track"


# --------------------------------------------------------------------------
# 4. on_track 且无 steer 不注入
# --------------------------------------------------------------------------

def test_steer_block_empty_for_on_track_no_steer():
    assert critic_steer_block({"verdict": "on_track", "steer": ""}) == ""
    assert critic_steer_block(None) == ""


def test_steer_block_includes_verdict_and_steer():
    block = critic_steer_block({
        "verdict": "dead_end",
        "repeated": ["重复动作A"],
        "unexplored": ["正交面B"],
        "reason": "依据",
        "steer": "改打 C",
    })
    assert "dead_end" in block
    assert "重复动作A" in block
    assert "正交面B" in block
    assert "改打 C" in block
    # 必须注明它没写图、仅供参考（防模型把 Critic 当权威覆盖图上事实）
    assert "以图为准" in block


# --------------------------------------------------------------------------
# 5. 一次性注入（注入后清零）
# --------------------------------------------------------------------------

def test_loop_clears_critic_block_after_injection():
    """注入下一轮指令后必须清零 —— 不能常驻成永久禁令。"""
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "critic_block=critic_block_pending," in src, "指令组装未注入 critic_block"
    assert 'critic_block_pending = ""' in src, "注入后没有清零"


# --------------------------------------------------------------------------
# 6. 接入点：先升级 → 再 Critic → 才暂停
# --------------------------------------------------------------------------

def test_loop_has_three_critic_sites_after_escalation():
    """三处 stall 判定都要有 Critic 钩子（升级用尽才请）。"""
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert src.count("_maybe_consult_critic(") >= 4, "Critic 钩子调用点不足（定义+3处）"
    # 每处 Critic 必须在升级失败（else）分支里，而不是替代升级
    assert "_critic = await _maybe_consult_critic(" in src
    # 有 fair-window 重置（给纠偏后的打法一个公平窗口）
    assert src.count("公平窗口") >= 3


def test_build_turn_instruction_accepts_critic_block():
    """回合指令模板必须真的能拼进 critic 块。"""
    from backend.ctfagent.agents.prompts import build_turn_instruction
    t = build_turn_instruction(
        turn=1, target="h", graph_summary="g", intents="i",
        critic_block="\n## 批评者复核意见\n- 本轮纠偏：改打 C",
    )
    assert "批评者复核意见" in t
    assert "改打 C" in t
    # 无 critic 块时模板也必须完整（占位符不能裸露）
    t2 = build_turn_instruction(turn=1, target="h", graph_summary="g", intents="i")
    assert "{critic_block}" not in t2
    assert "批评者" not in t2


def test_critic_prompt_builds_from_graph():
    """输入组装：图/意图/台账/卡住状况都要进 prompt。"""
    prompt = build_critic_prompt(
        graph={"nodes": [{"type": "vuln", "title": "文件读取", "severity": "high"}]},
        open_intents=[{"id": "i1", "strategy_key": "src::lfi", "description": "打 LFI",
                       "attempt_count": 2, "status": "active"}],
        ledger="- [REJECTED] gopher 走 SSRF",
        last_turn_summary="试了 5 种编码变体",
        stall_rounds=3,
        no_progress=4,
        stall_class="method",
    )
    assert "文件读取" in prompt
    assert "src::lfi" in prompt
    assert "REJECTED" in prompt
    assert "5 种编码变体" in prompt
    assert "4" in prompt  # no_progress
    assert "method" in prompt
