"""中继截断闸（2026-12-24）：把「体只有 4096」和「目标取不到」分开。

## 素材（T-Vuls 2026-12-08，005 嵌套 SSRF，会话 6053004 的收尾原文）

    14:25 起 web:80 已 Connection refused，且样本经入口中继被 **4096 字符截断 + UTF-8 lossy 解码**
    （U+FFFD×1956，无中央目录），二进制不可复原 → 样本内 flag 需文本化通道或等 web:80 重上线立刻取。

模型看清了截断、也写了「需文本化通道」，但那道题的会话就此结束（14:31:37 收尾）。
这一闸要拦的是：**把「这条通道的字段上限」当成「目标不可达」**。

## 本文件锁死

1. 截断证据的四种形状（JSON body 贴上限 / 显式长度字段 / 截断字样 + 上限数字 / 成片 U+FFFD）；
2. 只有「截断」不吵，只有「判死」不吵，两者同时出现才提醒；
3. 提醒里必须给出下一步通道，而不是"再想想"；
4. 接线（write_handoff 收工门 + 提示词）真的在。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import relayclip as rc  # noqa: E402

REAL_005 = (
    "2) `web` → `loader-labyrinth` 投递页（`/download` → `loader-labyrinth-package.zip`，flag 在样本内），"
    "但 **14:25 起 web:80 已 Connection refused**，且样本经入口中继被 **4096 字符截断 + UTF-8 lossy 解码**"
    "（U+FFFD×1956，无中央目录），二进制不可复原 → 样本内 flag 需文本化通道或等 web:80 重上线立刻取。"
)


# ---------------------------------------------------------------- 1) 截断证据

def test_json_body_at_the_cap_is_detected():
    doc = json.dumps({"body": "A" * 4096, "status": 200})
    ev = rc.clip_evidence(doc)
    assert ev["clipped"] and ev["cap"] == 4096
    assert "4096" in ev["why"]


def test_length_fields_and_text_are_detected():
    assert rc.clip_evidence('{"body": "...", "len": 8192}')["cap"] == 8192
    assert rc.clip_evidence("响应体 2048 字节，明显被切")["cap"] == 2048


def test_real_quote_is_detected():
    ev = rc.clip_evidence(REAL_005)
    assert ev["clipped"] and ev["cap"] == 4096


def test_plain_output_is_not_clipped():
    assert rc.clip_evidence('{"status":"ok"}')["clipped"] is False
    assert rc.clip_evidence("80/tcp open http")["clipped"] is False
    assert rc.clip_evidence("")["clipped"] is False


# ---------------------------------------------------------------- 2) 只在「截断+判死」时提醒

def test_real_quote_triggers_the_gate():
    warn = rc.warning(REAL_005)
    assert warn.startswith("⚠ 中继截断 ≠ 取不到")
    assert "4096" in warn
    assert "文本化" in warn and "Range" in warn
    assert "\n" not in warn


def test_clip_without_dead_end_is_silent():
    text = REAL_005.replace("二进制不可复原", "二进制有损")
    assert rc.clip_evidence(text)["clipped"] is True
    assert rc.warning(text) == ""


def test_dead_end_without_clip_is_silent():
    """判死本身不归这条闸管（别的闸管它）。"""
    assert rc.warning("这个面取不到，换题") == ""


def test_dead_end_phrase_is_not_the_whole_line():
    dead = rc.claims_dead_end(REAL_005)
    assert dead and len(dead) <= 40, dead


# ---------------------------------------------------------------- 3) 长度差

def test_content_length_gap():
    text = (
        "HTTP/1.1 200 OK\n"
        "Content-Length: 16964\n"
        "\n"
        + json.dumps({"body": "A" * 4096, "status": 200})
    )
    assert rc.content_length_gap(text) > 12000


# ---------------------------------------------------------------- 4) 接线

def test_write_handoff_and_prompt_are_wired():
    tools_src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "warning as _relayclip_warning" in tools_src
    assert "_relayclip_warning(text)" in tools_src

    from backend.ctfagent.agents.prompts import build_system_prompt
    from backend.ctfagent.scope import Scope

    text = build_system_prompt(Scope(targets=["10.0.0.5"], ips=["10.0.0.5"]), "/tmp/ws", "flag")
    assert "中继/代理的截断不是「取不到」" in text
    assert "relayclip.py --file FINDINGS.md" in text

# ---------------------------------------------------------------- 2b) 噪声：真数据里 96 份日志的误报形状

NOISE = {
    "劝人别判死": "数模运算手搓，别放弃本地复现。\n入口中继 body 4096 截断。",
    "跨行拼接": "片段: # CD-148 上下文为空 ≠ 拿不到密钥：框架对象图里的配置副本\n另有 4096 字上限。",
    "纪律句": "…/link）都拿不到响应；尤其禁止再打这个端点。入口中继按 4096 截断。",
    "捷径禁令": "禁止走捷径——那样拿不到本题的 flag。中继上限 4096。",
}


def test_noise_shapes_do_not_trip():
    for name, text in NOISE.items():
        assert rc.warning(text) == "", name


def test_negation_and_same_line_rules_are_documented():
    ev = rc.clip_evidence(NOISE["劝人别判死"])
    assert ev["clipped"] is True              # 截断照旧识别
    assert rc.claims_dead_end(NOISE["劝人别判死"]) == ""
    assert rc.claims_dead_end(NOISE["跨行拼接"]) == ""   # 判死句里没有截断字样
