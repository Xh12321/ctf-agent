"""空转与"自造观测"检测（P45-4，借鉴 EnIGMA 的 soliloquizing 概念）。

## 两个现象（都有实测支撑）

1. **soliloquizing**（EnIGMA, ICML 2025 命名）：模型**不调用工具**、自己"回忆"或想象
   工具输出，然后在假观测上继续推理。在托管环境（看不到日志）尤其危险：
   没人能纠正它，它会沿着幻觉走几十轮。
2. **空转**：连续多轮既没有新图节点、也没有新发现，仍在原地换措辞重试。
   实测：托管那轮「IPTV 运维网」拿到 1 个 flag 后空转 42 分钟；
   bctf2026-24 单题 10 轮 0 flag。

## 判据（全部可解释、纯函数、可单测）

- **自造观测**：最近 N 条事件里，`thought` 出现"观测断言"（返回/输出/显示/我看到/
  the response shows…），但**此后再没有 tool 事件**，且断言里带具体状态码/长度/路径。
- **空转**：**≥4 轮**无进展，**且**最近 3 轮**没有任何 tool 调用**；
  或同一条命令重复 ≥3 次。

## P45-4 修正（2026-11-29，误报治理）

初版用「连续 2 轮无新增节点/发现」判空转，在 BCTF 第 4 轮实测里**误报 533 次**
（那一轮几乎每题都解出来了）—— 解题过程中"暂时没有新节点"是常态
（正在跑长命令 / 读源码 / 等响应），不是空转。

误报的代价是**主动打断**模型去换方向：往返数 +8%，bctf2026-38/31 两题明显变慢
（7.5→21.6 分、4.4→12.1 分）。

所以收紧为：
- `stalled` 判据加两个条件（≥4 轮无进展 **且** 最近 3 轮无 tool 调用）；
- 保留**精准**的两类：自造观测（实测 3 次命中，全是真幻觉）、重复命令（直接指向
  "该回读而不是重跑"）。
"""
from __future__ import annotations

import re
from typing import Any

# "观测断言"：像是转述工具输出，而不是计划
_CLAIM_RE = re.compile(
    r"(返回|响应|输出|回显|结果显示|看到|显示为|报错为|"
    r"status\s*[:=]?\s*\d{3}|HTTP/\d|Content-Length|"
    r"the\s+(?:response|output|server)\s+(?:shows|returns|returned)|"
    r"I\s+(?:see|observed|got))\b",
    re.I,
)
# 断言里带"具体数值/路径"才更像在编造观测（纯计划句不会带）
_CONCRETE_RE = re.compile(
    r"\b\d{3}\b|\b\d+\s*(?:bytes|B|字符|行)\b|/[-\w./]{3,}|"
    r"[0-9a-f]{16,}|\bflag\{",
    re.I,
)
_REPEAT_RE = re.compile(r"\s+")
_CMD_NOISE = re.compile(r"^(?:cd\s+\S+\s*&&\s*)", re.I)


def _text_of(ev: dict) -> str:
    payload = ev.get("payload")
    if isinstance(payload, dict):
        for k in ("message", "text", "content"):
            if payload.get(k):
                return str(payload[k])
        return ""
    return str(payload or "")


def _norm_cmd(cmd: str) -> str:
    s = _CMD_NOISE.sub("", str(cmd or "")).strip()
    return _REPEAT_RE.sub(" ", s)


def detect_soliloquy(recent: list[dict], *, min_turns: int = 2) -> dict | None:
    """连续 min_turns 轮只有 thought 没有 tool，且 thought 在断言观测 → 命中。"""
    tail = list(recent or [])[-40:]
    if not tail:
        return None
    since_tool: list[dict] = []
    for ev in reversed(tail):
        if str(ev.get("type") or "") == "tool":
            break
        if str(ev.get("type") or "") == "thought":
            since_tool.append(ev)
    if len(since_tool) < min_turns:
        return None
    claims = [_text_of(e)[:200] for e in since_tool if _CLAIM_RE.search(_text_of(e))]
    if not claims:
        return None
    concrete = [c for c in claims if _CONCRETE_RE.search(c)]
    if not concrete:
        return None
    return {
        "kind": "soliloquy",
        "thoughts_without_tool": len(since_tool),
        "evidence": concrete[0][:160],
    }


def detect_dead_turn(
    recent: list[dict], *, min_secs: float = 120.0, tail: int = 6,
    newest_first: bool = True,
) -> dict | None:
    """「耗时长、零动作」的回合 → 命中。

    ## 为什么（T-Vuls 96 份日志实测）

    23 个会话一条工具都没调，合计烧掉 121,390 out tok（占全部输出的 13.7%）；
    其中最大那个一回合思考了 18,476 tok / 61,898 字，正文只有 1,204 字，`stop_reason=stop`。
    这类回合在**事件流里完全隐形**：没跑工具 → 没有 tool 事件 → 下一回合的
    `_recent_events_rows` 看到的和上一回合一模一样，`detect_spin` 的
    "最近 N 轮没 tool" 也就永远等不到第 3 轮。

    所以要有 `turn_stat` 事件（`{tool_uses, secs, text_chars}`，每回合收口时写一条），
    这里只认它：**0 个动作 + 耗时 ≥ min_secs** 才算，连续几条就累计。

    注意顺序：`_recent_events_rows` 是 `ORDER BY ts DESC`（最新在前），所以默认
    `newest_first=True`；测试想按时间顺序传就设 False。
    """
    stats = [ev for ev in (recent or []) if str(ev.get("type") or "") == "turn_stat"]
    if not stats:
        return None
    window = max(1, int(tail))
    stats = stats[:window] if newest_first else list(reversed(stats[-window:]))
    dead = 0
    secs = 0.0
    for ev in stats:
        p = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
        try:
            t = float(p.get("secs") or 0)
        except (TypeError, ValueError):
            t = 0.0
        try:
            uses = int(p.get("tool_uses") or 0)
        except (TypeError, ValueError):
            uses = 0
        if uses == 0 and t >= float(min_secs):
            dead += 1
            secs += t
        else:
            break
    if not dead:
        return None
    return {"kind": "dead_turn", "turns": dead, "secs": secs}


def detect_spin(
    recent: list[dict], *, stalled_turns: int = 0, repeat_threshold: int = 3,
    min_stalled_turns: int = 4,
) -> dict | None:
    """空转：**只在证据充分时**才判定（P45-4 收紧版）。

    1. `stalled`：**≥4 轮**无进展，**且**最近 3 轮没有任何 tool 调用
       （说明模型根本没在干活，只是在原地推理）；
    2. `repeat`：同一条命令重复 ≥3 次（精准，且直接指向"该回读而不是重跑"）。

    `min_stalled_turns` 可调；设成 999 即完全关闭 stalled 判定。
    """
    tail = list(recent or [])[-60:]
    cmds: dict[str, int] = {}
    last_tool_pos = -1
    for idx, ev in enumerate(tail):
        if str(ev.get("type") or "") != "tool":
            continue
        last_tool_pos = idx
        p = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
        if str(p.get("tool") or "") != "run_cmd":
            continue
        c = _norm_cmd(str(p.get("command") or ""))
        if c:
            cmds[c] = cmds.get(c, 0) + 1
    worst = max(cmds.items(), key=lambda kv: kv[1]) if cmds else ("", 0)
    tail_no_tool = (len(tail) - last_tool_pos - 1) if last_tool_pos >= 0 else len(tail)
    if stalled_turns >= int(min_stalled_turns) and tail_no_tool >= 3:
        return {"kind": "stalled", "turns": int(stalled_turns),
                "no_tool_rounds": tail_no_tool,
                "repeat": worst[0][:120], "repeat_n": worst[1]}
    if worst[1] >= repeat_threshold:
        return {"kind": "repeat", "turns": int(stalled_turns),
                "repeat": worst[0][:120], "repeat_n": worst[1]}
    return None


def anti_spin_block(
    recent: list[dict], *, stalled_turns: int = 0,
    min_stalled_turns: int = 4,
) -> str:
    """给回合指令注入的"刹车"段（命中才返回，空串表示无需干预）。"""
    sol = detect_soliloquy(recent)
    spin = detect_spin(recent, stalled_turns=stalled_turns,
                       min_stalled_turns=min_stalled_turns)
    lines: list[str] = []
    dead = detect_dead_turn(recent)
    if dead:
        mins = dead["secs"] / 60.0
        if dead["turns"] >= 2:
            lines.append(
                f"⚠ 空转：已连续 {dead['turns']} 个回合只有思考、没有动作（合计 {mins:.1f} 分钟）。"
                "**本回合不许再写报告/复盘**：第一条消息必须是一个工具调用，"
                "正文 ≤ 120 字；要写总结就写进工作区文件，别写进回复。"
            )
        else:
            lines.append(
                f"⚠ 上一回合 0 个动作、耗时 {mins:.1f} 分钟：本回合第一件事是**动手**"
                "（一条命令或一个请求），说明文字 ≤ 120 字。"
            )
    if sol:
        lines.append(
            f"⚠ 自造观测嫌疑：最近 {sol['thoughts_without_tool']} 轮你没有调用任何工具，"
            f"却写出了带具体数值的“观测”（{sol['evidence']}）。"
            "**先跑一条命令/请求把这件事验证掉**，不要在这段推测上继续推理。"
        )
    if spin:
        if spin["kind"] == "repeat":
            lines.append(
                f"⚠ 空转：同一命令已重复 {spin['repeat_n']} 次（{spin['repeat']}）。"
                "把输出落盘后用 read_file 回读指定行，或换一种观测通道，不要原样重跑。"
            )
        else:
            lines.append(
                f"⚠ 空转：已连续 {spin['turns']} 轮没有新增节点/发现，"
                f"且最近 {spin.get('no_tool_rounds', 0)} 轮没调用任何工具。"
                "先 `resolve_intent` 把当前意图否证掉，再换一个战术族（见开放意图的调度分）。"
            )
    return "\n".join(lines)
