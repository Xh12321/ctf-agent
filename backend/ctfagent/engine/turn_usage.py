"""一个回合的**动作预算花在谁身上**：回合边界打一行读数（只报账，不算闸）。

## 为什么（来自真跑，不是推演）

hideonbush2 的「细管」那题（违禁货物 / 六关内容审查代理），工人会话 `11229897` 两步连在一起看：

- `#21`：`DLP /help 分片重组协议已完整到手。本回合 run_cmd 预算已被占满，我直接离线编写…投递脚本`
- `#30`：`…夺旗脚本 round233_deliver.py 写好了；因本回合唯一 run_cmd 预算已被并发读取 /help 的工人消耗，
  下一回合第一发直接执行该脚本即可收旗（已写入 NEXT_SLICE_RUN_ME.md）`

离整跑结束只剩 10 分钟，收旗脚本一次都没跑。也就是说：**同一路（project+run）里，工人先到先得，
把 lead 的收手动作挤到了"下一回合"**——而"下一回合"被更早的压缩/遍末吃掉。

现在这件事在日志里**完全看不见**：动作计数活在 `timebox_cap._COUNT` 里，只有 `(project, run)` 一个键，
被挡回去的才留一行；"这一回合的发数里谁用掉了几发"没有任何读数。

## 做什么 / 不做什么

- **做**：`bump()` 在工具包装层记一笔（能拿到 role），回合边界 `take_line()` 打出上一回合的分账并清零。
- **不做**：不改任何闸的判定、不改每回合的动作额度、不改并发/派工顺序。
  （用户口径：只加读数、不加闸；「谁先到先得」这件事本身要不要改，等读数攒出来再谈。）

## 判据

只数**会动目标的动作**（`ACTION_TOOLS`），读盘/写文/画图/交旗不数——那些不花目标侧预算。
`lead` 与 `工人*` 分开记；`research` 归到 lead 一侧（它是 lead 的辅助，不是并行抢预算的工人）。
"""
from __future__ import annotations

import threading
from collections import Counter

# 与 `timebox_cap.GATED_TOOLS` 保持同一族：这些才是"会动目标 / 会花预算"的动作。
ACTION_TOOLS = frozenset({
    "run_cmd", "http_request", "entry_probe", "interactive_session",
    "delegate", "sweep_host", "lan_sweep", "fscan_run",
    "payload_probe", "sensitive_api_probe", "oob_session",
    "channel_request", "relay_http",
})

_STATE: dict[tuple[str, str], dict] = {}
_LOCK = threading.Lock()


def _key(project_id, run_id) -> tuple[str, str]:
    return (str(project_id or ""), str(run_id or ""))


def _side(role: str) -> str:
    r = str(role or "").strip().lower()
    if r in ("", "lead", "research"):
        return "lead"
    return "工人"


def bump(project_id, run_id, role, tool) -> None:
    """记一笔动作。非动作工具直接返回（不数、不占内存）。异常一律吞掉。"""
    try:
        if str(tool or "") not in ACTION_TOOLS:
            return
        k = _key(project_id, run_id)
        with _LOCK:
            rec = _STATE.setdefault(k, {"n": 0, "by_side": Counter(), "by_tool": Counter(),
                                       "turns": 0, "zero": 0, "seen": False})
            rec["n"] += 1
            rec["seen"] = True
            rec["by_side"][_side(role)] += 1
            rec["by_tool"][str(tool)] += 1
    except Exception:
        pass


def stats(project_id, run_id) -> dict:
    with _LOCK:
        rec = _STATE.get(_key(project_id, run_id)) or {}
        return {"n": int(rec.get("n") or 0),
                "lead": int((rec.get("by_side") or {}).get("lead", 0)),
                "worker": int((rec.get("by_side") or {}).get("工人", 0)),
                "tools": dict(rec.get("by_tool") or {}),
                "turns": int(rec.get("turns") or 0),
                "zero": int(rec.get("zero") or 0),
                "seen": bool(rec.get("seen"))}


def line(project_id, run_id) -> str:
    """上一回合的分账。一个回合都还没走完就返回空串（"没发生"不刷日志）。"""
    st = stats(project_id, run_id)
    if not st["seen"]:
        return ""
    n = st["n"]
    tail = ""
    if st["turns"] >= 2 and st["zero"]:
        tail = (f"本跑至今 {st['turns'] + 1} 个回合里 **{st['zero']} 个零动作**"
                f"（{round(100.0 * st['zero'] / (st['turns'] + 1))}%）—— "
                "纯文本回合不碰目标，攒多了就是「方案写得很漂亮、一发没发」。")
    if n <= 0:
        return "🛈 回合用量读数：上一回合 **0 发动作**（纯文本回合）。" + tail
    tools = "、".join(f"{k} {v}" for k, v in
                     sorted(st["tools"].items(), key=lambda kv: -kv[1])[:4])
    head = (f"🛈 回合用量读数：上一回合 **{n} 发动作**"
            f"（lead {st['lead']} / 工人 {st['worker']}）")
    if tools:
        head += f"：{tools}"
    if st["worker"] and st["lead"] == 0:
        head += (" —— 这一回合的动作**全是工人发的**，lead 一次没上手；"
                 "动作预算按「这一路」合算时，工人先到先得会把 lead 的收手动作挤到下一回合。")
    elif st["worker"] > st["lead"]:
        head += (" —— 工人过了半；若收旗那一步排在「下一回合第一发」，"
                 "就要先看这里的额度是不是被侦察吃掉了。")
    else:
        head += "。"
    return head + tail


def take_line(project_id, run_id) -> str:
    """取上一回合的分账并清零（回合边界调用一次）。

    顺带把"这一回合是不是零动作"记进本跑的累计（`turns`/`zero`）——
    清零前必须先记，否则永远数不到。
    """
    out = line(project_id, run_id)
    k = _key(project_id, run_id)
    with _LOCK:
        rec = _STATE.get(k)
        if rec is not None and rec.get("seen"):
            rec["turns"] = int(rec.get("turns") or 0) + 1
            if int(rec.get("n") or 0) <= 0:
                rec["zero"] = int(rec.get("zero") or 0) + 1
    reset(project_id, run_id, keep_turns=True)
    return out


def reset(project_id=None, run_id=None, *, keep_turns: bool = False) -> None:
    """清零。`keep_turns=True` 时只清本回合的动作，保留整跑的 `turns`/`zero` 累计。"""
    with _LOCK:
        if project_id is None:
            _STATE.clear()
            return
        k = _key(project_id, run_id)
        rec = _STATE.get(k)
        if rec is None:
            return
        if keep_turns and (rec.get("turns") or rec.get("zero")):
            _STATE[k] = {"n": 0, "by_side": Counter(), "by_tool": Counter(),
                         "turns": int(rec.get("turns") or 0),
                         "zero": int(rec.get("zero") or 0), "seen": True}
        else:
            _STATE.pop(k, None)


__all__ = ["ACTION_TOOLS", "bump", "stats", "line", "take_line", "reset"]
