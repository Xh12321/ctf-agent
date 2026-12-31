"""lead 面上的"搬运动作"读数（2026-12-24）。

T-Vuls 那轮的结构是 **lead:工人 = 8.0:1**（分析见 `T-VULS-LOG-ANALYSIS-2026-12-30.md` §5），
而 `lead_tool_compact` 默认 **False** —— 也就是说 lead 拿着和工人一样宽的工具表，
其中 `payload_probe` / `sensitive_api_probe` / `interactive_session` / `sweep_host` /
`fscan_run` / `lan_sweep` 这些**本该工人干**的重活它也都能直接干。
那一份 `_LEAD_COMPACT_KEEP` 名单已经写好、开关也接上了，但**没有人量过"关着到底多花了多少"**。

这里只量四件事（都是调用次数，不是耗时）：

- lead 的总调用数；
- 其中**同一动作重复**的次数（工具 + 归一化入参完全一样，第二次起算重复）；
- 重复占比；
- 工人的总调用数（做分母，看 lead 是不是在做工人的活）。

限制（必须记住）：
- 进程内记忆，重启清零；按项目分开。
- 只看"同参重复"，看不出"语义重复"（换个路径读同一份结论不算）。
- **只读数**：不改工具表、不动 `lead_tool_compact`、不给任何提示。
"""
from __future__ import annotations

import json
import threading
from collections import Counter

_LOCK = threading.Lock()
# project_id -> {"lead": n, "lead_repeat": n, "worker": n, "sigs": {sig: n}}
_STATE: dict[str, dict] = {}

LEAD_ROLES = frozenset({"lead", "melchior", "main", ""})   # 空角色 = 主控（e2e 里就是 lead）

# `lead_tool_compact` 打开后会从 lead 面上拿掉的那些"本该工人干"的重活
# （对应 `agents/tools.py` 的 `_LEAD_COMPACT_KEEP` 的补集）。这里单独列一份是**读数**用的，
# 不参与裁剪；测试里会核对它与 `agents.tools` 的那份名单一致，改了那边这里会红。
HEAVY_TOOLS = frozenset({
    "payload_probe", "sensitive_api_probe", "interactive_session",
    "sweep_host", "fscan_run", "lan_sweep", "channel_request", "relay_http",
    "entry_probe",
})
# 注：本地核对过——`ACTION_TOOL_NAMES` 减去 `_LEAD_COMPACT_KEEP` 正好是这 9 个
# （`oob_session` 不在 ACTION 名单里，所以不算；`entry_probe` 会被裁掉，所以算）。
# 测试 `test_heavy_set_matches_what_lead_compact_removes` 钉住这个等式。
QUANT = 40          # 读数里调用数向下取整到 40，避免每发都变、每发都打
PCT_QUANT = 10      # 重复占比向下取整到 10%
TOOL_QUANT = 10     # 工具分解里的计数向下取整到 10


def _sig(tool: str, args) -> str:
    """归一化签名 = 工具 + **整份入参**的稳定 JSON（截断 240 字）。

    为什么不用"只看 command/url/path"：`read_file` 换 `offset` 读另一段时路径一样，
    但那不是"同一发动作重复"（真正重复的是完全相同的调用）。第一版图省事只看路径，
    本地测试当场把 3 次读同一文件不同 offset 算成了 3 次重复 —— 那会把 lead 的重复率吹高。
    """
    a = args if isinstance(args, dict) else {}
    try:
        blob = json.dumps(a, ensure_ascii=False, sort_keys=True)
    except Exception:
        blob = str(a)
    return f"{tool}|{blob[:240]}"


def bump(project_id, role: str, tool: str, args) -> None:
    """记一发调用（只计数，不返回任何文本 —— 读数由 `stats()`/`lead_line()` 在回合边界出）。"""
    pid = str(project_id or "")
    if not pid:
        return
    r = str(role or "").strip().lower()
    name = str(tool or "")
    sig = _sig(name, args)
    with _LOCK:
        st = _STATE.get(pid)
        if st is None:
            st = {"lead": 0, "lead_repeat": 0, "worker": 0, "sigs": {}, "tools": Counter()}
            _STATE[pid] = st
        if r in LEAD_ROLES:
            st["lead"] += 1
            st["tools"][name] += 1
            seen = st["sigs"].get(sig, 0)
            if seen:
                st["lead_repeat"] += 1
            st["sigs"][sig] = seen + 1
        else:
            st["worker"] += 1


def stats(project_id) -> dict:
    pid = str(project_id or "")
    with _LOCK:
        st = _STATE.get(pid) or {"lead": 0, "lead_repeat": 0, "worker": 0}
        lead = int(st["lead"])
        rep = int(st["lead_repeat"])
        return {
            "lead": lead,
            "lead_repeat": rep,
            "worker": int(st["worker"]),
            "repeat_pct": (100.0 * rep / lead) if lead else 0.0,
            "ratio": (lead / st["worker"]) if st["worker"] else None,
            "tools": dict(st.get("tools") or {}),
            "heavy": sum(int(n) for t, n in (st.get("tools") or {}).items()
                         if t in HEAVY_TOOLS),
        }


def stats_many(project_ids) -> dict:
    """把一组项目（父 + 所有子题）的计数合起来 —— lead 调用记在**子题**的 project_id 上，
    只读父项目会让读数永远是 0（本地第一次跑就是这么空的）。"""
    agg = {"lead": 0, "lead_repeat": 0, "worker": 0, "heavy": 0, "tools": Counter()}
    for pid in project_ids or []:
        st = stats(pid)
        agg["lead"] += int(st["lead"])
        agg["lead_repeat"] += int(st["lead_repeat"])
        agg["worker"] += int(st["worker"])
        agg["heavy"] += int(st.get("heavy") or 0)
        agg["tools"].update(st.get("tools") or {})
    lead = agg["lead"]
    rep = agg["lead_repeat"]
    agg["repeat_pct"] = (100.0 * rep / lead) if lead else 0.0
    agg["ratio"] = (lead / agg["worker"]) if agg["worker"] else None
    return agg


def _fmt(n: int, *, small_exact: bool = True) -> str:
    """小于一档就写精确值（否则小样本会印成"≈0 发"），超过就向下取整到 `QUANT`。"""
    if small_exact and n < QUANT:
        return str(n)
    return f"≈{int(n // QUANT) * QUANT}"


def lead_line_many(project_ids) -> str:
    """同 `lead_line()`，但把父 + 子题的计数合起来。"""
    st = stats_many(project_ids)
    if st["lead"] <= 0:
        return ""
    q_pct = int(st["repeat_pct"] // PCT_QUANT) * PCT_QUANT
    tail = f"；工人 {_fmt(st['worker'])} 发"
    if st["ratio"] is not None and st["worker"]:
        tail += f"（lead:工人 ≈ {st['ratio']:.1f}:1）"
    # 工具分解：只列 lead 面 top-3，计数向下取整到 `TOOL_QUANT`（否则每发都变、每发都打）。
    tools = Counter(st.get("tools") or {})
    top = []
    for name, n in tools.most_common():
        q = int(n // TOOL_QUANT) * TOOL_QUANT
        if q <= 0:
            continue
        top.append(f"{name} ≈{q}")
        if len(top) >= 3:
            break
    if top:
        tail += "；top " + "、".join(top)
    heavy = int(st.get("heavy") or 0)
    if heavy > 0:
        hq = _fmt(heavy)
        tail += f"；重活 {hq} 发（" + "、".join(
            f"{name} {int(n)}" for name, n in tools.most_common() if name in HEAVY_TOOLS)[:80] + "）"
    return (f"🛈 lead 读数：lead 调用 {_fmt(st['lead'])} 发"
            f"（同参重复 {_fmt(st['lead_repeat'])} 发、≈{q_pct}%）{tail}")


def lead_line(project_id) -> str:
    """单个项目的读数（等价于 `lead_line_many([project_id])`）。"""
    return lead_line_many([project_id])


def reset(project_id=None) -> None:
    with _LOCK:
        if project_id is None:
            _STATE.clear()
        else:
            _STATE.pop(str(project_id or ""), None)
