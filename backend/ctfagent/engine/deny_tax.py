"""把"谁拒绝的"分开数（2026-12-24）。

T-Vuls 那轮的复盘里，"拒绝"是一锅粥：**我们自己的越界闸**（`exec/guard.py` 返回
`GuardDecision(False, "拦截越界私网：…", "out_of_scope")`）、`needs_confirm` 的待确认，
以及**目标侧真的回 401/403/WAF**，在日志里都长得像"被拒绝"。
`agents/stoploss.classify_failure()` 更是只看关键词（`拦截` / `forbidden` …）就归成 `denied` ——
于是"我们拦了自己"会被算成"这条路被目标挡住了"，复盘时会得出相反结论：
**该松的是口径，不是闸**。

这里只做一件事：每次工具返回，按文本判一次"这是谁拒的"，分四类计数：

- `guard_scope`：我方越界闸（越界私网/公网、邻题 IP、平台域）；
- `guard_confirm`：需要人工确认（`needs_confirm`）；
- `target_denied`：目标侧 401/403/forbidden/WAF —— 这才是"手法被挡"；
- `target_blocked_other`：其它明确"被拦"的措辞（如 429/被限流）。

限制（必须记住）：
- 只看工具返回文本，不看 HTTP 状态码本身；判错时会落在"其它"里，不会静默。
- 只读数：不改任何闸的判定、不改 `stoploss` 的分类、不提示模型。
- 进程内记忆，重启清零；按项目分开。
"""
from __future__ import annotations

import re
import threading

_LOCK = threading.Lock()
# project_id -> Counter
_STATE: dict[str, dict] = {}

# 我方越界闸的措辞（`exec/guard.py` + `scope.py` 的 hint 都含"越界"或"拦截越界"）
_GUARD_SCOPE_RE = re.compile(
    r"越界|out[_ -]?of[_ -]?scope|只打当前入口|不是横向|平台托管域"
    r"|不在范围|不在作业范围|超出范围"
    # 内网可达性闸（`engine/intranet_reach` 一路）的措辞：本地 e2e 实测打 10.255.255.1
    # 返回的是这一句，里面既没有"越界"也没有"拦截"——第一版分类器当场漏掉了它。
    r"|只有内网线索|没有可达前置条件|再经该能力访问|先在已验证")
_GUARD_CONFIRM_RE = re.compile(r"需要确认|待确认|needs[_ ]confirm|确认后")
_TARGET_DENY_RE = re.compile(
    r"(?i)\b(401|403|unauthorized|forbidden|access denied|waf|blocked)\b|拦截页|被拦截")
_TARGET_OTHER_RE = re.compile(r"(?i)\b(429|too many requests|rate limit|限流)\b")

LABELS = ("guard_scope", "guard_confirm", "target_denied", "target_blocked_other")


def classify(text: str) -> str:
    """这一段工具输出是被谁拒的；认不出返回空串。纯函数。

    顺序要紧：**先认我方闸**，再认目标侧 —— 因为闸的措辞里也常带"拦截"，
    反过来就会把"我们拦了自己"记成"目标拒绝"（正是这一格要修的那个混淆）。
    """
    blob = str(text or "")
    if not blob:
        return ""
    if _GUARD_SCOPE_RE.search(blob):
        return "guard_scope"
    if _GUARD_CONFIRM_RE.search(blob):
        return "guard_confirm"
    if _TARGET_DENY_RE.search(blob):
        return "target_denied"
    if _TARGET_OTHER_RE.search(blob):
        return "target_blocked_other"
    return ""


def bump(project_id, text: str) -> str:
    """记一发（认不出就什么也不做）；返回判出来的类别，方便调用方测。"""
    label = classify(text)
    pid = str(project_id or "")
    if not label or not pid:
        return label
    with _LOCK:
        st = _STATE.setdefault(pid, {k: 0 for k in LABELS})
        st[label] = int(st.get(label, 0)) + 1
    return label


def stats(project_id) -> dict:
    pid = str(project_id or "")
    with _LOCK:
        st = _STATE.get(pid) or {}
        return {k: int(st.get(k, 0)) for k in LABELS}


def stats_many(project_ids) -> dict:
    agg = {k: 0 for k in LABELS}
    for pid in project_ids or []:
        for k, v in stats(pid).items():
            agg[k] += v
    return agg


def line(project_ids) -> str:
    """一行读数；两类都没有就不打（别拿"没发生"刷日志）。"""
    st = stats_many(project_ids)
    ours = st["guard_scope"] + st["guard_confirm"]
    theirs = st["target_denied"] + st["target_blocked_other"]
    if ours <= 0 and theirs <= 0:
        return ""
    return (f"🛈 拒绝读数：自家闸 {ours} 发（越界 {st['guard_scope']}、"
            f"待确认 {st['guard_confirm']}）；目标侧拒绝 {theirs} 发"
            f"（401/403 {st['target_denied']}、限流 {st['target_blocked_other']}）")


def reset(project_id=None) -> None:
    with _LOCK:
        if project_id is None:
            _STATE.clear()
        else:
            _STATE.pop(str(project_id or ""), None)
