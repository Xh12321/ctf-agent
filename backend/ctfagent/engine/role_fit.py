"""专项御主与题面不匹配：连说两次「本专项没可做的」，就别再问它了。

## 为什么（与具体题目无关）

实测（CourseCrack 第二轮）：这是一道纯 Web 题（Spring Boot + Vue），但监督层连续几轮
拉起的是**二进制专项御主**。那位御主每次都诚实地回答"简报里没有可执行文件/指令流/opcode，
本专项不下发方案"，于是那几轮监督**全部空转**（还占着 360s 的等待预算）。

它没有做错：错在**选谁来问**这一层。判据（`looks_like_served_binary`）扫的是整段简报，
而简报里混着通用的手法描述，很容易被一句话带偏；被带偏之后没有任何纠错回路。

## 做法（只做纠错回路，不改选人判据）

1. 认出"这一位在说自己没活干"（明确的拒绝语句），按 (项目, 专项) 计数；
2. **连续两次**就关掉该专项：之后这个项目不再用它的系统提示词（退回通用御主），
   并发一条 log 让人看得见；
3. 成功给过一次可用方案就清零（说明它确实能干活）。

不改的：`looks_like_served_binary()` 的判据（那是"选人"的事，另开改动），
以及任何与题目内容有关的判断 —— 这里只看御主的回复文本。
"""
from __future__ import annotations

import threading

# 「本专项没可做的」这一类回答的共同特征（都是拒绝/空转，不是给方案）
REFUSAL_MARKERS = (
    "没有可执行文件",
    "没有二进制",
    "没有任何已下载",
    "无法形成符合",
    "本专项不下发",
    "本专项继续绑定",
    "本专项不再",
    "不是本专项",
    "超出本专项",
    "没有可用的二进制事实",
)

DROP_AFTER = 2          # 连续几次拒绝之后关掉这个专项

_LOCK = threading.Lock()
# project_id -> {"streak": {role: n}, "off": {role: True}}
_STATE: dict[str, dict] = {}


def reset() -> None:
    with _LOCK:
        _STATE.clear()


def _rec(pid: str) -> dict:
    return _STATE.setdefault(pid, {"streak": {}, "off": {}})


def looks_like_refusal(text: object) -> bool:
    """这段御主回复是不是在说「本专项没可做的」？"""
    t = str(text or "")
    if not t.strip():
        return False
    return any(m in t for m in REFUSAL_MARKERS)


def disabled(project_id, role: str) -> bool:
    with _LOCK:
        return bool(_rec(str(project_id or ""))["off"].get(str(role or "")))


def observe(project_id, role: str, reply: object, *, usable: bool = True) -> str:
    """记一次御主回复。返回要写进 log 的一句话（不需要时为空串）。

    `usable=True` 表示这次拿到了可用方案 —— 即使文本里带着拒绝词，也算"它干了活"，清零。
    """
    pid = str(project_id or "")
    rl = str(role or "")
    if not pid or not rl:
        return ""
    if disabled(pid, rl):
        return ""
    with _LOCK:
        rec = _rec(pid)
        streak = rec["streak"]
        if usable and not looks_like_refusal(reply):
            streak[rl] = 0
            return ""
        n = int(streak.get(rl, 0)) + 1
        streak[rl] = n
        if n < DROP_AFTER:
            return ""
        rec["off"][rl] = True
    return (
        f"专项 `{rl}` 连续 {n} 次回答「本专项没有可做的」——本局停用它，"
        "改用通用御主（它的系统提示词不再带专项约束）。"
        "要恢复：`role_fit.reset()` 或换项目。"
    )


def state(project_id) -> dict:
    with _LOCK:
        rec = _rec(str(project_id or ""))
        return {"streak": dict(rec["streak"]), "off": [k for k, v in rec["off"].items() if v]}


__all__ = ["REFUSAL_MARKERS", "DROP_AFTER", "looks_like_refusal", "disabled",
           "observe", "state", "reset"]
