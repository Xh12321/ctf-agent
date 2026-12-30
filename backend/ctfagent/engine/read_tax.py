"""切片税尺子/提示：同一文件被反复整份重读时，当场给模型一次提示。

实测（hideonbush1 的 423 个会话 / 1,305 次 read_file）：其中 649 次（50%）是
重复读同一个路径，最热的三份文件各被读 39 / 23 / 22 次。这些重读里大多数是
「同一条信息第二次铺到上下文里」——既花钱又挤掉别的观察。

这里只做两件事：
1. 按 (project, path) 记次数与窗口数（offset 区间），供尺子读；
2. 第 3 次读同一文件时**给一次**提示（之后不再骚扰），提示里给的是"怎么少读"，
   不是命令："要定位用 grep -n；要另一段用 offset/limit"。

## 第二档（2026-12-24）

第一档只有一句、而且**每个路径只给一次** —— 实测撞上了它的天花板：T-Vuls 那轮
`FINDINGS.md` 被读 **25 次**（同一份文件），第 3 次那句提示说完之后，后面 22 次连一个字都不会再说；
那一轮 `read_file` 占全部调用 33%、重复读 40%（hideonbush 是 41% / 50%）。
读到这里已经不是"忘了有 grep"，而是**在自己的笔记里打转**，需要换一句话说：

- 第 `HINT_AT`（3）次 → 第一档（原话术，不变）；
- 第 `ESCALATE_AT`（8）次 → 第二档，**每个路径也只一次**：先别读，先把"从它那儿已经确认的 3 条事实"
  写成一行，再决定要不要回看某一段。重读第 N 次不会让你多知道一件事；
- 中间 4–7 次仍然静默（提示太密会把指令挤爆，而且"再读一次"有时真的是合理的）。

窗口数（`offset` 不同）**不豁免**：换个 offset 还是同一份文件的第 N 次。

限制（必须记住）：
- 记忆是进程内的，进程重启即清零；跨进程调用史不在这里统计。
- 只统计成功读到的整份/切片，不统计失败；也不统计 run_cmd 里的 cat/sed。
- 只给提示，不拦、不截断、不改返回内容 —— 判断权仍在使用者。
"""
from __future__ import annotations

import threading

# (project_id, path) -> {"n": 读次数, "offsets": {offset, ...}, "hinted": bool}
_SEEN: dict[tuple[str, str], dict] = {}
_LOCK = threading.Lock()
HINT_AT = 3          # 第几次开始提示（第一档）
ESCALATE_AT = 8      # 第几次升级到第二档（"先别读，先写你已知的 3 条"）
HINT_ONCE = True     # 每个路径只提示一次
ESCALATE_ONCE = True # 第二档也是每个路径只一次

# 第二档话术：不再教"怎么少读"，而是要求"先写下来"。
ESCALATE_TEXT = (
    "⚠ 切片税（第二档）：{name} 你已读 {n} 次、横跨 {windows} 个片段 —— 这一步先别读。\n"
    "先把「从它那儿**已经确认**的 3 条事实」写成一行（写进你的结论/板上），再决定要不要回看某一段"
    "（`grep -n` 或换 offset）。重读第 {n} 次不会让你多知道一件事。"
)


def reset() -> None:
    """清空记忆（测试用）。"""
    with _LOCK:
        _SEEN.clear()


def bump(project_id, path, *, offset: int = 1) -> dict:
    """记一次读，返回 {"n": int, "windows": int, "hinted": bool}。"""
    key = (str(project_id or ""), str(path or ""))
    with _LOCK:
        rec = _SEEN.setdefault(key, {"n": 0, "offsets": set(), "hinted": False,
                                    "escalated": False})
        rec["n"] += 1
        rec["offsets"].add(int(offset or 1))
        return {"n": rec["n"], "windows": len(rec["offsets"]), "hinted": rec["hinted"]}


def hint(project_id, path, *, offset: int = 1, total: int = 0, window: int = 0) -> str:
    """返回要插进返回文本的提示；不需要提示时返回空串。

    `total` / `window` 只用来说清"这份文件有多少行、你这次取了多少行"，
    方便模型判断是该换段还是该 grep。
    """
    info = bump(project_id, path, offset=offset)
    if info["n"] < HINT_AT:
        return ""
    key = (str(project_id or ""), str(path or ""))
    name = str(path).rsplit("/", 1)[-1] or str(path)
    # 第二档先判：到 8 次就换一句"先别读、先写下来"。
    if info["n"] >= ESCALATE_AT:
        with _LOCK:
            rec = _SEEN.get(key)
            if rec is not None:
                if ESCALATE_ONCE and rec["escalated"]:
                    return ""
                rec["escalated"] = True
                rec["hinted"] = True
        return ESCALATE_TEXT.format(name=name, n=info["n"], windows=info["windows"])
    with _LOCK:
        rec = _SEEN.get(key)
        if rec is not None:
            if HINT_ONCE and rec["hinted"]:
                return ""
            rec["hinted"] = True
    bits = [f"⚠ 切片税：{name} 你已读 {info['n']} 次"]
    if total:
        bits.append(f"（全文 {total} 行，这次取了 {window} 行）")
    bits.append("——要定位就 `grep -n <关键词> " + str(path) + "` 只取命中行，"
                "要另一段就改 offset，别整份重读")
    return "".join(bits)


def stats() -> dict:
    """成绩单用：重读最多的路径。"""
    with _LOCK:
        rows = [
            {"path": p, "reads": r["n"], "windows": len(r["offsets"])}
            for (_, p), r in _SEEN.items() if r["n"] > 1
        ]
    rows.sort(key=lambda r: -r["reads"])
    with _LOCK:
        recs = list(_SEEN.values())
    total = sum(r["n"] for r in recs)
    escalated = sum(1 for r in recs if r.get("escalated"))
    # 重复读占比 = 1 - 不同路径数/总读次数（同一路径的第二次起都算重复）。
    repeat_ratio = (1.0 - (len(recs) / total)) if total > 0 else 0.0
    return {
        "read_calls": total, "repeated": len(rows), "top": rows[:5],
        "paths": len(recs), "escalated": escalated,
        "repeat_ratio": round(repeat_ratio, 3),
    }
