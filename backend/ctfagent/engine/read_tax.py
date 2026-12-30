"""切片税尺子/提示：同一文件被反复整份重读时，当场给模型一次提示。

实测（hideonbush1 的 423 个会话 / 1,305 次 read_file）：其中 649 次（50%）是
重复读同一个路径，最热的三份文件各被读 39 / 23 / 22 次。这些重读里大多数是
「同一条信息第二次铺到上下文里」——既花钱又挤掉别的观察。

这里只做两件事：
1. 按 (project, path) 记次数与窗口数（offset 区间），供尺子读；
2. 第 3 次读同一文件时**给一次**提示（之后不再骚扰），提示里给的是"怎么少读"，
   不是命令："要定位用 grep -n；要另一段用 offset/limit"。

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
HINT_AT = 3          # 第几次开始提示
HINT_ONCE = True     # 每个路径只提示一次


def reset() -> None:
    """清空记忆（测试用）。"""
    with _LOCK:
        _SEEN.clear()


def bump(project_id, path, *, offset: int = 1) -> dict:
    """记一次读，返回 {"n": int, "windows": int, "hinted": bool}。"""
    key = (str(project_id or ""), str(path or ""))
    with _LOCK:
        rec = _SEEN.setdefault(key, {"n": 0, "offsets": set(), "hinted": False})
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
    with _LOCK:
        rec = _SEEN.get(key)
        if rec is not None:
            if HINT_ONCE and rec["hinted"]:
                return ""
            rec["hinted"] = True
    name = str(path).rsplit("/", 1)[-1] or str(path)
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
    total = sum(r["n"] for r in _SEEN.values()) if _SEEN else 0
    return {"read_calls": total, "repeated": len(rows), "top": rows[:5]}
