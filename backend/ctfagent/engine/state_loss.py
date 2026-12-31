"""工作区状态丢失 = 很可能换了个实例：当场说清楚，别拿旧值继续推理。

## 为什么（与具体题目无关）

实测（CourseCrack 第二轮，32 分钟）：中段实例被重建，后果连着三样一起坏——

- 在途工人被 `CancelledError`（三个步骤全是 CancelledError，板子上却还写"在途"）；
- 上一轮写下的 `evidence/*.txt` 全部变成"⛔ 不是文件"；
- 平台记分牌回零，但 `handoff.md` 里还写着"两个值仍被平台识别"。

模型于是花了十几分钟在"到底还剩几面、旧值还算不算"上对账 —— 而这些时间本来该去打新面。

## 判据（只看得到的东西，不猜）

**同一个路径，之前读到过内容，现在报"不是文件/不存在"** —— 这是"工作区被换掉"的
最硬信号（本地删除、tmp 清理、实例重建都长这样）。反过来，一个从来没读到过的路径
报了不存在，什么都不说明（那是正常的新路径），不能当信号。

给出提示时同时给三件可执行的事：①重取一次入口指纹判是不是新箱；②旧值一律按 stale；
③别在新箱上直接复交旧值（会被判错，还会污染错旗账本）。同一项目 30 分钟只说一次。

## 2026-12-31 补的第二件事：**读取落空**也要数（并进同一行读数，不新开提示）

hideonbush2 的 357 个会话里，`⛔ 不是文件` 出现 **114 次**；coursecrack 那轮 wrap_up 期
5 个 `loot/*.md` 连续落空（`11208912#31–#35`）。它和"读到过后来不见了"**不是一回事**：
落空包括"从来没写成功过"（工人写了没落盘、路径打错、被清），而这一类**从不**触发丢状态提示，
于是"以为写好的东西其实不在"在复盘里完全看不见。

所以：每次 `exists=False` 都记一次落空（路径去重另记个数），并进 `🛈 状态读数：` 这一行末尾；
**丢状态的那段提示文本一个字不改**（`lost` 判据不动：只有"读到过 → 现在不在"才算丢）。
"""
from __future__ import annotations

import threading
import time

GAP_SEC = 1800.0

_LOCK = threading.Lock()
# project_id -> {"ok": {path, ...}, "said": ts}
_STATE: dict[str, dict] = {}


def stats(project_id) -> dict:
    """给读数用：读到过的文件数、丢过几个、（丢过的）覆盖了几个。"""
    pid = str(project_id or "")
    with _LOCK:
        rec = _STATE.get(pid) or {}
        ok = rec.get("ok") or set()
        lost = rec.get("lost") or set()
        return {"ok": len(ok), "lost": len(lost),
                "miss": int(rec.get("miss") or 0),
                "miss_paths": len(rec.get("miss_paths") or ()),
                "first_lost_ts": float(rec.get("first_lost_ts") or 0.0),
                "last_lost_ts": float(rec.get("last_lost_ts") or 0.0)}


def stats_many(project_ids) -> dict:
    ok = lost = miss = miss_paths = 0
    first = last = 0.0
    for pid in project_ids or []:
        st = stats(pid)
        ok += st["ok"]
        lost += st["lost"]
        miss += st["miss"]
        miss_paths += st["miss_paths"]
        if st["first_lost_ts"] and (not first or st["first_lost_ts"] < first):
            first = st["first_lost_ts"]
        last = max(last, st["last_lost_ts"])
    return {"ok": ok, "lost": lost, "miss": miss, "miss_paths": miss_paths,
            "first_lost_ts": first, "last_lost_ts": last}


def line(project_ids) -> str:
    """一行读数；既没丢过东西、也没有读取落空，就不打（"没发生"不该刷日志）。"""
    st = stats_many(project_ids)
    if st["lost"] <= 0 and st["miss"] <= 0:
        return ""
    parts = []
    if st["lost"] > 0:
        span = (st["last_lost_ts"] - st["first_lost_ts"]) if st["first_lost_ts"] else 0.0
        parts.append(f"读到过 {st['ok']} 个文件，其中 **{st['lost']} 个后来不见了**"
                     f"（丢的时间跨度 {int(span)} 秒）—— 这多半是实例/工作区被重建，"
                     f"旧证据要按 stale 处理")
    elif st["ok"]:
        parts.append(f"读到过 {st['ok']} 个文件，没有「读过又不见」的")
    if st["miss"] > 0:
        parts.append(f"另有 **{st['miss']} 次读取落空**（`⛔ 不是文件`，覆盖 {st['miss_paths']} 个路径）"
                     f"—— 落空包括「从没写成功过」：先确认那份证据到底落没落盘，别当成读过")
    return "🛈 状态读数：" + "；".join(parts)


def reset() -> None:
    with _LOCK:
        _STATE.clear()


def _rec(pid: str) -> dict:
    return _STATE.setdefault(pid, {"ok": set(), "said": 0.0, "lost": set(),
                                   "miss": 0, "miss_paths": set()})


def observe(project_id, path: object, *, exists: bool, now: float | None = None,
            gap: float = GAP_SEC) -> str:
    """记一次"读到/没读到"；出现"读到过的文件没了"时返回提示文本。"""
    pid = str(project_id or "")
    key = str(path or "")
    if not pid or not key:
        return ""
    ts = time.time() if now is None else float(now)
    with _LOCK:
        rec = _rec(pid)
        if exists:
            rec["ok"].add(key)
            return ""
        # 落空记账：不管之前读没读到过都数（"从没写成功过"和"丢了"要分开看，见模块说明）
        rec["miss"] = int(rec.get("miss") or 0) + 1
        rec.setdefault("miss_paths", set()).add(key)
        if key not in rec["ok"]:
            return ""                     # 从没读到过：不是"丢状态"信号（判据不动）
        rec["lost"].add(key)
        if not rec.get("first_lost_ts"):
            rec["first_lost_ts"] = ts
        rec["last_lost_ts"] = ts
        if rec["said"] and (ts - float(rec["said"])) < float(gap):
            return ""
        rec["said"] = ts
        lost = len(rec["lost"])
    name = key.rsplit("/", 1)[-1] or key
    return (
        f"⚠ 工作区状态丢了：{name} 之前读到过内容，现在不在了"
        f"（本局已丢 {lost} 个文件）。这通常意味着**实例/工作区被重建**，或者本地被清过。"
        "动手之前先做三件：①用一条只读请求重取入口指纹（banner/版本号/首页 hash）判断是不是新箱；"
        "②旧证据里的旗值、token、objectKey、分片列表一律按 **stale** 处理，别直接当已确认；"
        "③先验证一条最便宜的已确认结论是否还成立（比如已接受的旗再交一次看回执），再决定复用哪些。"
        "不要在新箱上直接复交旧值 —— 那个会被判错，还会污染错旗账本。"
    )


def lost_paths(project_id) -> list[str]:
    with _LOCK:
        rec = _STATE.get(str(project_id or ""))
        return sorted(rec["lost"]) if rec else []


__all__ = ["GAP_SEC", "observe", "lost_paths", "reset"]
