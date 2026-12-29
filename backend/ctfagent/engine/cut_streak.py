"""同一条命令被反复砍断时的升级：第 2 次不许原样重放，第 3 次换通道。

## 为什么（从 §10 的缺口来）

`tail_resume.cut_mid_action` 现在只会说一句"接着这一发往下"。可是如果**同一条命令连着被砍**，
原样重放就是最坏选择：每次都要再等一个完整超时，再把整段推理重做。T-Vuls 那轮
最典型的形态是 `python3 diagfuzz.py` 这类**长扫描**被墙钟砍掉，下一回合又原样跑一遍。

所以这里只做一件事：记住"这条命令被砍了几次"，把话术按次数升级 ——

| 次数 | 给模型的指令 |
|---|---|
| 1 | （`tail_resume` 那句：接着往下，慢就降超时/分片） |
| 2 | **不许原样重放**：先切成 ≤15s 的采样（`timeout 15s … | head -50`），或只读已有的 raw 文件 |
| ≥3 | **禁止再跑这条命令**：换观测通道（本地复现 / 分段 / 换工具 / 换面） |

## 口径

- 键：命令归一化后的 sha1（压空白、去引号）—— 改参数就算另一条命令，不升级；
- 窗口：30 分钟。超过就清零（换个阶段了，别拿旧账压人）；
- 存储：工作区 `cut_streaks.json`（与 `host_identity.json` 同级，一题一份，不跨题共享）；
- 只记"被砍"，**不记失败**：普通失败（exit 1、连不上）不进这个账。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time

STORE_NAME = "cut_streaks.json"
WINDOW_SEC = 1800.0
# 同一回合里 from者/工人两条指令都会问一次；不防抖就会把一次被砍记成两次。
DEBOUNCE_SEC = 30.0
_MAX_ENTRIES = 40

_WS = re.compile(r"\s+")


def key_of(command: object) -> str:
    """命令归一化后的短指纹（压空白、去两端引号）。"""
    text = _WS.sub(" ", str(command or "")).strip().strip("'\"")
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:16]


def _path(workspace_dir: object) -> str:
    return os.path.join(str(workspace_dir or "."), STORE_NAME)


def load(workspace_dir: object) -> dict:
    try:
        with open(_path(workspace_dir), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _save(workspace_dir: object, data: dict) -> None:
    path = _path(workspace_dir)
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1)
        os.replace(tmp, path)
    except OSError:
        pass


def _fresh(entry: dict, now: float) -> bool:
    try:
        last = float(entry.get("last") or 0)
    except (TypeError, ValueError):
        return False
    return now - last <= WINDOW_SEC


def count(workspace_dir: object, command: object, *, now: float | None = None) -> int:
    """这条命令在窗口内被砍过几次（只读，不记账）。"""
    now = time.time() if now is None else float(now)
    entry = load(workspace_dir).get(key_of(command)) or {}
    if not isinstance(entry, dict) or not _fresh(entry, now):
        return 0
    try:
        return max(0, int(entry.get("count") or 0))
    except (TypeError, ValueError):
        return 0


def note(workspace_dir: object, command: object, error: str = "",
         *, now: float | None = None, debounce: float = DEBOUNCE_SEC) -> int:
    """记一次"被砍"，返回累计次数（`debounce` 秒内重复调用不重复记）。"""
    now = time.time() if now is None else float(now)
    data = {k: v for k, v in load(workspace_dir).items()
            if isinstance(v, dict) and _fresh(v, now)}
    key = key_of(command)
    entry = data.get(key) if isinstance(data.get(key), dict) else {}
    try:
        prev = int(entry.get("count") or 0) if _fresh(entry, now) else 0
    except (TypeError, ValueError):
        prev = 0
    try:
        _last = float(entry.get("last") or 0) if _fresh(entry, now) else 0.0
    except (TypeError, ValueError):
        _last = 0.0
    if _last and (now - _last) < float(debounce or 0):
        return prev                                   # 同一回合里被问两次：只记一次
    data[key] = {
        "command": _WS.sub(" ", str(command or "")).strip()[:200],
        "count": prev + 1,
        "first": entry.get("first") or now,
        "last": now,
        "error": str(error or "")[:60],
    }
    if len(data) > _MAX_ENTRIES:                    # 只留最近的
        keep = sorted(data.items(), key=lambda kv: float((kv[1] or {}).get("last") or 0))
        data = dict(keep[-_MAX_ENTRIES:])
    _save(workspace_dir, data)
    return prev + 1


def reset(workspace_dir: object, command: object) -> None:
    """这条命令已经跑通了 —— 清掉它的账（其他命令不动）。"""
    if not os.path.exists(_path(workspace_dir)):
        return                                       # 没有账本就不用读盘
    data = load(workspace_dir)
    if key_of(command) in data:
        data.pop(key_of(command), None)
        _save(workspace_dir, data)


def escalation(n: int, command: object = "") -> str:
    """按次数给出升级话术（n<2 返回空串，因为第 1 次由 tail_resume 本句负责）。"""
    cmd = _WS.sub(" ", str(command or "")).strip()
    brief = cmd if len(cmd) <= 80 else cmd[:79] + "…"
    if n <= 1:
        return ""
    if n == 2:
        return (
            f"⛔ 这条命令已经**第 2 次被砍断**（`{brief}`）。原样重放第三次就是纯浪费："
            "改成**一次 ≤15s 的采样**（`timeout 15s … | head -50`、只打一个 path、只跑一个 wordlist 分片），"
            "或直接 `read_file` 读已有的 raw 输出；能落盘的长任务一律 `nohup … &` 后轮询。"
        )
    return (
        f"⛔⛔ 这条命令已连续 **{n} 次被砍断**（`{brief}`）：**禁止再跑它**。"
        "按顺序换通道：① 本地复现同一逻辑（把目标响应存成文件再离线跑）；"
        "② 拆成互不相干的小段，每段独立超时；③ 换一个工具/协议族看同一件事。"
        "如果这三条都走不通，把它写进死路并换面 —— 不要在它上面再花一个回合。"
    )


__all__ = ["STORE_NAME", "WINDOW_SEC", "DEBOUNCE_SEC", "key_of", "load", "count",
           "note", "reset", "escalation"]
