"""入口集合漂移：平台把本题的入口搬到别的 IP/端口时，替模型当场算清「旧地址作废」。

## 为什么（与具体题目无关，只看入口集合）

`host_identity` 的键是 `host:port`。**入口换 IP 就是换了一把新键**：旧键不会"换装"，
新键只会"首次登记"。所以"这台机器换装了"永远抓不到"我的入口搬家了"。

2026-12 那一轮的真实形状：5/7 道题的入口在 10 分钟内被平台换掉，
"越界/邻题"提示因此出现 144 次；其中一道题在旧地址上继续推理了 **33 个回合**，
另一道题按旧入口清单重新核对到收工为止。这些都不是"打不动"，是**不知道脚下的地址已经不属于自己**。

## 做法

- 每回合取平台给的入口集合（`entry_fingerprint.project_entry_addrs`，`host:port` 形态）；
- 与工作区里上一次的快照对比，只在**发生变化**时给一行话；
- 话术只讲这件事：新地址、旧地址作废、旧结论按 stale 处理、先在新地址取一次指纹再接力；
- 快照立即更新 —— 同一次变更不会每回合复读。

## 口径

- 只比集合，不比顺序；`host` 小写、端口规范化；
- 第一次（没有快照）不说话，只落快照；
- 本次集合为空时说话但**不覆盖**旧快照（平台偶发没给入口，不该把记忆抹掉）；
- 存储：工作区 `entry_addrs.json`（与 `host_identity.json` 同级，一题一份，不跨题共享）。
"""
from __future__ import annotations

import json
import os
from typing import Iterable

STORE_NAME = "entry_addrs.json"


def norm(addrs: Iterable[object]) -> list[str]:
    """规范化入口集合：去空白、小写、去重、保序。"""
    out: list[str] = []
    seen: set[str] = set()
    for a in addrs or []:
        s = str(a or "").strip().lower()
        if not s:
            continue
        # `1.2.3.4:080` 这类端口带前导零的统一成 `1.2.3.4:80`
        if ":" in s:
            h, _, p = s.rpartition(":")
            if p.isdigit():
                s = f"{h}:{int(p)}"
        if s in seen:
            continue
        seen.add(s)
        out.append(s)
    return out


def diff(prev: Iterable[object], cur: Iterable[object]) -> dict:
    """返回 {'added': [...], 'dropped': [...]}（都按 cur/prev 的原始顺序）。"""
    p = set(norm(prev))
    c = set(norm(cur))
    return {
        "added": [x for x in norm(cur) if x not in p],
        "dropped": [x for x in norm(prev) if x not in c],
    }


def changed(d: dict) -> bool:
    return bool((d or {}).get("added") or (d or {}).get("dropped"))


def line(d: dict) -> str:
    """把一次变更说成一行模型能直接照做的话（没有说话就不返回空行）。"""
    d = d or {}
    added = list(d.get("added") or [])
    dropped = list(d.get("dropped") or [])
    if not added and not dropped:
        return ""
    parts = []
    if added:
        parts.append("新增 " + "、".join(added[:6]) + ("…" if len(added) > 6 else ""))
    if dropped:
        parts.append("移除 " + "、".join(dropped[:6]) + ("…" if len(dropped) > 6 else ""))
    head = "⚠ 入口集合变了（平台侧）：" + "；".join(parts) + "。"
    if dropped and added:
        tail = (
            " 换过入口：旧地址上的「不通/不存在/认证失败」结论先按 stale 处理，"
            "先在新入口取一次指纹（banner/hostid）再决定哪些旧结论可以接力；"
            "别在旧地址上继续推理，也别把旧入口清单反复重探。"
        )
    elif added:
        tail = " 只是新增入口：旧入口仍有效，新地址先取一次指纹再排队。"
    else:
        tail = (
            " 入口被收回：被移除的地址不要再打（会算越界）；"
            "手上关于它的结论标 stale，改用现存入口重新确认。"
        )
    return head + tail


def _path(workspace_dir: object) -> str:
    return os.path.join(str(workspace_dir or "."), STORE_NAME)


def load(workspace_dir: object) -> list[str]:
    try:
        with open(_path(workspace_dir), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return []
    if isinstance(data, dict):
        return norm(data.get("addrs") or [])
    if isinstance(data, list):
        return norm(data)
    return []


def save(workspace_dir: object, addrs: Iterable[object]) -> None:
    data = {"addrs": norm(addrs)}
    try:
        os.makedirs(str(workspace_dir or "."), exist_ok=True)
        tmp = _path(workspace_dir) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False)
        os.replace(tmp, _path(workspace_dir))
    except OSError:
        return


def note(workspace_dir: object, cur: Iterable[object]) -> str:
    """本回合该说的话（没有变化就是空串）；顺带把快照推进到当前集合。"""
    current = norm(cur)
    if not current:
        return ""
    prev = load(workspace_dir)
    if not prev:
        # 第一次：只落快照，不制造"入口变了"的假警报。
        save(workspace_dir, current)
        return ""
    d = diff(prev, current)
    if not changed(d):
        return ""
    save(workspace_dir, current)
    return line(d)


__all__ = ["STORE_NAME", "norm", "diff", "changed", "line", "load", "save", "note"]
