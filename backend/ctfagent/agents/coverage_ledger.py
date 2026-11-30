"""覆盖台账（P55）：把"面 × 类"的格子持久化，跨轮/跨会话复用。

## 为什么

CourseCrack（1 题 9 flag）实验轮：覆盖率方法把旗帜从 1 提到 5，然后卡住 ——
提示词里让模型写 `COVERAGE.md`，但没有任何工具强制读写，模型写完就丢，
下一轮也没有"未测格"可挑，于是又回到"想到哪打到哪"。

这个模块给一个最小台账：
  key = surface|category
  surface  = 接口/参数/角色/内网主机（自由文本，建议稳定写法）
  category = 授权/身份/输入/状态/文件/错误/隐藏面
  status   = untested / verified / disproved

存 `<workspace>/coverage.json`（原子写）。`brief()` 给"未测优先"的简短摘要，
由 loop 每轮注入；命中后模型不再重复打已否证的格子。
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

CATEGORIES = ("授权", "身份", "输入", "状态", "文件", "错误", "隐藏面")
STATUSES = ("untested", "verified", "disproved")


def _path(workspace: str | None) -> Path:
    return Path(str(workspace or ".")) / "coverage.json"


def _load(workspace: str | None) -> dict:
    p = _path(workspace)
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _save(workspace: str | None, data: dict) -> None:
    p = _path(workspace)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, p)


def normalize_category(raw: str) -> str:
    c = str(raw or "").strip()
    low = c.lower()
    for k in CATEGORIES:
        if k in c or k.lower() in low:
            return k
    return c or "输入"


def normalize_status(raw: str) -> str:
    s = str(raw or "").strip().lower()
    if s in STATUSES:
        return s
    alias = {
        "ok": "verified", "pass": "verified", "confirmed": "verified", "验证": "verified",
        "fail": "disproved", "no": "disproved", "rejected": "disproved", "否证": "disproved",
        "todo": "untested", "pending": "untested", "未测": "untested",
    }
    return alias.get(s, "untested")


def mark(workspace: str | None, surface: str, category: str, status: str = "untested",
         evidence: str = "", note: str = "") -> dict:
    surf = str(surface or "").strip()[:120]
    if not surf:
        return {"ok": False, "error": "surface 不能为空"}
    cat = normalize_category(category)
    st = normalize_status(status)
    data = _load(workspace)
    key = f"{surf}|{cat}"
    prev = data.get(key) if isinstance(data.get(key), dict) else {}
    data[key] = {
        "surface": surf,
        "category": cat,
        "status": st,
        "evidence": str(evidence or prev.get("evidence") or "")[:400],
        "note": str(note or "")[:200],
        "updated_at": time.time(),
    }
    _save(workspace, data)
    return {"ok": True, "key": key, "status": st, "total": len(data)}


def brief(workspace: str | None, limit: int = 6) -> str:
    """给 loop 注入的简短摘要：已测/总数 + 未测优先。没有台账时返回空串。"""
    data = _load(workspace)
    if not data:
        return ""
    items = list(data.values())
    tested = [v for v in items if str(v.get("status") or "") in ("verified", "disproved")]
    untested = [v for v in items if str(v.get("status") or "") == "untested"]
    total = len(items)
    if not untested:
        if not tested:
            return ""
        return (f"【覆盖台账 · 已测 {len(tested)}/{total} 格，无未测格】"
                "继续扩展面：新接口/新角色/新对象/内网主机，用 coverage_mark 记为 untested。")
    picks = untested[: max(1, int(limit))]
    cells = "；".join(f"{v.get('surface')}×{v.get('category')}" for v in picks)
    more = "" if len(untested) <= len(picks) else f"（还有 {len(untested) - len(picks)} 格未测）"
    return (
        f"【覆盖台账 · 已测 {len(tested)}/{total}】未测优先：{cells}{more}\n"
        "测完一格用 coverage_mark 记 verified/disproved；已否证的格子不要重复打。"
    )


def counts(workspace: str | None) -> dict:
    data = _load(workspace)
    out = {"total": len(data), "verified": 0, "disproved": 0, "untested": 0}
    for v in data.values():
        st = str(v.get("status") or "untested")
        if st not in out:
            st = "untested"
        out[st] += 1
    return out
