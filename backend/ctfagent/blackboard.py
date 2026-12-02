"""黑板情报总线（P67-M2）：副手产出 → 主手随时取用。

## 为什么

CSI 论文（arXiv 2605.28334）的结论：**结构异质的多个 agent 通过黑板交换中间发现**，
比"并行赛跑不通信"多解出 2 题（19/33 vs 17/33），且快 25%、成本更低。

我们当前是"每回合无条件拉起固定角色，全部跑完才统一收口"：
- 情报延迟 = 一个回合（分钟级）；
- 重复劳动（同 URL 打 246 次）。

黑板做两件事：
1. **结构化**：每条情报 = {claim 结论, evidence 证据, source 来源, confidence 置信度}；
   没证据的条目拒收（AutoSec-Agent 用 Summarizer 把幻觉率压到 3.2%，我们用必填字段做等价约束）。
2. **异步**：副手写黑板不阻塞主手；主手在回合指令里读黑板增量。
"""
from __future__ import annotations

import json
import time
from pathlib import Path

MAX_ENTRIES = 120
MIN_EVIDENCE_LEN = 8
GLOBAL_MAX = 400


def blackboard_path(workspace: str) -> Path:
    return Path(workspace or ".") / "blackboard.json"


def global_blackboard_path() -> Path:
    """跨题共享的黑板（P67-E2）：同族题的已验证打法在这里汇聚。

    sapper 的最大杠杆是"同族迁移：一道题破，全族杀"。我们比赛平台的题号是随机
    hash，没有题号前缀可用，所以靠**聚类键**（漏洞类型 / 附件指纹 / 产品版本）
    把同族题关联起来：任一题确认的打法，其他同族题直接取用。
    """
    from .config import settings

    return Path(str(settings.data_dir)) / "blackboard-global.json"


def _load(workspace: str) -> list[dict]:
    p = blackboard_path(workspace)
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8") or "[]")
    except Exception:
        return []
    return data if isinstance(data, list) else []


def _save(workspace: str, items: list[dict]) -> None:
    p = blackboard_path(workspace)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(items[-MAX_ENTRIES:], ensure_ascii=False, indent=1), encoding="utf-8")
    except Exception:
        pass


def _gload() -> list[dict]:
    p = global_blackboard_path()
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8") or "[]")
    except Exception:
        return []
    return data if isinstance(data, list) else []


def _gsave(items: list[dict]) -> None:
    p = global_blackboard_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(items[-GLOBAL_MAX:], ensure_ascii=False, indent=1), encoding="utf-8")
    except Exception:
        pass


def add_global_intel(
    claim: str,
    evidence: str = "",
    source: str = "",
    confidence: str = "hypothesis",
    topic: str = "",
    cluster: str = "",
) -> dict:
    """写一条**跨题**情报（按聚类键共享）。缺证据拒收。"""
    c = str(claim or "").strip()
    ev = str(evidence or "").strip()
    if not c:
        return {"ok": False, "error": "结论为空"}
    if len(ev) < MIN_EVIDENCE_LEN:
        return {"ok": False, "error": "缺证据（≥8 字：命令 + 关键输出片段）"}
    conf = str(confidence or "hypothesis").strip().lower()
    if conf not in ("verified", "hypothesis"):
        conf = "hypothesis"
    item = {
        "claim": c[:300],
        "evidence": ev[:400],
        "source": str(source or "")[:80],
        "confidence": conf,
        "topic": str(topic or "")[:60],
        "cluster": str(cluster or "").strip().lower()[:60],
        "ts": time.time(),
    }
    items = _gload()
    for i, it in enumerate(items):
        if it.get("claim") == item["claim"]:
            items[i] = item
            _gsave(items)
            return {"ok": True, "total": len(items), "updated": True}
    items.append(item)
    _gsave(items)
    return {"ok": True, "total": len(items), "updated": False}


def list_global_intel(limit: int = 12, cluster: str = "", topic: str = "") -> list[dict]:
    items = _gload()
    cl = str(cluster or "").strip().lower()
    tp = str(topic or "").strip().lower()
    if cl:
        items = [i for i in items if str(i.get("cluster") or "").lower() == cl]
    if tp:
        items = [i for i in items if tp in str(i.get("topic") or "").lower()
                 or tp in str(i.get("claim") or "").lower()]
    return items[-int(limit or 12):]


def global_brief(limit: int = 6, cluster: str = "") -> str:
    """跨题情报摘要：按聚类键取同族已验证打法。"""
    items = list_global_intel(limit=limit * 3, cluster=cluster)
    if not items:
        return ""
    items = items[-limit:]
    lines = []
    for it in items:
        tag = "已验证" if it.get("confidence") == "verified" else "待复核"
        cl = f"[{it.get('cluster')}]" if it.get("cluster") else ""
        lines.append(f"- {cl}({tag}) {it.get('claim')}")
        lines.append(f"  证据: {str(it.get('evidence') or '')[:140]}")
    return "\n".join(lines)


def infer_cluster(workspace: str) -> str:
    """从本题的附件指纹/题面推一个聚类键（同族题共享打法用）。

    键的组成（任一命中即可归族）：
    - 附件主文件名去掉版本号后的词干（如 reverse-11-rustall.zip → rustall）
    - TRIAGE 里的首个文件名
    """
    try:
        ws = Path(workspace or ".")
        cdir = ws / "challenge"
        if not cdir.is_dir():
            return ""
        names = sorted(p.name for p in cdir.iterdir() if p.is_file())
        for n in names:
            if n.startswith("."):
                continue
            stem = n.rsplit(".", 1)[0]
            parts = [x for x in stem.replace("_", "-").split("-") if x]
            # 取最后一个像"族名"的词干（长度>=3，不是数字）
            for x in reversed(parts):
                if len(x) >= 3 and not x.isdigit() and x.lower() not in (
                    "reverse", "web", "pwn", "crypto", "misc", "forensics", "zip", "tar",
                ):
                    return x.lower()[:40]
        return ""
    except Exception:
        return ""


def add_intel(
    workspace: str,
    claim: str,
    evidence: str = "",
    source: str = "",
    confidence: str = "hypothesis",
    topic: str = "",
) -> dict:
    """写一条情报。缺证据或缺结论一律拒收（防幻觉进黑板）。"""
    c = str(claim or "").strip()
    ev = str(evidence or "").strip()
    if not c:
        return {"ok": False, "error": "结论为空"}
    if len(ev) < MIN_EVIDENCE_LEN:
        return {"ok": False, "error": "缺证据（≥8 字：命令 + 关键输出片段）"}
    conf = str(confidence or "hypothesis").strip().lower()
    if conf not in ("verified", "hypothesis"):
        conf = "hypothesis"
    item = {
        "claim": c[:300],
        "evidence": ev[:400],
        "source": str(source or "")[:80],
        "confidence": conf,
        "topic": str(topic or "")[:60],
        "ts": time.time(),
    }
    items = _load(workspace)
    # 同 claim 去重（换证据时更新）
    for i, it in enumerate(items):
        if it.get("claim") == item["claim"]:
            items[i] = item
            _save(workspace, items)
            return {"ok": True, "total": len(items), "updated": True}
    items.append(item)
    _save(workspace, items)
    return {"ok": True, "total": len(items), "updated": False}


def list_intel(workspace: str, limit: int = 12, topic: str = "") -> list[dict]:
    items = _load(workspace)
    if topic:
        t = str(topic).strip().lower()
        items = [i for i in items if t in str(i.get("topic") or "").lower()
                 or t in str(i.get("claim") or "").lower()]
    return items[-int(limit or 12):]


def brief(workspace: str, limit: int = 8, since_ts: float = 0.0) -> str:
    """回合指令用的情报摘要：只给新条目（since_ts 之后），按置信度排序。"""
    items = list_intel(workspace, limit=limit * 3)
    if since_ts:
        items = [i for i in items if float(i.get("ts") or 0) > float(since_ts)]
    if not items:
        return ""
    items = items[-limit:]
    order = {"verified": 0, "hypothesis": 1}
    items = sorted(items, key=lambda i: (order.get(str(i.get("confidence")), 1), float(i.get("ts") or 0)))
    lines = ["【黑板情报 · 副手回报】以下结论带证据，但仍是线索：自己复核后再当事实用。"]
    for it in items:
        tag = "已验证" if it.get("confidence") == "verified" else "待复核"
        src = f"[{it.get('source') or '副手'}]" if it.get("source") else ""
        lines.append(f"- {src}({tag}) {it.get('claim')}")
        lines.append(f"  证据: {str(it.get('evidence') or '')[:160]}")
    return "\n".join(lines)


def last_ts(workspace: str) -> float:
    items = _load(workspace)
    return float(items[-1].get("ts") or 0.0) if items else 0.0
