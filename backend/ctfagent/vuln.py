"""vuln_search —— 指纹 / 组件 / CVE → 已知漏洞与**本地现成 PoC**。

## 为什么有它

镜像里本来就躺着 5750 条 nuclei 模板 + 3843 份 PoC 文档（`tools/nuclei_kit`，
由 `tools/cve.py` 建了索引：3836 个 CVE 编号），但 agent 一直够不着——
"看到 Spring Boot Actuator 暴露"和"本地有现成利用链"之间没有路由。
rui-ctf-agent 的 `vuln_search` 就是这一层，而且有实测依据：
给了准确漏洞信息，利用率从约 50% 提到 90%（Decoupling Reconnaissance and
Exploitation 2606.25332；LLM Agents can Autonomously Exploit One-day 2404.08144：
给 CVE 描述 87%，不给 7%）。

## 实现

不重写索引：直接复用 `tools/cve.py` 的 `load_index()` / `lookup()` / `lookup_cve()`。
索引是 9 MB JSON，进程内缓存一份；但 `cve.lookup()` 每次调用都要把 9593 条记录
重新分词打一遍分（实测 2.5~3 秒），所以这里额外建一个**倒排索引**（token → 记录），
之后每次查询只给候选记录打分，实测降到毫秒级。
"""
from __future__ import annotations

import importlib
import sys
import threading
from pathlib import Path
from typing import Any

# 相关性下限：cve.lookup 永远返回 topn，噪声查询（如打错的单词）也能拿到 0.17~0.19
# 分的无关条目。实测真命中在 0.43 以上，所以用 0.25 当门槛，宁可说"没查到"。
MIN_SCORE = 0.25
_LOCK = threading.Lock()
_STATE: dict[str, Any] = {"mod": None, "idx": None, "error": ""}


def _tools_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "tools"


def _module():
    """惰性 import tools/cve.py（它不是包，按路径塞进 sys.path）。"""
    if _STATE.get("mod") is not None:
        return _STATE["mod"]
    with _LOCK:
        if _STATE.get("mod") is not None:
            return _STATE["mod"]
        d = str(_tools_dir())
        if d not in sys.path:
            sys.path.insert(0, d)
        try:
            mod = importlib.import_module("cve")
        except Exception as e:  # 情报库缺失/损坏都不能把工具打崩
            _STATE["error"] = f"{type(e).__name__}: {e}"
            return None
        _STATE["mod"] = mod
        return mod


def _index():
    """缓存索引（9 MB）。索引文件变了才重载。"""
    mod = _module()
    if mod is None:
        return None
    try:
        intel = Path(_tools_dir()).parent / "var" / "cache" / "nuclei_intel.json"
        mtime = intel.stat().st_mtime
    except Exception:
        mtime = 0.0
    with _LOCK:
        if _STATE.get("idx") is not None and _STATE.get("mtime") == mtime:
            return _STATE["idx"]
        try:
            idx = mod.load_index() or {}
        except Exception as e:
            _STATE["error"] = f"{type(e).__name__}: {e}"
            return None
        _STATE["idx"] = idx
        _STATE["mtime"] = mtime
        return idx


def _fast_index():
    """把 cve.py 的索引再加工成"分词表 + 倒排表"，让每次查询只给候选记录打分。"""
    idx = _index()
    if not idx:
        return None
    mod = _module()
    key = (id(idx), len(idx.get("files") or {}))
    with _LOCK:
        if _STATE.get("fast") is not None and _STATE.get("fast_key") == key:
            return _STATE["fast"]
    try:
        tok = getattr(mod, "tokens", None) or getattr(mod, "_tokens")
        blob = getattr(mod, "_blob")
        files = idx.get("files") or {}
        tokenized: dict[str, set] = {}
        postings: dict[str, list[str]] = {}
        for k, rec in files.items():
            ts = tok(blob(rec))
            tokenized[k] = ts
            for t in ts:
                postings.setdefault(t, []).append(k)
        fast = {"files": files, "tokenized": tokenized, "postings": postings,
                "by_cve": idx.get("by_cve") or {}}
    except Exception as e:
        _STATE["error"] = f"{type(e).__name__}: {e}"
        return None
    with _LOCK:
        _STATE["fast"] = fast
        _STATE["fast_key"] = key
    return fast


def _fast_lookup(query: str, cve: str, topn: int) -> list[dict]:
    """与 cve.lookup 同一套打分公式，但只对倒排命中的候选记录算。"""
    fast = _fast_index()
    mod = _module()
    if fast is None or mod is None:
        return []
    try:
        tok = getattr(mod, "tokens", None) or getattr(mod, "_tokens")
        kev_fn = getattr(mod, "_kev_set")
        kev = kev_fn() if callable(kev_fn) else set()
    except Exception:
        return []
    files = fast["files"]
    if cve:
        cand = list(fast["by_cve"].get(cve, []))
        qt = set()
    else:
        qt = tok(query)
        if not qt:
            return []
        keys: set[str] = set()
        for t in qt:
            keys.update(fast["postings"].get(t, ()))
        if not keys:
            return []
        cand = list(keys)
    scored: list[dict] = []
    low_q = (query or "").lower()
    for k in cand:
        rec = files.get(k)
        if not rec:
            continue
        blob_t = fast["tokenized"].get(k) or set()
        hit = qt & blob_t
        cve_hit = [c for c in (rec.get("cves") or []) if c.lower() in low_q]
        if not hit and not cve_hit:
            continue
        score = (len(hit) / max(1, len(blob_t)) * 0.6
                 + len(hit) / max(1, len(qt)) * 0.4) if qt else 0.0
        if cve_hit:
            score = min(1.0, score + 0.35)
        if any(c in kev for c in (rec.get("cves") or [])):
            score = min(1.0, score + 0.15)
        r = dict(rec)
        r["score"] = round(score, 3)
        r["hits"] = sorted(hit)[:8]
        scored.append(r)
    scored.sort(key=lambda x: (-x["score"], x.get("kind") or ""))
    return scored[:topn]


def available() -> bool:
    idx = _index()
    return bool(idx and (idx.get("files") or idx.get("by_cve")))


def stats() -> dict:
    idx = _index() or {}
    return {
        "files": len(idx.get("files") or {}),
        "cves": len(idx.get("by_cve") or {}),
        "error": _STATE.get("error") or "",
    }


def _clip(s: Any, n: int) -> str:
    return " ".join(str(s or "").split())[:n]


def search(*, query: str = "", cve: str = "", topn: int = 6) -> list[dict]:
    """按指纹/组件查，或按 CVE 号精确查。返回精简后的条目（path 是仓库相对路径）。"""
    mod = _module()
    idx = _index()
    if mod is None or not idx:
        return []
    q = str(query or "").strip()
    c = str(cve or "").strip().upper()
    n = max(1, min(20, int(topn or 6)))
    try:
        if c:
            raw = mod.lookup_cve(c, idx=idx) or []
        elif q:
            raw = _fast_lookup(q, "", n)
            if not raw:  # 快路径异常/无命中时退回官方实现，保证结果不丢
                raw = mod.lookup(q, topn=n, idx=idx) or []
        else:
            return []
    except Exception:
        return []
    out: list[dict] = []
    for r in raw[: max(1, min(20, int(topn or 6)))]:
        try:
            if float(r.get("score") or 0) < MIN_SCORE:
                continue
            out.append({
                "kind": r.get("kind") or "",
                "name": _clip(r.get("name") or r.get("id"), 120),
                "cves": [str(x) for x in (r.get("cves") or [])][:3],
                "severity": str(r.get("severity") or ""),
                "path": str(r.get("path") or ""),
                "score": round(float(r.get("score") or 0), 3),
                "hits": [str(x) for x in (r.get("hits") or [])][:4],
                "desc": _clip(r.get("desc"), 160),
            })
        except Exception:
            continue
    return out


def fmt(results: list[dict], *, query: str = "", cve: str = "") -> str:
    """给模型看的紧凑文本：CVE 号 + 名称 + 本地 PoC 路径（可 read_file）。"""
    if not results:
        q = cve or query
        st = stats()
        return (f"本地漏洞情报库里没查到「{_clip(q, 60)}」。换个更通用的产品名/版本号，"
                f"或改用 CVE 编号精确查（库内 {st.get('cves', 0)} 个 CVE、"
                f"{st.get('files', 0)} 条模板/文档）。")
    head = f"本地漏洞情报「{_clip(cve or query, 60)}」命中 {len(results)} 条："
    lines = [head]
    for r in results:
        cves = ",".join(r.get("cves") or []) or "（无 CVE 编号）"
        sev = f" [{r['severity']}]" if r.get("severity") else ""
        lines.append(f"· {cves}{sev} {r['name']}")
        if r.get("desc"):
            lines.append(f"  {r['desc']}")
        if r.get("path"):
            lines.append(f"  PoC/模板：{r['path']}（用 read_file 读它）")
    lines.append("提示：拿到 PoC 路径先读原文确认适用条件（版本/前置接口），再照着打；"
                 "不要因为名字像就直接套。")
    text = "\n".join(lines)
    return text[:4000]
