"""同族迁移（P79）：一道题打出来的东西，同族的题直接带着进场。

## 为什么

sapper-v2 的战役复盘里最大的得分杠杆是"同族迁移"：一道题的打法验证后，
40 分钟连拿 12 面旗。rui-ctf-agent 也做了（`views.siblings`：题名后缀 / 题面相似 /
端口组合有辨识度 → 同族，带着已验证打法+凭据+脚本进场）。

我们原来只有一层 `blackboard.infer_cluster()`，而且它**只看附件文件名**——
服务类题（我们的大头）永远返回空，于是"跨题同族打法"这条链在实际比赛里是死的。

## 我们怎么判同族

平台题号是随机的（bctf2026-XX），题名靠题面描述，所以不用"名字后缀"，用三个信号：

1. **产品指纹**（最强）：开局探测写进 `service:*` 节点的 `Server Xxx/1.0`、
   或者事实里出现的产品名。共享一个**有辨识度**的产品名就算同族
   （nginx/apache/python 这种通用服务器不算）。
2. **端口组合**：端口集合完全一致，且有辨识度（≥3 个端口，或含非 80/443/8080/22 的端口）。
3. **题面相似**：描述 difflib 相似度 ≥ 0.55（且都不太短）。

三条命中任意一条即同族，并把命中原因写出来（便于人核对，避免"乱认亲戚"）。

## 带什么过去

- 跨题黑板里的**已验证打法**（按产品/端口键过滤，mention 到产品名也算）；
- **凭据**（topic 或 claim 里是口令/密码/token 的那类）；
- 同族题的 **可重放脚本路径**（`replay_*`），并叮嘱"先 cat 读懂、换地址再用"。
"""
from __future__ import annotations

import difflib
import json
import re
import shlex
from pathlib import Path
from typing import Any

from .db import db

_SERVER_RE = re.compile(r"server\s*[:=]?\s*([A-Za-z][A-Za-z0-9_.+\-]{2,40})", re.I)
_TITLE_RE = re.compile(r"title\s*[:=]\s*([^，;；\n]{2,60})", re.I)
# 通用 Web 服务器/框架：共享它们不算"同族"
_GENERIC_PRODUCTS = frozenset({
    "nginx", "apache", "httpd", "python", "basehttp", "werkzeug", "gunicorn",
    "uvicorn", "tomcat", "jetty", "node", "nodejs", "express", "flask",
    "fastapi", "envoy", "iis", "microsoft-iis", "cloudflare", "openresty",
})
_WEB_PORTS = frozenset({80, 443, 8080, 8000, 22})
_CRED_HINT = re.compile(r"口令|密码|凭据|credential|password|passwd|token|密钥|api[_-]?key", re.I)
MAX_SIBLINGS = 3
MAX_TECH = 3
MAX_CREDS = 2
MAX_SCRIPTS = 3


def _squash(s: Any) -> str:
    return " ".join(str(s or "").split())


def _products_from_text(text: str) -> set[str]:
    out: set[str] = set()
    for m in _SERVER_RE.finditer(text or ""):
        raw = m.group(1).lower()
        tok = re.split(r"[/\s]", raw)[0].strip(".,;:")
        if len(tok) >= 3 and tok not in _GENERIC_PRODUCTS:
            out.add(tok[:32])
    return out


async def _nodes(project_id: str) -> list[dict]:
    try:
        return await db.fetchall(
            "SELECT key, type, title, detail, tags FROM nodes WHERE project_id=?", (project_id,),
        ) or []
    except Exception:
        return []


def _ports_of(rows: list[dict]) -> set[int]:
    out: set[int] = set()
    for r in rows or []:
        for tag in (r.get("tags") or []) if isinstance(r.get("tags"), list) else []:
            t = str(tag or "")
            if t.startswith("port:") and t[5:].isdigit():
                out.add(int(t[5:]))
        key = str(r.get("key") or "")
        m = re.search(r":(\d{2,5})$", key)
        if m and m.group(1).isdigit():
            out.add(int(m.group(1)))
    return out


async def signature(project: dict) -> dict:
    """一道题的族签名：{products, ports, desc}。"""
    pid = str((project or {}).get("id") or "")
    rows = await _nodes(pid) if pid else []
    products: set[str] = set()
    for r in rows:
        blob = f"{r.get('title') or ''} {r.get('detail') or ''}"
        products |= _products_from_text(blob)
    cfg = (project or {}).get("config") or {}
    if isinstance(cfg, str):
        try:
            cfg = json.loads(cfg or "{}")
        except Exception:
            cfg = {}
    desc = _squash(cfg.get("description") or (project or {}).get("name"))
    if not desc and pid:
        # 调用方可能只给了 {"id": ...}（例如只算单题签名）：题面从库里补
        try:
            row = await db.fetchone("SELECT config, name FROM projects WHERE id=?", (pid,))
            if row:
                c2 = row.get("config")
                if isinstance(c2, str):
                    try:
                        c2 = json.loads(c2 or "{}")
                    except Exception:
                        c2 = {}
                desc = _squash(((c2 or {}).get("description") if isinstance(c2, dict) else "")
                               or row.get("name"))
        except Exception:
            pass
    try:
        from .agents.ctf_prompts import normalize_ctf_category
        category = normalize_ctf_category(cfg.get("ctf_category"))
    except Exception:
        category = ""
    attachments = cfg.get("attachments") or []
    if not isinstance(attachments, (list, tuple)):
        attachments = []
    return {
        "id": pid, "products": products, "ports": _ports_of(rows), "desc": desc[:300],
        "category": category, "no_scene": bool(cfg.get("no_scene")),
        "attachments": tuple(str(x) for x in attachments[:20]),
    }


def _ports_distinctive(ports: set[int]) -> bool:
    if len(ports) >= 3:
        return True
    return any(p not in _WEB_PORTS for p in ports)


def related(a: dict, b: dict) -> list[str]:
    """两道题算不算同族；返回命中原因（空 = 不算）。

    类别冲突时不再因为共享产品/端口就串打法。附件题必须双方都有相同
    明确类别；类别缺失时宁可不迁移，也不把 Crypto 经验送进 Forensics。
    """
    reasons: list[str] = []
    ca, cb = str(a.get("category") or ""), str(b.get("category") or "")
    if ca and cb and ca != cb:
        return []
    attachment_side = bool(
        a.get("no_scene") or b.get("no_scene")
        or a.get("attachments") or b.get("attachments")
    )
    if attachment_side and (not ca or not cb or ca != cb):
        return []
    shared = (a.get("products") or set()) & (b.get("products") or set())
    if shared:
        reasons.append("同产品 " + "/".join(sorted(shared))[:60])
    pa, pb = a.get("ports") or set(), b.get("ports") or set()
    if pa and pa == pb and _ports_distinctive(pa):
        reasons.append("同端口组合 " + ",".join(str(p) for p in sorted(pa))[:40])
    da, db_ = str(a.get("desc") or ""), str(b.get("desc") or "")
    # 中文题面普遍不长，20 字门槛会把同族全挡掉（实测一套题里多数描述 15~30 字）
    if len(da) >= 12 and len(db_) >= 12:
        try:
            ratio = difflib.SequenceMatcher(None, da, db_).ratio()
        except Exception:
            ratio = 0.0
        if ratio >= 0.55:
            reasons.append(f"题面相似 {ratio:.2f}")
    return reasons


async def siblings(project: dict, *, limit: int = MAX_SIBLINGS) -> list[dict]:
    """同父项目下与本项目同族的其它题（带原因与族签名）。"""
    pid = str((project or {}).get("id") or "")
    parent = (project or {}).get("parent_id")
    if not pid:
        return []
    try:
        rows = await db.fetchall("SELECT * FROM projects WHERE parent_id=?", (parent,)) if parent \
            else await db.fetchall("SELECT * FROM projects WHERE id=?", (pid,))
    except Exception:
        return []
    mine = await signature(project)
    out: list[dict] = []
    for r in rows or []:
        other = dict(r)
        if str(other.get("id")) == pid:
            continue
        sig = await signature(other)
        why = related(mine, sig)
        if not why:
            continue
        out.append({"id": sig["id"], "code": str(other.get("name") or ""),
                    "reasons": why, "products": sorted(sig["products"]), "ports": sorted(sig["ports"])})
        if len(out) >= limit:
            break
    return out


def _replay_scripts(project_id: str, limit: int = MAX_SCRIPTS) -> list[str]:
    try:
        from .config import settings

        root = Path(str(settings.data_dir)) / "workspaces" / project_id
        if not root.is_dir():
            return []
        found = sorted((p for p in root.glob("replay*") if p.is_file()),
                       key=lambda p: p.stat().st_mtime, reverse=True)
        return [str(p) for p in found[:limit]]
    except Exception:
        return []


def transferable(sib: dict, mine_products: set[str]) -> dict:
    """从跨题黑板取这个同族题可复用的东西（打法 / 凭据），外加它的脚本路径。"""
    tech: list[dict] = []
    creds: list[dict] = []
    try:
        from .blackboard import list_global_intel

        keys = set(mine_products) | set(sib.get("products") or [])
        items = list_global_intel(limit=80)
        for it in items:
            blob = f"{it.get('claim') or ''} {it.get('evidence') or ''} {it.get('cluster') or ''}".lower()
            if keys and not any(k.lower() in blob for k in keys):
                continue
            # 全局黑板只是传输介质，不是“任意题的最近情报都可复用”。
            # 只接受来源项目明确等于该同族题的条目；角色名/空来源一律不迁移。
            if str(it.get("source") or "") not in {str(sib.get("id") or ""), str(sib.get("code") or "")}:
                continue
            if _CRED_HINT.search(blob):
                if len(creds) < MAX_CREDS:
                    creds.append(it)
            elif str(it.get("confidence")) == "verified" and len(tech) < MAX_TECH:
                tech.append(it)
    except Exception:
        pass
    return {"tech": tech, "creds": creds, "scripts": _replay_scripts(sib["id"])}


def replay_cmd(path: str) -> str:
    """把 replay 路径变成可直接执行的完整命令，路径含空格也安全。"""
    raw = str(path or "").strip()
    suffix = Path(raw).suffix.lower()
    interpreter = {
        ".py": "python3", ".sh": "bash", ".pl": "perl", ".rb": "ruby", ".js": "node",
    }.get(suffix, "")
    quoted = shlex.quote(raw)
    return f"{interpreter} {quoted}" if interpreter else quoted


def render(sibs: list[dict], transfers: dict, *, max_chars: int = 1100) -> str:
    """渲染成提示词片段。没有可迁移内容时也给出"同族是谁"，但简短。"""
    if not sibs:
        return ""
    lines = ["【同族题（下面这些题跟本题同族，打法/凭据/脚本可以直接复用）】"]
    for s in sibs:
        why = "；".join(s.get("reasons") or [])
        lines.append(f"· {s.get('code')}（{why}）")
        tr = transfers.get(s["id"]) or {}
        for it in tr.get("tech") or []:
            lines.append(f"  - 已验证打法：{_squash(it.get('claim'))[:120]}")
        for it in tr.get("creds") or []:
            lines.append(f"  - 凭据：{_squash(it.get('claim'))[:100]}")
        for sp in tr.get("scripts") or []:
            lines.append(
                f"  - 可重放脚本：{sp}（先 cat 读懂并换成本题地址；执行：`{replay_cmd(sp)}`）"
            )
        if not any(tr.get(k) for k in ("tech", "creds", "scripts")):
            lines.append("  - 暂无已验证产物；先把本题的入口/指纹对一遍")
    text = "\n".join(lines)
    return text[:max_chars]


async def note(project: dict) -> str:
    """给回合指令用的同族块（没有同族时为空）。"""
    sibs = await siblings(project)
    if not sibs:
        return ""
    mine = await signature(project)
    transfers = {s["id"]: transferable(s, mine.get("products") or set()) for s in sibs}
    return render(sibs, transfers)
