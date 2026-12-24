"""M9 同族派卡：按**目标指纹**把别题已验证的打法搬过来（2026-12-11）。

## 出处与缺口

sapper-v2 的做法是「指挥官读每道题，识别结构相同的族，把验证过的手法蒸馏成新兵任务书」，
后期节奏做到 1 solve / 3 分钟。

我们的零件其实都在：
- `memory/successdistill.py` 蒸馏成功经验；
- `memory/sharedledger.py` 跨项目台账；
- `memory/store.build_fingerprint()` 会给每个目标算 `apache|php|wordpress` 这种指纹，
  而且 **`memory.target_fp` 字段一直在写**（`evolve.distill_content` 会带上 tech + target_fp 的 token）。

缺的只是**没人拿它去检索**：新题开局时不会去看「同族那道题当初是怎么打通的」。

## 设计约束

1. **按指纹匹配，不按题名/IP**：`target_fp` 本来就是"技术栈 token 集"，跨目标可复用；
2. **至少共享 2 个 token 才算同族**：只共享 `php` 会把所有 PHP 题混成一族（实测这批题
   里 apache/php 到处都是）；
3. **同场兄弟题优先**：同 parent 下的兄弟子题排在历史同族之前（同一批题的技术栈更接近）；
4. **只给已验证的**：`outcome='playbook'`/`wins>0` 的才出卡，失败的走 M3 的「已排除路径」，不要混进来；
5. **有上限**：最多 3 张、每张 ≤120 字，避免把指令顶大。
"""
from __future__ import annotations

from ..db import _loads, db


def _tokens(raw: str) -> set[str]:
    return {t.strip().lower() for t in str(raw or "").split("|") if t.strip() and t.strip() != "*"}


async def _sibling_ids(project: dict) -> set[str]:
    parent = str((project or {}).get("parent_id") or "").strip()
    if not parent:
        return set()
    try:
        rows = await db.fetchall(
            "SELECT id FROM projects WHERE parent_id=? AND id<>?",
            (parent, str((project or {}).get("id") or "")),
        )
    except Exception:
        return set()
    return {str(r.get("id") or "") for r in rows or [] if r.get("id")}


def tech_from_project(project: dict | None) -> list[str]:
    """从项目 config 的入口指纹/表面里抽技术栈 token（图还没长标签时的兜底）。"""
    proj = project or {}
    raw: list[str] = []
    try:
        from ..entry_fingerprint import fingerprints_from_project, surfaces_from_project
        fp = fingerprints_from_project(proj) or {}
        raw += [str(v) for v in (fp.values() if isinstance(fp, dict) else [])]
        surf = surfaces_from_project(proj) or []
        raw += [str(x) for x in surf]
    except Exception:
        pass
    try:
        bm = ((proj.get("config") or {}).get("benchmark") or {})
        raw += [str(v) for v in (bm.get("entry_fp") or {}).values()]
        raw += [str(x) for x in (bm.get("entry_surface") or [])]
    except Exception:
        pass
    tags = {s.strip().lower() for s in raw if s and s.strip() and s.strip() != "unknown"}
    return tech_tokens_from_graph({"nodes": [{"tags": sorted(tags)}]})


def tech_tokens_from_graph(graph: dict | None) -> list[str]:
    """从攻击图节点标签里抽技术栈 token（与 `memory/store.py` 蒸馏时同源）。

    不能只靠 `project`：`build_fingerprint(project)` 在没有 tech 时会退化成
    `single:web`，于是**所有题指纹相同 → 同族匹配全部命中或全部落空**
    （第一版就是这样，单测里 0 条命中暴露了它）。
    """
    nodes = (graph or {}).get("nodes") or []
    tags: set[str] = set()
    for n in nodes:
        if not isinstance(n, dict):
            continue
        raw = n.get("tags") or []
        if isinstance(raw, str):
            raw = [x for x in raw.replace(",", " ").split() if x]
        for tag in raw:
            s = str(tag or "").strip().lower()
            if s and not s.startswith(("host:", "entry", "getflag", "getsh")):
                tags.add(s)
    # 标签常是 `apache/2.4.54`、`Apache2`、`wordpress 6.4` 这种带版本的写法，
    # 而 `stack_tokens_of` 只认精确 token（实测只留下 php/wordpress，apache 被丢）。
    # 这里先按已知技术栈关键词做归一，再交给 stack_tokens_of 兜底。
    _KEYS = ("php", "java", "python", "node", "nginx", "apache", "tomcat", "iis",
             "wordpress", "spring", "thinkphp", "django", "flask", "struts",
             "weblogic", "redis", "mysql", "mssql", "mongodb", "docker", "k8s")
    norm: list[str] = []
    for s in sorted(tags):
        for k in _KEYS:
            if k in s:
                if k not in norm:
                    norm.append(k)
                break
    if norm:
        return norm
    try:
        from .methodology import stack_tokens_of
        return stack_tokens_of(sorted(tags))
    except Exception:
        return sorted(tags)[:8]


async def family_lessons(
    project: dict, *, limit: int = 3, min_shared: int = 2, tech: list[str] | None = None,
) -> list[dict]:
    """按目标指纹找同族已验证的打法卡。纯读，不改任何状态。"""
    from .store import build_fingerprint

    proj = project or {}
    tech = list(tech or [])
    if not tech:
        # 攻击图还没来得及长标签时（实测 `pace-19` 一局都没写 tags），
        # 退到平台入口指纹/表面上 —— 那里面通常已经有 apache/tomcat/php。
        tech = tech_from_project(proj)
    mine = _tokens(build_fingerprint(proj, tech))
    if not mine:
        return []
    sibs = await _sibling_ids(proj)
    own_pid = str(proj.get("id") or "")
    try:
        rows = await db.fetchall(
            "SELECT project_id, target_fp, content, outcome FROM memory"
            " WHERE kind='lesson' ORDER BY created_at DESC LIMIT 300"
        )
    except Exception:
        return []
    # 阈值要跟着"我方知道几个 tech"走：实测 `pace-19` 全图只有 1 个技术栈标签
    # （`apache`），固定要求共享 2 个就永远命中不了 —— M9 等于没上线。
    # 规则：need = min(min_shared, len(mine))；只共享 1 个时，对方指纹也必须够窄
    # （≤2 token），否则就是"apache 到处都有"的泛化匹配，宁可不派。
    need = max(1, min(int(min_shared), len(mine)))
    out: list[dict] = []
    for r in rows or []:
        pid = str(r.get("project_id") or "")
        if pid and pid == own_pid:
            continue
        theirs = _tokens(r.get("target_fp") or "")
        shared = mine & theirs
        if len(shared) < need:
            continue
        if len(shared) == 1 and len(theirs) > 2:
            continue
        c = r.get("content")
        if isinstance(c, str):
            c = _loads(c) or {}
        if not isinstance(c, dict):
            continue
        try:
            wins = int(c.get("wins") or 0)
        except (TypeError, ValueError):
            wins = 0
        # 只派「赢过」的卡。`outcome='playbook'` 也可能是失败蒸馏出来的合并卡，
        # 那种卡只有 `avoid`，属于 M3 的「已排除路径」，不能当打法派。
        if wins <= 0:
            continue
        do = [str(x) for x in (c.get("do") or []) if str(x).strip()][:3]
        chain = str(c.get("chain") or "").strip()
        avoid = [str(x) for x in (c.get("avoid") or []) if str(x).strip()][:2]
        if not (do or chain or avoid):
            continue
        out.append({
            "shared": sorted(shared),
            "fp": str(r.get("target_fp") or ""),
            "own": bool(pid and pid in sibs),
            "do": do,
            "chain": chain,
            "avoid": avoid,
            "wins": wins,
        })
        if len(out) >= max(limit * 3, 6):
            break
    out.sort(key=lambda x: (0 if x["own"] else 1, -int(x.get("wins") or 0)))
    out = out[: max(1, int(limit))]
    if out or not sibs:
        return out
    # 兜底：同批兄弟题即使技术栈对不上，也是最强先验（清单原文主张
    # 「先只对同 parent 下的兄弟子题生效」）。实测同一批题里 fp 常常只有
    # 1~2 个 token 重合，纯按 fp 匹配会让 M9 经常一张卡都派不出来。
    for r in rows or []:
        pid = str(r.get("project_id") or "")
        if not pid or pid not in sibs:
            continue
        c = r.get("content")
        if isinstance(c, str):
            c = _loads(c) or {}
        if not isinstance(c, dict):
            continue
        try:
            wins = int(c.get("wins") or 0)
        except (TypeError, ValueError):
            wins = 0
        if wins <= 0:
            continue
        do = [str(x) for x in (c.get("do") or []) if str(x).strip()][:3]
        chain = str(c.get("chain") or "").strip()
        avoid = [str(x) for x in (c.get("avoid") or []) if str(x).strip()][:2]
        if not (do or chain or avoid):
            continue
        out.append({"shared": [], "fp": str(r.get("target_fp") or ""), "own": True,
                    "do": do, "chain": chain, "avoid": avoid, "wins": wins})
        if len(out) >= max(1, int(limit)):
            break
    return out


def render_family_lessons(items: list[dict] | None, *, text_limit: int = 120,
                           max_chars: int = 600) -> str:
    """把同族卡渲染成一段注入文本；没有可用卡时返回空串。"""
    items = [x for x in (items or []) if isinstance(x, dict)]
    if not items:
        return ""
    lines = ["【同族经验 · 别题已验证（按目标指纹匹配，不是题名）】"]
    for it in items:
        tag = "同场兄弟题" if it.get("own") else "历史同族"
        fp = "|".join(it.get("shared") or [])
        bits: list[str] = []
        if it.get("do"):
            bits.append("打法：" + "、".join(str(x)[:40] for x in it["do"][:2]))
        if it.get("chain"):
            bits.append("链路：" + str(it["chain"])[:text_limit])
        if it.get("avoid"):
            bits.append("别试：" + "、".join(str(x)[:40] for x in it["avoid"][:2]))
        if not bits:
            continue
        head = f"[{tag}｜{fp}]" if fp else f"[{tag}]"
        lines.append(f"- {head} " + "；".join(bits))
    if len(lines) <= 1:
        return ""
    lines.append("以上是别题在**同技术栈**上跑通的路径，先套它；套不通再按本题证据换方向。")
    text = "\n".join(lines)
    # 2026-12-12 审计核验：这里原来**没有上限**，5 张卡就能长到 1,600+ 字，
    # 是九段注入里唯一可能把指令顶爆的一段。逐条截断 + 总量封顶。
    if max_chars and len(text) > max_chars:
        head = lines[0]
        foot = lines[-1]
        body: list[str] = []
        for line in lines[1:-1]:
            cand = "\n".join([head, *body, line, foot])
            if len(cand) > max_chars:
                break
            body.append(line)
        text = "\n".join([head, *body, foot]) if body else head
    return text
