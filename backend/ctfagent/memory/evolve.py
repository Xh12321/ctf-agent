"""自进化：高危/严重洞或 flag 才用一次性 Pi 蒸馏成跨局剧本。

CTF 与红队共用同一份 lesson（project_id 为空）。不写机械路线，不蒸失败局。
"""
from __future__ import annotations

import hashlib
import json
from ..config import settings
from ..db import db, new_id, now, _dumps, _loads
from .achievements import is_win_episode
from .store import (
    build_fingerprint,
    is_transferable_approach,
    sanitize_approach,
)
from .methodology import (
    graph_methodology_signals,
    lesson_consumes_evidence,
    score_methodology,
    scrub_chain,
    scrub_lesson,
    stack_tokens_of,
)

_MIN_CONF = 0.18
_MAX_CONF = 0.95
EVOLVE_MILESTONES = frozenset({"getflag", "high_critical_finding"})
_HIGH = frozenset({"high", "critical"})


async def _output_lang_for_project(project_id: object) -> str:
    from ..i18n.locale import config_output_lang
    pid = str(project_id or "")
    if not pid:
        return "zh"
    try:
        row = await db.fetchone("SELECT config FROM projects WHERE id=?", (pid,))
        return config_output_lang((row or {}).get("config") if row else {})
    except Exception:
        return "zh"


def lesson_key(*, when: list[str], do: list[str], avoid: list[str], chain: str) -> str:
    raw = "|".join((
        ",".join(sorted({x.strip().lower() for x in when if x})),
        ",".join(sorted({x.strip().lower() for x in do if x})),
        ",".join(sorted({x.strip().lower() for x in avoid if x})),
        (chain or "").strip(),
    ))
    return hashlib.sha1(raw.encode()).hexdigest()[:16]


def _norm_list(v, *, limit: int = 8) -> list[str]:
    if isinstance(v, str) and v.strip():
        v = [v]
    if not isinstance(v, list):
        return []
    out: list[str] = []
    for x in v:
        s = str(x or "").strip().lower()
        if s and s not in out:
            out.append(s)
        if len(out) >= limit:
            break
    return out


def _confidence(wins: int, fails: int, uses: int) -> float:
    # P34：wins 是「同一条手法被独立复核的次数」，饱和在 6。
    # 此前线性累加，一旦 lesson_key 退化造成 2656 次合并，直接把置信度
    # 顶到 _MAX_CONF=0.95，污染后续排序与注入。
    w = min(max(0, int(wins)), 6)
    base = 0.45 + 0.08 * w - 0.14 * max(0, int(fails))
    if uses >= 4 and wins == 0:
        base -= 0.1
    return max(_MIN_CONF, min(_MAX_CONF, base))


def finding_qualifies_for_evolve(row: dict | None) -> bool:
    """高危/严重才蒸：有二次评级用评级；没有则须二次验证成功，再看入库严重度。"""
    if not isinstance(row, dict):
        return False
    vs = str(row.get("verification_status") or "verified").strip().lower()
    if vs not in ("verified", "flaky", ""):
        return False
    from ..graph.model import normalize_redteam_rating
    rt = normalize_redteam_rating(row.get("redteam_rating"))
    if rt:
        return rt in _HIGH
    try:
        sec = bool(int(row.get("secondary_verified") or 0))
    except (TypeError, ValueError):
        sec = bool(row.get("secondary_verified"))
    if not sec:
        return False
    sev = str(row.get("severity") or "").strip().lower()
    return sev in _HIGH


def episode_qualifies_for_evolve(episode: dict | None) -> bool:
    """只蒸 flag 或高危/严重洞对应的 episode。失败/空猎/纯 getshell 不蒸。"""
    if not episode or episode.get("skipped"):
        return False
    oc = str(episode.get("outcome") or "").strip().lower()
    if oc == "flag":
        return True
    c = episode.get("content") if isinstance(episode.get("content"), dict) else episode
    if not isinstance(c, dict):
        return False
    ms = str(c.get("milestone") or episode.get("milestone") or "").strip().lower()
    if ms in EVOLVE_MILESTONES:
        return True
    ach = c.get("achievements") or []
    if any(str(a).strip().lower() in ("getflag", "flag") for a in ach):
        return True
    for f in c.get("findings") or []:
        if isinstance(f, dict) and finding_qualifies_for_evolve(f):
            return True
    return False


def episode_worth_ai_refine(episode: dict | None) -> bool:
    return episode_qualifies_for_evolve(episode)


def distill_content(content: dict | None, outcome: str, target_fp: str = "*") -> dict | None:
    """从一条 episode 抽出剧本草稿。只留手法/线索/失败族/类型链。"""
    c = content or {}
    approach = sanitize_approach(str(c.get("approach") or ""))
    chain = scrub_chain(str(c.get("winning_chain") or c.get("winning_path") or ""))
    won = is_win_episode(c, outcome) or (outcome or "") in ("shell", "flag")
    draft = {
        "when": list(c.get("cues") or []) + stack_tokens_of(list(c.get("tech") or []) + str(target_fp or "").split("|")),
        "do": list(c.get("techniques") or []),
        "avoid": list(c.get("failed_techniques") or []),
        "chain": chain,
        "winning_chain": chain,
        "tech": list(c.get("tech") or []),
        "cues": list(c.get("cues") or []),
        "techniques": list(c.get("techniques") or []),
        "failed_techniques": list(c.get("failed_techniques") or []),
        "approach": approach,
        "confidence": _confidence(1 if won else 0, 0 if won else 1, 0),
        "wins": 1 if won else 0,
        "fails": 0 if won else 1,
        "uses": 0,
        "source_episode_ids": [],
    }
    if approach.startswith("手法 "):
        tactic = approach.split("手法 ", 1)[1].split("；", 1)[0].strip()
        if tactic:
            draft["do"] = [tactic] + list(draft["do"])
    if won and not (is_transferable_approach(approach) or chain or draft["do"]):
        return None
    if (not won) and not draft["avoid"] and not is_transferable_approach(approach):
        return None
    got = scrub_lesson(draft)
    if not got:
        return None
    got["wins"] = 1 if won else 0
    got["fails"] = 0 if won else 1
    got["uses"] = 0
    got["confidence"] = _confidence(got["wins"], got["fails"], 0)
    got["source_episode_ids"] = []
    got["lesson_key"] = lesson_key(
        when=got.get("when") or [], do=got.get("do") or [],
        avoid=got.get("avoid") or [], chain=got.get("chain") or "",
    )
    return got


def _merge_lesson(old: dict, incoming: dict) -> dict:
    when = _norm_list(list(old.get("when") or []) + list(incoming.get("when") or []))
    do = _norm_list(list(old.get("do") or []) + list(incoming.get("do") or []))
    avoid = _norm_list(list(old.get("avoid") or []) + list(incoming.get("avoid") or []))
    chain = str(incoming.get("chain") or old.get("chain") or "")
    wins = int(old.get("wins") or 0) + int(incoming.get("wins") or 0)
    # P34：合并计数封顶。key 退化时这里曾累出 2656，正常应为个位数。
    wins = min(wins, 50)
    fails = int(old.get("fails") or 0) + int(incoming.get("fails") or 0)
    uses = int(old.get("uses") or 0)
    src = list(old.get("source_episode_ids") or [])
    for i in incoming.get("source_episode_ids") or []:
        if i and i not in src:
            src.append(i)
    rule = str(incoming.get("rule") or old.get("rule") or "")
    if len(str(old.get("rule") or "")) > len(rule):
        rule = str(old.get("rule") or rule)
    idea = str(incoming.get("idea") or old.get("idea") or "")
    method = str(incoming.get("method") or old.get("method") or "")
    route = str(incoming.get("route") or old.get("route") or chain)
    merged = {
        "lesson_key": old.get("lesson_key") or incoming.get("lesson_key"),
        "rule": rule[:360],
        "when": when,
        "do": do,
        "avoid": avoid,
        "chain": chain,
        "route": route,
        "method": method,
        "idea": idea,
        "wins": wins,
        "fails": fails,
        "uses": uses,
        "confidence": _confidence(wins, fails, uses),
        "target_fp": incoming.get("target_fp") or old.get("target_fp") or "*",
        "source_episode_ids": src[-12:],
    }
    cleaned = scrub_lesson(merged)
    if not cleaned:
        return merged
    cleaned["wins"] = wins
    cleaned["fails"] = fails
    cleaned["uses"] = uses
    cleaned["confidence"] = _confidence(wins, fails, uses)
    cleaned["source_episode_ids"] = src[-12:]
    cleaned["lesson_key"] = merged.get("lesson_key") or lesson_key(
        when=cleaned.get("when") or [], do=cleaned.get("do") or [],
        avoid=cleaned.get("avoid") or [], chain=cleaned.get("chain") or "",
    )
    return cleaned


async def upsert_lesson(draft: dict, *, episode_id: str | None = None) -> dict | None:
    draft = scrub_lesson(draft)
    if not draft:
        return None
    if not (
        draft.get("do") or draft.get("avoid") or draft.get("chain")
        or (draft.get("method") and draft.get("idea"))
    ):
        return None
    draft["lesson_key"] = draft.get("lesson_key") or lesson_key(
        when=draft.get("when") or [], do=draft.get("do") or [],
        avoid=draft.get("avoid") or [], chain=draft.get("chain") or "",
    )
    if not draft.get("lesson_key"):
        return None
    if episode_id:
        ids = list(draft.get("source_episode_ids") or [])
        if episode_id not in ids:
            ids.append(episode_id)
        draft["source_episode_ids"] = ids[-12:]
    key = draft["lesson_key"]
    row = await db.fetchone(
        "SELECT * FROM memory WHERE kind='lesson' AND tags LIKE ? LIMIT 1",
        (f"%lesson_key:{key}%",),
    )
    tags = [f"lesson_key:{key}"] + [f"when:{w}" for w in (draft.get("when") or [])[:6]]
    if row:
        old = _loads(row["content"]) if isinstance(row.get("content"), str) else (row.get("content") or {})
        if not isinstance(old, dict):
            old = {}
        merged = _merge_lesson(old, draft)
        await db.execute(
            "UPDATE memory SET content=?, tags=?, target_fp=?, outcome='playbook', version=version+1 WHERE id=?",
            (_dumps(merged), _dumps(tags), merged.get("target_fp") or "*", row["id"]),
        )
        return {"id": row["id"], "updated": True, **merged}
    mid = new_id("m_")
    await db.execute(
        """INSERT INTO memory(id, project_id, target_fp, version, kind, tags, content, outcome, created_at)
           VALUES(?,?,?,?,?,?,?,?,?)""",
        (mid, None, draft.get("target_fp") or "*", 1, "lesson", _dumps(tags),
         _dumps(draft), "playbook", now()),
    )
    return {"id": mid, "updated": False, **draft}


async def evolve_from_episode_id(episode_id: str) -> dict | None:
    """把合格 episode 收成跨目标剧本。优先模型蒸馏；未开或失败时只留手法/线索/类型链。"""
    if not episode_id:
        return None
    row = await db.fetchone("SELECT * FROM memory WHERE id=?", (episode_id,))
    if not row or (row.get("kind") or "episode") == "lesson":
        return None
    content = _loads(row["content"]) if isinstance(row.get("content"), str) else (row.get("content") or {})
    if not isinstance(content, dict):
        content = {}
    episode = {
        "id": row.get("id"),
        "outcome": row.get("outcome"),
        "target_fp": row.get("target_fp") or "*",
        "content": content,
        "milestone": content.get("milestone"),
        "achievements": content.get("achievements") or [],
        "findings": content.get("findings") or [],
    }
    if not episode_qualifies_for_evolve(episode):
        return None
    grounded = None
    draft = distill_content(content, str(row.get("outcome") or ""), str(row.get("target_fp") or "*"))
    if draft:
        grounded = await upsert_lesson(draft, episode_id=episode_id)
    if not bool(getattr(settings, "evolve_ai", True)):
        return grounded
    try:
        applied = await ai_refine_playbook(
            recent_episodes=[episode],
            playbook=await list_playbook(limit=12),
            output_lang=await _output_lang_for_project(row.get("project_id")),
            project_id=str(row.get("project_id") or ""),
        )
    except Exception:
        return grounded
    kept = [x for x in (applied or []) if x.get("action") != "retire"]
    return (kept[-1] if kept else grounded)


def _graph_signals(project: dict | None, graph: dict | None) -> tuple[set[str], str]:
    sig = graph_methodology_signals(graph)
    tech = []
    for n in (graph or {}).get("nodes") or []:
        tech.extend(str(t) for t in (n.get("tags") or []))
    fp = build_fingerprint(project or {}, stack_tokens_of(tech))
    for part in stack_tokens_of((fp or "").split("|")):
        sig.add(part)
    return sig, fp


def _score_lesson(content: dict, signals: set[str], fp: str, *, strict: bool = False) -> float:
    del fp
    return score_methodology(content, signals, strict=strict)


def serialize_lesson_row(row: dict) -> dict:
    content = _loads(row["content"]) if isinstance(row.get("content"), str) else (row.get("content") or {})
    if not isinstance(content, dict):
        content = {}
    return {
        "id": row.get("id"),
        "target_fp": row.get("target_fp") or content.get("target_fp"),
        "version": row.get("version"),
        "kind": "lesson",
        "outcome": "playbook",
        "content": content,
        "created_at": row.get("created_at"),
        "rule": content.get("rule"),
        "when": content.get("when") or [],
        "do": content.get("do") or [],
        "avoid": content.get("avoid") or [],
        "chain": content.get("chain") or "",
        "route": content.get("route") or "",
        "method": content.get("method") or "",
        "idea": content.get("idea") or "",
        "confidence": content.get("confidence"),
        "wins": content.get("wins"),
        "fails": content.get("fails"),
        "uses": content.get("uses"),
    }


async def list_playbook(*, limit: int = 40) -> list[dict]:
    rows = await db.fetchall(
        "SELECT * FROM memory WHERE kind='lesson' ORDER BY created_at DESC LIMIT ?",
        (max(1, int(limit)),),
    )
    out: list[dict] = []
    for r in rows:
        item = serialize_lesson_row(r)
        clean = scrub_lesson(item.get("content") or item)
        if not clean:
            continue
        item["content"] = clean
        item["rule"] = clean.get("rule")
        item["when"] = clean.get("when") or []
        item["do"] = clean.get("do") or []
        item["avoid"] = clean.get("avoid") or []
        item["chain"] = clean.get("chain") or ""
        item["target_fp"] = clean.get("target_fp") or item.get("target_fp")
        out.append(item)
    out.sort(key=lambda x: float((x.get("content") or {}).get("confidence") or 0), reverse=True)
    return out


async def retrieve_lessons(
    project: dict | None, graph: dict | None, *, limit: int = 6, bump_uses: bool = False,
) -> list[dict]:
    """按当前图上的技术栈/线索/战术取可迁移剧本。CTF 与红队共用，不匹配具体主机或题号。"""
    rows = await db.fetchall(
        # P34：此前是 LIMIT 80。lesson 从 113 涨到 300+ 后，这个窗口会
        # 按 created_at DESC 任意截断 —— 大量沉淀直接进不了候选池。
        # 打分是纯 Python，几百行开销可忽略。
        # P38：lesson 已到 679（XBOW 一轮 +291），窗口从 400 提到 800，
        # 否则老经验会被无声挤出候选池（实测已有 279 条落到窗口外）。
        "SELECT * FROM memory WHERE kind='lesson'"
        " AND (tags IS NULL OR tags NOT LIKE '%\"retired\"%')"
        " ORDER BY created_at DESC LIMIT 800",
    )
    if not rows:
        return []
    pid = str((project or {}).get("id") or "").strip()
    signals, fp = _graph_signals(project, graph)
    source_ids: list[str] = []
    parsed: list[dict] = []
    for r in rows:
        item = serialize_lesson_row(r)
        clean = scrub_lesson(item.get("content") or item)
        if not clean:
            continue
        item["content"] = clean
        item["rule"] = clean.get("rule")
        item["when"] = clean.get("when") or []
        item["do"] = clean.get("do") or []
        item["avoid"] = clean.get("avoid") or []
        item["chain"] = clean.get("chain") or ""
        item["route"] = clean.get("route") or ""
        item["method"] = clean.get("method") or ""
        item["idea"] = clean.get("idea") or ""
        parsed.append(item)
        for sid in clean.get("source_episode_ids") or []:
            s = str(sid or "").strip()
            if s and s not in source_ids:
                source_ids.append(s)
    echo: set[str] = set()
    if pid and source_ids:
        q = ",".join("?" * len(source_ids))
        for er in await db.fetchall(
            f"SELECT id FROM memory WHERE kind='episode' AND project_id=? AND id IN ({q})",
            tuple([pid, *source_ids]),
        ):
            echo.add(str(er.get("id") or ""))
    ranked: list[tuple[float, dict]] = []
    for item in parsed:
        clean = item.get("content") or {}
        # 本项目自己写下的 episode 不作为外援回灌。
        if echo and any(str(x) in echo for x in (clean.get("source_episode_ids") or [])):
            continue
        if not lesson_consumes_evidence(item.get("do") or [], signals):
            continue
        score = _score_lesson(clean, signals, fp, strict=True)
        if score <= 0:
            continue
        ranked.append((score, item))
    ranked.sort(key=lambda x: x[0], reverse=True)
    cap = max(1, int(limit))
    picked = [it for _, it in ranked[:cap]]
    # P34：带 idea 的剧本才写「怎么做」，骨架只写「路线 + 手法标签」。
    # 骨架的 when 往往命中更多信号（多条 episode 累加），纯按分数排会被它占满，
    # 196 条沉淀下来的手法反而进不了 prompt。这里保证一半名额给带肉的。
    def _meat(it: dict) -> bool:
        return bool(str(it.get("idea") or "").strip())

    need = cap // 2 - sum(1 for it in picked if _meat(it))
    if need > 0:
        spare = [it for _, it in ranked[cap:] if _meat(it)]
        bone = [i for i in range(len(picked) - 1, -1, -1) if not _meat(picked[i])]
        for slot, cand in zip(bone, spare):
            if need <= 0:
                break
            picked[slot] = cand
            need -= 1
        order = {id(it): s for s, it in ranked}
        picked.sort(key=lambda it: order.get(id(it), 0.0), reverse=True)
    if bump_uses and picked:
        await _bump_uses([p["id"] for p in picked if p.get("id")])
    return picked


async def _bump_uses(ids: list[str]) -> None:
    for mid in ids:
        row = await db.fetchone("SELECT content FROM memory WHERE id=? AND kind='lesson'", (mid,))
        if not row:
            continue
        content = _loads(row["content"]) if isinstance(row.get("content"), str) else (row.get("content") or {})
        if not isinstance(content, dict):
            continue
        content["uses"] = int(content.get("uses") or 0) + 1
        content["confidence"] = _confidence(
            int(content.get("wins") or 0), int(content.get("fails") or 0), int(content["uses"]),
        )
        await db.execute("UPDATE memory SET content=? WHERE id=?", (_dumps(content), mid))


async def reinforce_lessons(ids: list[str], *, won: bool) -> None:
    """本局结束：用过的剧本赢则加分，否则衰减。"""
    for mid in ids:
        if not mid:
            continue
        row = await db.fetchone("SELECT content FROM memory WHERE id=? AND kind='lesson'", (mid,))
        if not row:
            continue
        content = _loads(row["content"]) if isinstance(row.get("content"), str) else (row.get("content") or {})
        if not isinstance(content, dict):
            continue
        if won:
            content["wins"] = int(content.get("wins") or 0) + 1
        else:
            content["fails"] = int(content.get("fails") or 0) + 1
        content["confidence"] = _confidence(
            int(content.get("wins") or 0), int(content.get("fails") or 0), int(content.get("uses") or 0),
        )
        await db.execute("UPDATE memory SET content=? WHERE id=?", (_dumps(content), mid))


def format_lessons_block(lessons: list[dict]) -> str:
    if not lessons:
        return ""
    from .methodology import format_methodology
    lines = [
        "## 进化经验（CTF 与红队共用。只作思路启发：按当前图上的栈/线索选用并当场验证；"
        "禁止当作本题步骤清单，禁止套用 IP/路径/题号/payload）"
    ]
    for it in lessons[:6]:
        c = scrub_lesson(it.get("content") or it) or {}
        text = format_methodology(
            when=list(c.get("when") or []),
            do=list(c.get("do") or []),
            avoid=list(c.get("avoid") or []),
            chain=str(c.get("chain") or ""),
            route=str(c.get("route") or ""),
            method=str(c.get("method") or ""),
            idea=str(c.get("idea") or ""),
        )
        if text:
            lines.append("- " + text[:360])
    if len(lines) <= 1:
        return ""
    return "\n".join(lines)


def tactics_from_lessons(lessons: list[dict]) -> set[str]:
    from .methodology import keep_tactic
    out: set[str] = set()
    for it in lessons or []:
        c = it.get("content") or it
        for t in c.get("do") or []:
            k = keep_tactic(str(t))
            if k:
                out.add(k)
    return out


def avoid_from_lessons(lessons: list[dict]) -> set[str]:
    from .methodology import keep_tactic
    out: set[str] = set()
    for it in lessons or []:
        c = it.get("content") or it
        for t in c.get("avoid") or []:
            k = keep_tactic(str(t))
            if k:
                out.add(k)
    return out


EVOLVE_SYSTEM = """你是 ctf-agent 的进化编辑。只把已经确认的高危/严重漏洞或 flag 收口，蒸馏成 CTF 与红队都能用的经验。

每条必须同时给出三种可迁移内容：
- idea：思想（为什么这条路值得走）
- method：方式方法（怎么推进，不写具体 payload）
- route：路线（类型链，如 entry → vuln(sqli) → foothold）
when 只能是技术栈或线索名（php/java/auth_surface/inject_surface 等）。
do/avoid 只能是战术名（sqli/ssti/ssrf/file_read_chain/weaponize/content_enum 等）。
只解释如何消耗本条已列出的栈、线索、手法与类型链；不要写入这些列表里没有的服务或 hop。
禁止：IP、主机、端口、题号、URL、题面路径、flag 原文、getflag 当手法、Intent id、具体 payload、机械罗列工具名。
已有剧本可修订或退休，不要重复同一条。最多 3 条。
只输出 JSON：
{"lessons":[{"action":"upsert|retire","idea":"...","method":"...","route":"entry → vuln(sqli)","when":["php"],"do":["sqli"],"avoid":["content_enum"],"chain":"entry → vuln(sqli)"}]}
action=retire 时 rule 或 lesson_key 指出要降权的旧条。
"""


def parse_evolve_lessons(text: str) -> list[dict]:
    raw = (text or "").strip()
    blob = ""
    if "```" in raw:
        import re
        m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", raw, re.S)
        if m:
            blob = m.group(1)
    if not blob:
        import re
        m = re.search(r"\{[\s\S]*\}", raw)
        if m:
            blob = m.group(0)
    if not blob:
        return []
    try:
        data = json.loads(blob)
    except Exception:
        return []
    items = data.get("lessons") if isinstance(data, dict) else data
    if not isinstance(items, list):
        return []
    out: list[dict] = []
    for it in items[:3]:
        if not isinstance(it, dict):
            continue
        action = str(it.get("action") or "upsert").lower()
        when = _norm_list(it.get("when"))
        do = _norm_list(it.get("do"))
        avoid = _norm_list(it.get("avoid"))
        chain = str(it.get("chain") or it.get("route") or "")
        rule = sanitize_approach(str(it.get("rule") or ""))
        if action == "retire":
            out.append({"action": "retire", "rule": rule, "lesson_key": it.get("lesson_key")})
            continue
        got = scrub_lesson({
            "when": when, "do": do, "avoid": avoid, "chain": chain,
            "cues": when, "techniques": do, "failed_techniques": avoid,
            "rule": rule,
            "idea": it.get("idea") or "",
            "method": it.get("method") or "",
            "route": it.get("route") or chain,
        })
        if not got:
            continue
        key = str(it.get("lesson_key") or "") or lesson_key(
            when=got.get("when") or [], do=got.get("do") or [],
            avoid=got.get("avoid") or [], chain=got.get("chain") or "",
        )
        got.update({
            "action": "upsert",
            "lesson_key": key,
            "wins": 0, "fails": 0, "uses": 0,
            "confidence": 0.45,
            "source_episode_ids": [],
        })
        out.append(got)
    return out


async def _retire_lesson(spec: dict) -> None:
    key = str(spec.get("lesson_key") or "")
    row = None
    if key:
        row = await db.fetchone(
            "SELECT * FROM memory WHERE kind='lesson' AND tags LIKE ? LIMIT 1",
            (f"%lesson_key:{key}%",),
        )
    if not row and spec.get("rule"):
        row = await db.fetchone(
            "SELECT * FROM memory WHERE kind='lesson' AND content LIKE ? LIMIT 1",
            (f"%{str(spec['rule'])[:40]}%",),
        )
    if not row:
        return
    content = _loads(row["content"]) if isinstance(row.get("content"), str) else (row.get("content") or {})
    if not isinstance(content, dict):
        return
    content["fails"] = int(content.get("fails") or 0) + 2
    content["confidence"] = _confidence(
        int(content.get("wins") or 0), int(content["fails"]), int(content.get("uses") or 0),
    )
    await db.execute("UPDATE memory SET content=? WHERE id=?", (_dumps(content), row["id"]))


# ---------------------------------------------------------------- 广播减税（2026-12-24）
#
# T-Vuls 2026-12-08 那轮，18 份「收口表」各自拉起一次进化编辑会话：**0 次动作、
# 121,390 输出 token（7%）**，而提交回来的教训大量重复。两个具体浪费：
#
#   1. 每次调用都把**同一份共用剧本（12 条）**整段塞进 prompt —— 与本局技术栈无关的
#      卡（crypto 局的卡塞进 PHP web 局）占了大半；
#   2. 输入没变也照跑：同一局反复收口时，episode 与剧本一字不差，模型再蒸馏一遍同义句。
#
# 所以这里加两道：`relevant_playbook()` 只投**与本局线索同栈、且不是本题自己产出**的卡；
# `_prompt_seen()` 记住输入摘要，一字不差就不再花这一次调用。

_PB_PROMPT_MAX = 3000          # 共用剧本那一段的字符上限
_SEEN_NAME = "evolve_seen.json"


def relevant_playbook(
    playbook: list[dict], *, cues: object = "", exclude_keys: object = None, limit: int = 6,
) -> list[dict]:
    """按「与本局线索同栈」挑共用剧本，而不是无脑取前 12 条。

    `cues` 是本局的技术栈/线索串（`episode.content.tech` + `techniques`）；
    与本局线索毫无交集的卡不投 —— 它们对这次蒸馏没有信息量，只占 prompt。
    """
    # `stack_tokens_of` 吃的是**标签列表**，不是一整串文本：先切词再交给它。
    import re as _re

    def _tokens(text: object) -> set[str]:
        words = _re.findall(r"[a-z0-9_+#.-]{2,}", str(text or "").lower())
        return set(stack_tokens_of(words))

    tokens = _tokens(cues)
    skip = {str(k) for k in (exclude_keys or []) if k}
    scored: list[tuple[int, dict]] = []
    for p in playbook or []:
        raw = p.get("content") or p
        key = str((raw.get("lesson_key") if isinstance(raw, dict) else "") or "")
        if key and key in skip:
            continue
        c = scrub_lesson(raw)
        if not c:
            continue
        text = " ".join(
            " ".join(str(x) for x in c.get(k) or []) if isinstance(c.get(k), list) else str(c.get(k) or "")
            for k in ("when", "do", "avoid", "route", "chain", "idea")
        )
        hit = len(tokens & _tokens(text))
        if tokens and hit == 0:
            continue
        scored.append((hit, c))
    scored.sort(key=lambda x: -x[0])
    return [c for _h, c in scored[:limit]]


def _prompt_seen_path():
    import os

    return os.path.join(str(settings.data_dir), _SEEN_NAME)


def prompt_digest(*parts: object) -> str:
    body = "\n".join(str(p or "") for p in parts)
    return hashlib.sha1(body.encode("utf-8", "replace")).hexdigest()[:12]


def _prompt_seen(project_id: object, digest: str) -> bool:
    """同一次输入是否蒸馏过；没蒸馏过就记下并返回 False。"""
    import os

    path = _prompt_seen_path()
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            data = {}
    except (OSError, ValueError):
        data = {}
    key = str(project_id or "-")
    if data.get(key) == digest:
        return True
    data[key] = digest
    if len(data) > 400:
        data = dict(list(data.items())[-400:])
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False)
    except OSError:
        pass
    return False


async def ai_refine_playbook(
    *, recent_episodes: list[dict], playbook: list[dict], output_lang: object = None,
    project_id: str | None = None,
) -> list[dict]:
    """用一次性 Pi 蒸馏合格 episode。失败返回空，不回退机械映射。"""
    if not bool(getattr(settings, "evolve_ai", True)):
        return []
    from ..agents.pi_runtime import query_text

    ep_lines = []
    for e in recent_episodes[:4]:
        if not episode_qualifies_for_evolve(e):
            continue
        c = e.get("content") if isinstance(e.get("content"), dict) else (e.get("content") or e or {})
        if not isinstance(c, dict):
            c = {}
        findings = []
        for f in c.get("findings") or []:
            if isinstance(f, dict):
                findings.append(
                    f"{f.get('category')}/{f.get('severity')}"
                    f"{'/rt='+str(f.get('redteam_rating')) if f.get('redteam_rating') else ''}"
                    f"{'/2nd' if f.get('secondary_verified') else ''}"
                )
        ep_lines.append(
            " - ".join(x for x in (
                f"outcome={e.get('outcome') or c.get('outcome')}",
                f"milestone={c.get('milestone') or ''}",
                f"stack={c.get('tech') or e.get('target_fp') or ''}",
                f"chain={sanitize_approach(str(c.get('winning_chain') or ''))}",
                f"techniques={c.get('techniques') or []}",
                f"avoid={c.get('failed_techniques') or []}",
                f"cues={c.get('cues') or []}",
                f"findings={findings}",
                f"approach={sanitize_approach(str(c.get('approach') or ''))}",
            ) if x)
        )
    if not ep_lines:
        return []
    # 广播减税：只投与本局同栈、且不是本题自己产出的卡；不再无脑把整份剧本塞进去。
    cues = " ".join([
        str((recent_episodes[0].get("content") or {}).get("tech") or ""),
        str((recent_episodes[0].get("target_fp") or "")),
        " ".join(str(x) for x in ((recent_episodes[0].get("content") or {}).get("techniques") or [])),
    ])
    picked = relevant_playbook(playbook, cues=cues, limit=6)
    pb_lines: list[str] = []
    used = 0
    for c in picked:
        line = (
            f"- key={c.get('lesson_key')} idea={c.get('idea')} method={c.get('method')} "
            f"route={c.get('route') or c.get('chain')} when={c.get('when')} do={c.get('do')}"
        )
        if used + len(line) > _PB_PROMPT_MAX:
            break
        pb_lines.append(line)
        used += len(line)
    prompt = (
        "# 本局已确认的高危/严重洞或 flag 收口（禁止照抄题面路径）\n"
        + "\n".join(ep_lines)
        + "\n\n# 当前共用剧本（CTF/红队同一份，不要重复；已按本局栈筛过）\n"
        + ("\n".join(pb_lines) or "（空）")
        + "\n\n请蒸馏最多 3 条：思想、方式方法、路线。只消耗上面列出的栈/线索/手法，不要补链上没有的 hop。"
    )
    # 输入一字不差就不再花这次调用（同一局反复收口时最常见）。
    mark = prompt_digest(prompt)
    if _prompt_seen(project_id, mark):
        return []
    from ..agents.pi_runtime import role_model
    model = role_model(
        getattr(settings, "evolve_model", None),
        getattr(settings, "supervisor_model", None),
    )
    wait = float(getattr(settings, "evolve_timeout_sec", 90) or 90)
    applied: list[dict] = []
    from ..i18n.prompts import with_output_lang
    blob = await query_text(
        system_prompt=with_output_lang(EVOLVE_SYSTEM, output_lang),
        user_prompt=prompt,
        cwd=str(settings.data_dir),
        timeout=max(15.0, wait),
        tools=False,
        model=model,
        role="evolve",
        project_id=str(project_id or ""),
    )
    for spec in parse_evolve_lessons(blob):
        if spec.get("action") == "retire":
            await _retire_lesson(spec)
            applied.append(spec)
        else:
            row = await upsert_lesson(
                spec,
                episode_id=str((recent_episodes[0] or {}).get("id") or "") or None,
            )
            if row:
                applied.append(row)
    return applied


async def evolve_after_run(
    *, episode: dict | None, applied_ids: list[str], won: bool, project_id: str | None = None,
) -> dict:
    """跑完一局：仅 flag / 高危严重洞才蒸馏或强化。失败局、中危洞、空猎不改剧本。

    P45-1：**失败局也会记 lesson 证据**（注入过但没用 → 负贡献），
    这是原来缺的反馈环下半环。
    """
    del won
    full = episode if isinstance(episode, dict) else None
    if full and full.get("id") and not isinstance(full.get("content"), dict):
        row = await db.fetchone("SELECT * FROM memory WHERE id=?", (full["id"],))
        if row:
            content = _loads(row["content"]) if isinstance(row.get("content"), str) else (row.get("content") or {})
            if not isinstance(content, dict):
                content = {}
            full = {
                **full,
                "outcome": row.get("outcome") or full.get("outcome"),
                "content": content,
                "milestone": content.get("milestone"),
                "achievements": content.get("achievements") or [],
                "findings": content.get("findings") or [],
            }
    ok = episode_qualifies_for_evolve(full)
    distilled = None
    if ok and full and not full.get("skipped") and full.get("id"):
        distilled = await evolve_from_episode_id(str(full["id"]))
    if ok:
        await reinforce_lessons(applied_ids, won=True)
    # P45-1：无论成败都记「注入 → 结果」。
    # 之前这里 `del won`，失败局完全不给 lesson 扣分 —— 反馈环缺了一半，
    # 于是一条被反复注入、反复没用的 lesson 永远保持高 wins。
    try:
        from .governance import maybe_curate, record_evidence
        await record_evidence(applied_ids, project_id=project_id,
                              run_id=str((full or {}).get("run_id") or ""),
                              success=bool(ok))
        await maybe_curate()
    except Exception:
        pass
    return {
        "distilled": bool(distilled),
        "reinforced": len(applied_ids or []) if ok else 0,
        "ai_revised": 1 if distilled else 0,
    }


async def distill_successes(project: dict | None, graph: dict | None = None, *,
                           limit: int = 6) -> list[dict]:
    """把本项目**通关**的成功路径沉淀成可复用教训（2026-11-19 新增，P27）。

    与 `distill_failures` 完全对称：
    - 数据源从 `intents.failure_fingerprint` 换成 **已验证的攻击图路径 +
      FINDINGS.md 台账**；
    - 产物从 `avoid`（别走这条）换成 `chain` + `idea`（这样走通了）。

    动机：P25 那场 40/40 的战役里 78 条台账中 **74 条**是可迁移的成功结论
    （如「PHP 宽松比较可被 JSON 布尔 true 绕过」「布隆过滤器 mmh3 通用多碰撞」），
    却没有任何代码路径把它们变成 lesson —— 失败有蒸馏、成功没有。

    **只在本项目确已通关时产 lesson**（有正确提交的 flag 或 goal 节点），
    否则把"运气"当"手法"。返回写入的 lesson 列表（空=样本不足，不是错误）。
    """
    from ..db import db as _db
    from .successdistill import (
        build_hint_lesson,
        build_success_lesson,
        facts_from_ledger,
        winning_chain,
    )

    pid = str((project or {}).get("id") or "").strip()
    if not pid:
        return []
    # 1) 必须先确认「真通了」：正确 flag 或图上有 goal
    try:
        row = await _db.fetchone(
            "SELECT COUNT(*) AS n FROM flags WHERE project_id=? AND correct=1", (pid,)
        )
        n_flags = int((row or {}).get("n") or 0) if isinstance(row, dict) else 0
    except Exception:
        n_flags = 0
    chain = ""
    try:
        chain = winning_chain(graph or {})
    except Exception:
        chain = ""
    if n_flags <= 0 and not chain:
        return []      # 没通关不产成功经验

    # 2) 取可迁移事实。
    # 2026-11-19（P30）：**优先用父台账里「本题贡献」的条目**（有肉）。
    # P29 复盘发现：纯骨架 lesson（idea 全空）价值远低于台账流动的手法句 ——
    # 而父台账（sharedledger）正是各题收尾时抽出来的、已脱敏的手法集合。
    # 顺序：① 本题台账（第一手）；② 父台账里 source=本题 的条目（已脱敏的手法）。
    facts: list[str] = []
    env_notes: list[tuple[str, str]] = []
    try:
        import os
        from ..config import settings as _settings
        ws = os.path.join(str(_settings.workspaces_dir), pid)
        fp = os.path.join(ws, "FINDINGS.md")
        if os.path.isfile(fp):
            with open(fp, encoding="utf-8", errors="ignore") as f:
                _ledger_text = f.read()
            facts = facts_from_ledger(_ledger_text, limit=limit)
            # P40-2：同一次读文件顺带取「提示 / 人工指令」（ENV 段）
            try:
                from .successdistill import facts_from_env_notes as _env_facts
                env_notes = _env_facts(_ledger_text, limit=6)
            except Exception:
                env_notes = []
    except Exception:
        facts = []
    # ② 父台账补肉：本台账抽不满时，从父台账找本题来源的条目
    if len(facts) < 2:
        try:
            import os
            from ..config import settings as _settings
            from .sharedledger import read_shared
            parent_id = str((project or {}).get("parent_id") or "").strip()
            if parent_id:
                parent_ws = os.path.join(str(_settings.workspaces_dir), parent_id)
                for ln in read_shared(parent_ws, limit=200):
                    # 条目形态：- [SHARED] <事实> | 来源: <题名> | 时刻: HH:MM
                    if f"来源: {name_hint}" in ln if (name_hint := str((project or {}).get("name") or "")) else False:
                        body = ln.split("]", 1)[1].split("|")[0].strip()
                        if body and body not in facts:
                            facts.append(body)
                facts = facts[:limit]
        except Exception:
            pass

    # P34：一条手法一条 lesson。
    # 此前把 facts 拼成一条草稿，而 lesson_key 由 when|do|avoid|chain 决定、
    # 本路径前三者恒空 → key 退化成 chain → 196 条手法塌进同一条 lesson，
    # 每次 _merge_lesson 用新 idea 覆盖旧 idea（v1 实测只剩 1 条 idea，wins=2656）。
    drafts: list[dict] = []
    for _f in facts:
        try:
            _d = build_success_lesson(facts=[_f], chain=chain, confidence=0.6)
        except Exception:
            _d = None
        if _d:
            drafts.append(_d)
    # P40-2：把「提示 / 人工指令」也做成判据型 lesson（origin=hint/steer）。
    # 这类知识以前完全不进库：BCTF2026 那轮 5 题用了平台提示、7 题有人工干预，
    # 知识库里含「steer/人工提示」的 lesson 是 0 条。
    hint_drafts: list[dict] = []
    try:
        from .methodology import graph_methodology_signals as _graph_sig
        _sig = sorted(_graph_sig(graph or {}))[:8]
    except Exception:
        _sig = []
    for _kind, _fact in (env_notes or []):
        try:
            _hd = build_hint_lesson(_kind, _fact, when=_sig)
        except Exception:
            _hd = None
        if _hd:
            hint_drafts.append(_hd)
    if not drafts and not hint_drafts:
        return []
    # P31-1(A)：台账手法同步回流 deskb 检索层。
    # 此前 facts 只进 lesson（memory 表），三层检索（route/semroute/cve）
    # 与 deskb atom 都看不见 —— 同手法下一场仍要重推。facts 已经过
    # transferable_fact 脱敏（无 IP/flag/路径/密钥），够格进 campaign_atoms。
    if facts:
        try:
            _backfill_deskb_campaign_atoms(facts, project=project)
        except Exception:
            pass  # 回写失败绝不能挡收尾
    out: list[dict] = []
    for draft in list(drafts) + hint_drafts:
        try:
            got = await upsert_lesson(draft)
        except Exception:
            continue
        if got:
            out.append(got)
    return out


def _backfill_deskb_campaign_atoms(facts: list[str], *, project: dict | None = None) -> dict:
    """把已脱敏的台账手法追加进 deskb campaign_atoms.json（检索层回流）。

    输入 facts 已经过 successdistill.transferable_fact 脱敏与"有手法"判定。
    domain 按项目题型（ctf_category）归一；取不到默认 web。
    返回 deskb.append_campaign_atoms 的统计；任何异常吞掉返回空。
    """
    import os
    import sys
    try:
        from ..config import REPO_ROOT as _root
        tools_dir = os.path.join(str(_root), "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        import deskb  # type: ignore
    except Exception:
        return {}
    cat = str(((project or {}).get("config") or {}).get("ctf_category") or "").strip().lower()
    domain = cat if cat in ("web", "pwn", "reverse", "crypto", "misc") else "web"
    entries = []
    for f in facts or []:
        s = str(f or "").strip()
        if len(s) < 12:
            continue
        entries.append({
            "atom": s,
            "condition": "",
            "domain": domain,
            "tags": [],
            "derived_signal": s,
        })
    if not entries:
        return {}
    try:
        return deskb.append_campaign_atoms(entries)
    except Exception:
        return {}


async def distill_failures(project: dict | None, graph: dict | None = None, *,
                           min_fails: int = 2, limit: int = 200) -> list[dict]:
    """把本项目**失败**的 intent 汇总成可复用教训（2026-11-17 新增）。

    动机：本模块原本只在 getflag / high_critical_finding 时蒸馏（见
    EVOLVE_MILESTONES），但 SOP 的战役数据说未解题吞掉 46% 的时长。
    「这个形状上 A/B/C 都不 work」这类结论下次遇到同形状能直接省半小时，
    价值不比成功经验低。

    数据源是 `intents` 表已有的 failure_fingerprint（graph/store.py 逐条落库），
    不做任何新采集。基础设施噪声（502/timeout/连接拒绝）由 faildistill 过滤，
    不会污染成「手法无效」。

    返回写入的 lesson 列表（空列表=样本不足，不是错误）。
    """
    from ..db import db as _db
    from .faildistill import aggregate_failures

    pid = str((project or {}).get("id") or "").strip()
    if not pid:
        return []
    try:
        rows = await _db.fetchall(
            "SELECT id, status, strategy_key, result_summary, failure_fingerprint,"
            " tags FROM intents WHERE project_id=? "
            "ORDER BY created_at DESC LIMIT ?",
            (pid, int(limit)),
        )
    except Exception:
        return []
    drafts = aggregate_failures([dict(r) for r in (rows or [])], min_fails=min_fails)
    written: list[dict] = []
    for draft in drafts:
        try:
            got = await upsert_lesson(draft)
            if got:
                written.append(got)
        except Exception:
            continue
    return written
