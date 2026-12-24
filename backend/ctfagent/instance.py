"""Benchmark instance epochs and instance-scoped attack-graph facts.

The pure functions in this module deliberately know nothing about the database.
A successful platform ``start`` advances the epoch; only dynamic access facts are
then marked stale.  Vulnerability/source knowledge and accepted flags survive.
"""
from __future__ import annotations

import json
import re
from copy import deepcopy
from typing import Any

_DYNAMIC_PREFIXES = (
    "foothold:", "cred:", "credential:", "session:", "relay:", "channel:",
    "webshell:", "goal:shell",
)
_DYNAMIC_TAGS = {
    "foothold", "credential", "credentials", "session", "relay", "channel",
    "webshell", "getshell", "shell",
}
_DYNAMIC_DETAIL_KEYS = {"foothold", "session", "relay", "channel", "webshell"}
_CVE_RE = re.compile(r"(?<![a-z0-9])cve[-_:]?\d{4}[-_:]?\d{3,}(?![a-z0-9])", re.IGNORECASE)


def _tags(node: dict) -> list[str]:
    raw = node.get("tags") or []
    if isinstance(raw, str):
        try:
            decoded = json.loads(raw)
            raw = decoded if isinstance(decoded, list) else [raw]
        except (TypeError, ValueError):
            raw = [raw]
    return [str(x) for x in raw] if isinstance(raw, (list, tuple)) else []


def _detail(node: dict) -> Any:
    raw = node.get("detail")
    if not isinstance(raw, str):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return raw


def is_accepted_flag(node: dict | None) -> bool:
    """Flag goals are accepted facts, not ephemeral shell/channel state."""
    node = node if isinstance(node, dict) else {}
    key = str(node.get("key") or "").strip().lower()
    tags = {str(t).strip().lower() for t in _tags(node)}
    return key.startswith("goal:flag") or (
        str(node.get("type") or "").lower() == "goal"
        and bool(tags & {"flag", "getflag", "accepted_flag", "flag_accepted"})
    )


def node_fact_class(node: dict | None) -> str:
    """Return ``dynamic`` or ``static`` without mutating *node*.

    Explicit channel/session/relay evidence is dynamic even when it is attached
    to a vulnerability node.  An ordinary vuln/source/CVE remains static.
    """
    node = node if isinstance(node, dict) else {}
    if is_accepted_flag(node):
        return "static"
    ntype = str(node.get("type") or "").strip().lower()
    key = str(node.get("key") or "").strip().lower()
    tags = {str(t).strip().lower() for t in _tags(node)}
    detail = _detail(node)
    detail_keys = {str(k).strip().lower() for k in detail} if isinstance(detail, dict) else set()
    if (
        ntype in {"foothold", "credential"}
        or (ntype == "goal" and not is_accepted_flag(node))
        or key.startswith(_DYNAMIC_PREFIXES)
        or bool(tags & _DYNAMIC_TAGS)
        or bool(detail_keys & _DYNAMIC_DETAIL_KEYS)
    ):
        return "dynamic"
    blob = " ".join([key, str(node.get("title") or ""), *sorted(tags)])
    if ntype == "vuln" or key.startswith(("vuln:", "source:", "cve:")) or _CVE_RE.search(blob):
        return "static"
    return "static"


def is_dynamic_node(node: dict | None) -> bool:
    return node_fact_class(node) == "dynamic"


def mark_stale(node: dict, epoch: int, *, previous_epoch: int = 0) -> dict:
    """Return a stale copy of a dynamic node; static nodes are returned unchanged.

    ``detail.instance_epoch`` is the epoch at which the fact became stale;
    ``fact_instance_epoch`` records the epoch whose access fact needs a retest.
    """
    out = deepcopy(node)
    if not is_dynamic_node(out):
        return out
    current = max(1, int(epoch))
    previous = max(0, int(previous_epoch or 0))
    raw_detail = _detail(out)
    if isinstance(raw_detail, dict):
        detail = deepcopy(raw_detail)
    elif raw_detail not in (None, ""):
        detail = {"evidence": raw_detail}
    else:
        detail = {}
    detail.update({
        "instance_epoch": current,
        "fact_instance_epoch": previous,
        "stale": True,
        "stale_reason": "instance_changed",
        "retest_required": True,
    })
    tags = [t for t in _tags(out) if not t.lower().startswith("instance_epoch:")]
    for tag in ("stale", "retest_required", f"instance_epoch:{current}"):
        if tag not in tags:
            tags.append(tag)
    out.update({
        "status": "stale",
        "tags": tags,
        "detail": detail,
        "stale": True,
        "retest_required": True,
        "instance_epoch": current,
    })
    return out


def extract_instance_id(response: Any) -> str:
    """Extract common platform instance/container ids, never a generic challenge id."""
    if isinstance(response, (str, int)):
        return str(response).strip()
    if not isinstance(response, dict):
        return ""
    for key in (
        "instance_id", "instanceId", "instance_uuid", "container_instance_id",
        "container_id", "containerId", "scene_id", "sceneId",
    ):
        value = response.get(key)
        if value not in (None, "") and not isinstance(value, (dict, list)):
            return str(value).strip()
    for key in ("instance", "container", "scene", "data", "result"):
        value = response.get(key)
        if isinstance(value, dict):
            found = extract_instance_id(value)
            if found:
                return found
            nested_id = value.get("id")
            if key == "instance" and nested_id not in (None, ""):
                return str(nested_id).strip()
    return ""


def advance_instance(config: dict | None, response: Any = None, *, instance_id: Any = "") -> dict:
    """Return config with the next epoch and an optional platform instance id."""
    out = deepcopy(config) if isinstance(config, dict) else {}
    benchmark = out.get("benchmark") if isinstance(out.get("benchmark"), dict) else {}
    benchmark = deepcopy(benchmark)
    try:
        old = max(0, int(out.get("instance_epoch") or benchmark.get("instance_epoch") or 0))
    except (TypeError, ValueError):
        old = 0
    epoch = old + 1
    found = str(instance_id or "").strip() or extract_instance_id(response)
    out["instance_epoch"] = epoch
    out["previous_instance_epoch"] = old
    benchmark["instance_epoch"] = epoch
    if found:
        out["platform_instance_id"] = found
        benchmark["instance_id"] = found
    out["benchmark"] = benchmark
    # 实例重建 → 平台很可能重新生成旗值，旧值作废：
    # ① 清掉「已接受旗值」缓存（否则新实例上真旗会被旧缓存挡住）；
    # ② 记下本 epoch 清过，供回合指令提示「不要沿用旧值」。
    out.pop("accepted_flags", None)
    out["flag_epoch_cleared"] = epoch
    return out


async def mark_project_dynamic_stale(
    project_id: str,
    epoch: int,
    *,
    previous_epoch: int = 0,
) -> int:
    """Minimal DB adapter for ``mark_stale``; accepted flag rows are never touched."""
    if not project_id:
        return 0
    from .db import _dumps, _loads, db, now

    rows = await db.fetchall("SELECT * FROM nodes WHERE project_id=?", (project_id,))
    changed = 0
    for row in rows or []:
        node = dict(row)
        node["tags"] = _loads(row.get("tags")) or []
        node["detail"] = _loads(row.get("detail"))
        if not is_dynamic_node(node):
            continue
        stale = mark_stale(node, epoch, previous_epoch=previous_epoch)
        await db.execute(
            "UPDATE nodes SET status=?, tags=?, detail=?, updated_at=? WHERE project_id=? AND key=?",
            (
                "stale", _dumps(stale["tags"]), _dumps(stale["detail"]), now(),
                project_id, row["key"],
            ),
        )
        changed += 1
    if changed:
        from .graph.store import invalidate_graph_cache
        invalidate_graph_cache(project_id)
    return changed


__all__ = [
    "advance_instance", "extract_instance_id", "is_accepted_flag", "is_dynamic_node",
    "mark_project_dynamic_stale", "mark_stale", "node_fact_class",
]
