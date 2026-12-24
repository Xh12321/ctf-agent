"""Confirmed-fact driven, per-host multi-stage chain state.

The module is deliberately a pure view over an attack-graph snapshot.  The only
write performed here is the small, atomic ``chain.json`` checkpoint; graph and
session stores remain owned by their respective modules.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

PHASES = ("recon", "analysis", "exploitation", "foothold", "lateral", "complete")

_TASK_DESCRIPTIONS = {
    "chain_access_replay": "Replay the confirmed access from shells.json; record only the reconnect/evidence reference.",
    "chain_local_state": "Capture local identity, host and privilege state; persist command output as evidence references.",
    "chain_credential_review": "Review post-exploit/creds_*.json and local credential sources for reusable access.",
    "chain_privesc_candidates": "Enumerate and independently verify local privilege-escalation candidates.",
    # Discovering an address is not permission to connect to it.
    "chain_network_discovery": (
        "From the confirmed access, collect local interfaces, routes, /etc/hosts and neighbours; "
        "this needs no new target or scope. Access to a newly discovered IP still requires "
        "the existing report_pivot/scope approval."
    ),
}
_DEFAULT_TASK_STRATEGIES = (
    "chain_access_replay",
    "chain_local_state",
    "chain_credential_review",
    "chain_network_discovery",
)
_PRIVESC_TASK_STRATEGY = "chain_privesc_candidates"
_NEGATIVE = {
    "candidate", "disproved", "excluded", "false", "false_positive", "hypothesis",
    "negative", "out_of_scope", "pending", "proposed", "rejected", "stale", "unconfirmed",
    "unverified",
}
_NEGATIVE_TAGS = {
    "candidate", "disproved", "excluded", "false-positive", "hypothesis", "out-of-scope",
    "placeholder", "proposed", "rejected", "retest_required", "retest-required", "stale",
    "unconfirmed", "unverified",
}
_HOST_AT = re.compile(r"@(\[[0-9a-fA-F:]+\]|[A-Za-z0-9](?:[\w.-]{0,251}[A-Za-z0-9])?)(?::\d+)?$")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_EV_MARK = re.compile(r"\[ev:([0-9a-fA-F]{6,64})(?:\s+([^\]\s]+))?[^\]]*\]")
_SHA256 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")


def _items(value: Any) -> list:
    return list(value) if isinstance(value, (list, tuple)) else []


def _tags(obj: dict) -> list[str]:
    raw = obj.get("tags") or []
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:
            raw = [raw]
    return [str(x) for x in _items(raw)]


def _clean_host(value: Any) -> str:
    host = str(value or "").strip().lower().rstrip(".")
    if host.startswith("host:"):
        host = host[5:]
    if host.startswith("[") and "]" in host:
        return host[1:host.index("]")]
    if host.count(":") == 1 and host.rsplit(":", 1)[1].isdigit():
        host = host.split(":", 1)[0]
    return host.strip().rstrip(".")


def _node_host(node: dict) -> str:
    direct = _clean_host(node.get("host"))
    if direct:
        return direct
    for tag in _tags(node):
        if tag.lower().startswith("host:"):
            host = _clean_host(tag)
            if host:
                return host
    key = str(node.get("key") or "")
    for prefix in ("target:", "info:host:", "info:scope-expanded:"):
        if key.startswith(prefix):
            rest = key[len(prefix):].split("/", 1)[0]
            host = _clean_host(rest)
            if host:
                return host
    match = _HOST_AT.search(key)
    if match:
        return _clean_host(match.group(1))
    match = _IPV4.search(key)
    return _clean_host(match.group(0)) if match else ""


def _in_scope(obj: dict) -> bool:
    if obj.get("scope") is False or obj.get("in_scope") is False:
        return False
    status = str(obj.get("status") or "").strip().lower()
    tags = {str(t).lower() for t in _tags(obj)}
    return status != "out_of_scope" and "out-of-scope" not in tags


def _stale_fact(obj: dict) -> bool:
    if not isinstance(obj, dict):
        return False
    if str(obj.get("status") or "").strip().lower() == "stale":
        return True
    if {"stale", "retest_required", "retest-required"} & {t.lower() for t in _tags(obj)}:
        return True
    detail = obj.get("detail")
    if isinstance(detail, str):
        try:
            detail = json.loads(detail)
        except (TypeError, ValueError):
            detail = {}
    return isinstance(detail, dict) and bool(detail.get("stale") or detail.get("retest_required"))


def stale_facts(graph: dict | None) -> list[dict]:
    """Compact restore hints; never include credential/session/flag values."""
    out: list[dict] = []
    for node in _items((graph or {}).get("nodes")):
        if not isinstance(node, dict) or not _stale_fact(node):
            continue
        detail = node.get("detail") if isinstance(node.get("detail"), dict) else {}
        try:
            epoch = int(node.get("instance_epoch") or detail.get("instance_epoch") or 0)
        except (TypeError, ValueError):
            epoch = 0
        out.append({
            "key": str(node.get("key") or node.get("id") or ""),
            "instance_epoch": epoch,
            "retest_required": True,
        })
    return out


def _confirmed(obj: dict) -> bool:
    if not isinstance(obj, dict) or not _in_scope(obj) or _stale_fact(obj):
        return False
    status = str(
        obj.get("verification_status") or obj.get("status") or ""
    ).strip().lower()
    if status in _NEGATIVE:
        return False
    if obj.get("confirmed") is False or obj.get("verified") is False:
        return False
    return not (_NEGATIVE_TAGS & {str(t).lower() for t in _tags(obj)})


def _asset_host(key: Any) -> str:
    return _node_host({"key": str(key or "")})


def _edge_end(edge: dict, side: str) -> str:
    if side == "src":
        return str(edge.get("from") or edge.get("src") or "")
    return str(edge.get("to") or edge.get("dst") or "")


def _landed_shell(node: dict) -> bool:
    ntype = str(node.get("type") or "")
    if ntype not in ("foothold", "goal"):
        return False
    key = str(node.get("key") or "")
    tags = {str(t).lower() for t in _tags(node)}
    return bool(
        node.get("is_rce") or node.get("landed") or node.get("access_confirmed")
        or key.startswith(("goal:shell", "foothold:shell"))
        or tags & {"getshell", "shell", "webshell", "rce", "session"}
        or ntype == "foothold"
    )


def _fact_label(node: dict) -> str:
    key = str(node.get("key") or node.get("id") or "fact")
    ntype = str(node.get("type") or "fact")
    # Flag values and large details must never leak into a chain summary.
    if ntype == "goal" and key.startswith("goal:flag"):
        return f"goal:{key}"
    title = " ".join(str(node.get("title") or "").split())[:100]
    return f"{ntype}:{key}" + (f" ({title})" if title and title != key else "")


def _analyze(graph: dict | None) -> dict[str, dict]:
    graph = graph if isinstance(graph, dict) else {}
    nodes = [n for n in _items(graph.get("nodes")) if isinstance(n, dict) and _in_scope(n)]
    by_key = {str(n.get("key") or ""): n for n in nodes if n.get("key")}
    edges = [e for e in _items(graph.get("edges")) if isinstance(e, dict) and _in_scope(e)]
    states: dict[str, dict] = {}

    def state(host: str) -> dict:
        return states.setdefault(host, {
            "analysis": False, "exploitation": False, "foothold": False,
            "lateral": False, "complete": False, "goals": 0,
            "evidence": [], "sources": [],
        })

    assigned: dict[str, str] = {}
    for node in nodes:
        key = str(node.get("key") or "")
        host = _node_host(node)
        if key and host:
            assigned[key] = host
        # A target establishes host existence, not recon evidence.
        if host and (str(node.get("type") or "") == "target" or key.startswith(
            ("target:", "info:host:", "info:scope-expanded:")
        )):
            state(host)

    # CONTAINS is same-host topology.  Propagate it before considering findings;
    # never propagate through PIVOTS_TO, which joins different hosts by design.
    for _ in range(max(1, min(8, len(nodes)))):
        changed = False
        for edge in edges:
            if str(edge.get("relation") or "") != "CONTAINS":
                continue
            src, dst = _edge_end(edge, "src"), _edge_end(edge, "dst")
            if src in assigned and dst in by_key and dst not in assigned:
                assigned[dst] = assigned[src]
                changed = True
            elif dst in assigned and src in by_key and src not in assigned:
                assigned[src] = assigned[dst]
                changed = True
        if not changed:
            break
    if len(states) == 1:
        only = next(iter(states))
        for key in by_key:
            assigned.setdefault(key, only)

    def add_fact(host: str, source: dict, label: str = "") -> None:
        st = state(host)
        text = label or _fact_label(source)
        if text not in st["evidence"]:
            st["evidence"].append(text)
        st["sources"].append(source)

    for node in nodes:
        key = str(node.get("key") or "")
        ntype = str(node.get("type") or "")
        if ntype == "target" or not _confirmed(node):
            continue
        host = assigned.get(key) or _node_host(node)
        if not host:
            continue
        st = state(host)
        if ntype in ("info", "service", "danger", "credential", "honeypot"):
            st["analysis"] = True
            add_fact(host, node)
        elif ntype == "vuln":
            st["exploitation"] = True
            add_fact(host, node)
        elif ntype == "foothold":
            if _landed_shell(node):
                st["foothold"] = True
                add_fact(host, node)
        elif ntype == "goal":
            if key.startswith("goal:flag") or "getflag" in {t.lower() for t in _tags(node)}:
                st["goals"] += 1
                st["complete"] = True
                add_fact(host, node)
            elif _landed_shell(node):
                st["foothold"] = True
                add_fact(host, node)
        else:
            st["analysis"] = True
            add_fact(host, node)

    for finding in _items(graph.get("findings")):
        if not isinstance(finding, dict) or not _confirmed(finding):
            continue
        node_key = str(finding.get("node_key") or "")
        if node_key in by_key and _stale_fact(by_key[node_key]):
            continue
        host = assigned.get(node_key) or _node_host(finding)
        if not host and node_key in by_key:
            host = _node_host(by_key[node_key])
        if not host:
            continue
        category = str(finding.get("category") or "info").lower()
        st = state(host)
        if category in ("info", "credential", "credentials", "hardcoded_secret", "key_leak"):
            st["analysis"] = True
        else:
            st["exploitation"] = True
        label = f"finding:{node_key or finding.get('id') or category} ({category})"
        add_fact(host, finding, label)

    for edge in edges:
        if str(edge.get("relation") or "") != "PIVOTS_TO" or not _confirmed(edge):
            continue
        src_key, dst_key = _edge_end(edge, "src"), _edge_end(edge, "dst")
        if any(_stale_fact(by_key[key]) for key in (src_key, dst_key) if key in by_key):
            continue
        src = assigned.get(src_key) or _asset_host(src_key)
        dst = assigned.get(dst_key) or _asset_host(dst_key)
        if src:
            st = state(src)
            st["lateral"] = True
            label = f"PIVOTS_TO:{src_key}->{dst_key}"
            if label not in st["evidence"]:
                st["evidence"].append(label)
        # Merely discovering a new target must not advance it past recon.  If it
        # has its own confirmed shell, the incoming verified pivot is relevant.
        if dst and dst in states and states[dst]["foothold"]:
            states[dst]["lateral"] = True
            label = f"PIVOTS_TO:{src_key}->{dst_key}"
            if label not in states[dst]["evidence"]:
                states[dst]["evidence"].append(label)

    expected_flags = _expected_flag_count(graph)
    for host, st in states.items():
        # 多 flag 题的一面 goal 只是阶段进度，不能提前标成 complete。
        if expected_flags > 1 and int(st.get("goals") or 0) < expected_flags:
            st["complete"] = False
        if st["complete"]:
            phase = "complete"
        elif st["lateral"]:
            phase = "lateral"
        elif st["foothold"]:
            phase = "foothold"
        elif st["exploitation"]:
            phase = "exploitation"
        elif st["analysis"]:
            phase = "analysis"
        else:
            phase = "recon"
        st["phase"] = phase
        st["host"] = host
    return states


def _record_host(record: dict) -> str:
    host = _node_host(record)
    if host:
        return host
    strategy = str(record.get("strategy_key") or "")
    match = re.match(r"^chain:([^:]+)::chain_", strategy)
    if match:
        return _clean_host(match.group(1))
    for key in _items(record.get("from")) + _items(record.get("from_keys")):
        host = _asset_host(key)
        if host:
            return host
    return ""


def _mentions_host(record: dict, host: str) -> bool:
    text = " ".join(str(record.get(k) or "") for k in (
        "key", "id", "description", "rationale", "result_summary", "failure_fingerprint",
    )).lower()
    return bool(host) and re.search(r"(?<![\w.-])" + re.escape(host.lower()) + r"(?![\w.-])", text)


def _task_exists(task: dict, records: list) -> bool:
    strategy = task["strategy_key"]
    host = task["host"]
    for record in records:
        if isinstance(record, str):
            text = record.lower()
            if strategy in text and host.lower() in text:
                return True
            continue
        if not isinstance(record, dict):
            continue
        keys = {str(record.get(k) or "") for k in ("key", "id", "task_key")}
        if task["key"] in keys:
            return True
        raw_strategy = str(record.get("strategy_key") or record.get("strategy") or "")
        record_strategy = raw_strategy.split("::")[-1]
        tags = {str(t).lower() for t in _tags(record)}
        marked = strategy in tags or f"strategy:{strategy}" in tags
        if not marked and record_strategy != strategy:
            continue
        rh = _record_host(record)
        if rh == host or (not rh and _mentions_host(record, host)):
            # Open/active work de-duplicates; verified/completed and explicit
            # disproved/negative facts make regeneration equally undesirable.
            return True
    return False


_PRIVESC_ACCESS_CLUE_RE = re.compile(
    r"root[-_ ]only.{0,40}flag|flag.{0,40}root[-_ ]only|"
    r"/root/(?:flag|rootflag|secret)|(?:requires?|needs?)\s+root\b|"
    r"root\s+(?:permission|privilege)|仅\s*root|只有\s*root|需要\s*root|"
    r"root\s*权限|root\s*才能|"
    r"\bsudo\s+-l\b|\bsudoers\b|\bNOPASSWD\b|"
    r"\bSUID\b|\bsetuid\b|[-]rws|"
    r"\bcap_[a-z0-9_]+\b|\bgetcap\b|"
    r"capabilit(?:y|ies).{0,40}(?:root|priv|escalat|setuid|sys_admin)",
    re.I,
)
_PRIVESC_DENIED_RE = re.compile(r"permission denied|\bEACCES\b|权限不足|权限被拒绝", re.I)
_SSH_AUTH_DENIED_RE = re.compile(
    r"permission denied\s*\((?:publickey|password|keyboard-interactive)|"
    r"authentication failed",
    re.I,
)
_PRIVESC_NEGATIVE_RE = re.compile(
    r"(?:no|not|without|none).{0,24}(?:sudo|suid|setuid|capabilit|privesc)|"
    r"(?:sudo|suid|setuid|capabilit|privesc).{0,24}(?:not found|unavailable|disproved|not exploitable)|"
    r"(?:无|没有|未发现|不存在).{0,20}(?:提权|sudo|suid|setuid|capabilit)|"
    r"(?:提权|sudo|suid|setuid|capabilit).{0,20}(?:已否证|不可利用)",
    re.I,
)
_FLAG_HUNT_NEGATIVE_RE = re.compile(
    r"(?:no|not|none).{0,20}flag|flag.{0,20}(?:not found|unavailable)|"
    r"(?:无|没有|未找到|未发现).{0,16}flag|flag.{0,16}(?:未找到|不存在)",
    re.I,
)
_FLAG_HUNT_CLUE_RE = re.compile(
    r"(?:/root/)?flag(?:\.txt)?\b|flag\{|"
    r"(?:found|located|read|reading|path).{0,24}flag|"
    r"flag.{0,24}(?:found|located|permission denied|path|file)|"
    r"(?:找到|定位|读取|路径|文件).{0,16}flag|flag.{0,16}(?:位于|路径|文件|权限|读取)",
    re.I,
)


def _evidence_blob(source: dict) -> str:
    """Bounded text from a confirmed graph fact, never from generated tasks."""
    parts: list[str] = []
    for key in (
        "key", "title", "detail", "description", "evidence", "category", "tags",
        "proof_detail", "result_summary",
    ):
        value = source.get(key)
        if value in (None, ""):
            continue
        if isinstance(value, (dict, list, tuple)):
            try:
                value = json.dumps(value, ensure_ascii=False, default=str)
            except Exception:
                value = str(value)
        parts.append(str(value))
    return " ".join(parts)[:32768]


def _has_privesc_clue(sources: list) -> bool:
    for source in sources:
        if not isinstance(source, dict):
            continue
        text = _evidence_blob(source)
        clues = list(_PRIVESC_ACCESS_CLUE_RE.finditer(text))
        strong_clue = re.search(
            r"root[-_ ]only|/root/|\bNOPASSWD\b|sudo\s+-l.{0,80}\bALL\b", text, re.I,
        )
        if clues and (not _PRIVESC_NEGATIVE_RE.search(text) or strong_clue):
            return True
        # SSH authentication failures are not local privilege evidence.
        if _PRIVESC_DENIED_RE.search(text) and not _SSH_AUTH_DENIED_RE.search(text):
            return True
    return False


def _has_flag_hunt_clue(sources: list) -> bool:
    for source in sources:
        if not isinstance(source, dict):
            continue
        # An accepted goal is a result, not a new lead; a bare RCE finding is not
        # flag-specific evidence either.
        if str(source.get("type") or "") == "goal":
            continue
        if str(source.get("category") or "").lower() in ("rce", "command_injection"):
            continue
        text = _evidence_blob(source)
        concrete_value = bool(re.search(r"/(?:root/)?flag(?:\.txt)?\b|flag\{", text, re.I))
        if _FLAG_HUNT_NEGATIVE_RE.search(text) and not concrete_value:
            continue
        if _FLAG_HUNT_CLUE_RE.search(text):
            return True
    return False


def postex_evidence(graph: dict | None) -> dict[str, set[str]]:
    """Return per-host evidence gates shared by task derivation and delegate lanes."""
    states = _analyze(graph)
    active = {
        host for host, st in states.items() if st.get("phase") in ("foothold", "lateral")
    }
    return {
        "hosts": active,
        "privesc": {host for host in active if _has_privesc_clue(states[host]["sources"])},
        "flag_hunt": {host for host in active if _has_flag_hunt_clue(states[host]["sources"])},
    }


def required_foothold_tasks(graph: dict | None) -> list[dict]:
    """Return deterministic missing post-foothold microtasks for each host."""
    states = _analyze(graph)
    graph = graph if isinstance(graph, dict) else {}
    records: list = []
    for name in ("intents", "disproved", "tasks", "negative_facts"):
        records.extend(_items(graph.get(name)))
    # Confirmed/negative chain marker nodes are also completion/suppression facts.
    records.extend(_items(graph.get("nodes")))
    out: list[dict] = []
    for host in sorted(states):
        phase = states[host]["phase"]
        if phase not in ("foothold", "lateral"):
            continue
        strategies = list(_DEFAULT_TASK_STRATEGIES)
        if _has_privesc_clue(states[host]["sources"]):
            # One conditional candidate-review task is the only automatic privesc
            # entry. Existing terminal/negative records suppress it via _task_exists.
            strategies.append(_PRIVESC_TASK_STRATEGY)
        for strategy in strategies:
            task = {
                "key": f"chain:{host}:{strategy}",
                "strategy_key": strategy,
                "description": f"[{host}] {_TASK_DESCRIPTIONS[strategy]}",
                "host": host,
                "phase": phase,
            }
            if not _task_exists(task, records):
                out.append(task)
    return out


def _expected_flag_count(graph: dict | None) -> int:
    graph = graph if isinstance(graph, dict) else {}
    expected = 0
    for container in (graph, graph.get("stats") if isinstance(graph.get("stats"), dict) else {}):
        for key in ("flags_needed", "flag_count"):
            try:
                expected = max(expected, int(container.get(key) or 0))
            except (TypeError, ValueError):
                pass
    if expected <= 0:
        flags = [f for f in _items(graph.get("flags")) if not isinstance(f, dict) or f.get("correct", True)]
        expected = len(flags)
    if expected <= 0 and graph.get("multi_flag") is True:
        expected = 2
    return max(0, expected)


def _multi_flag(graph: dict | None) -> bool:
    graph = graph if isinstance(graph, dict) else {}
    if graph.get("multi_flag") is True:
        return True
    for container in (graph, graph.get("stats") if isinstance(graph.get("stats"), dict) else {}):
        for key in ("flags_needed", "flag_count", "flags_correct"):
            try:
                if int(container.get(key) or 0) > 1:
                    return True
            except (TypeError, ValueError):
                pass
    flags = [f for f in _items(graph.get("flags")) if not isinstance(f, dict) or f.get("correct", True)]
    if len(flags) > 1:
        return True
    goals = [
        n for n in _items(graph.get("nodes")) if isinstance(n, dict) and _confirmed(n)
        and str(n.get("key") or "").startswith("goal:flag")
    ]
    return len(goals) > 1


def _multi_stage(graph: dict | None, states: dict[str, dict]) -> bool:
    return bool(
        len(states) > 1
        or any(st["foothold"] or st["lateral"] for st in states.values())
        or _multi_flag(graph)
        or bool(stale_facts(graph))
    )


def chain_status(graph: dict | None) -> dict:
    """Build independent per-host phases using confirmed graph facts only."""
    states = _analyze(graph)
    tasks = required_foothold_tasks(graph)
    by_host: dict[str, list[dict]] = {}
    for task in tasks:
        by_host.setdefault(task["host"], []).append(task)
    hosts = {}
    for host in sorted(states):
        st = states[host]
        phase = st["phase"]
        if phase in ("foothold", "lateral"):
            next_items = [f"{t['strategy_key']}: {t['description']}" for t in by_host.get(host, [])]
        elif phase == "recon":
            next_items = [f"recon: enumerate confirmed services and attack surface on {host}"]
        elif phase == "analysis":
            next_items = [f"analysis: validate attack-surface and credential facts on {host}"]
        elif phase == "exploitation":
            next_items = [f"exploitation: convert the confirmed vulnerability on {host} into access"]
        else:
            next_items = []
        hosts[host] = {
            "phase": phase,
            "evidence": [str(x) for x in st["evidence"]],
            "next": next_items,
        }
    return {
        "hosts": hosts,
        "multi_stage": _multi_stage(graph, states),
        "stale": stale_facts(graph),
    }


def chain_brief(graph: dict | None, max_chars: int = 2400) -> str:
    """Render a bounded handoff brief; evidence remains labels, not raw output."""
    try:
        limit = max(0, int(max_chars))
    except (TypeError, ValueError):
        limit = 2400
    if limit == 0:
        return ""
    status = chain_status(graph)
    lines = [f"CHAIN multi_stage={str(status['multi_stage']).lower()}"]
    for stale in status.get("stale") or []:
        lines.append(
            f"  STALE {stale['key']} instance_epoch={stale['instance_epoch']} "
            "retest_required=true; do not reuse old dynamic access before retest"
        )
    for host, st in status["hosts"].items():
        lines.append(f"host={host} phase={st['phase']}")
        for evidence in st["evidence"][:4]:
            lines.append("  evidence: " + " ".join(evidence.split())[:180])
        for next_item in st["next"][:5]:
            lines.append("  next: " + " ".join(next_item.split())[:220])
    return "\n".join(lines)[:limit]


def _file_sha(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return ""
    return digest.hexdigest()


def _rel_path(workspace: Path, raw: Any) -> str:
    text = str(raw or "").strip().replace("\\", "/")
    if not text or "\n" in text or len(text) > 1000:
        return ""
    path = Path(text)
    try:
        if path.is_absolute():
            text = path.resolve().relative_to(workspace.resolve()).as_posix()
        else:
            text = path.as_posix().lstrip("./")
    except (OSError, ValueError):
        return ""
    if not text or text == "chain.json" or text.startswith("../") or "/../" in text:
        return ""
    return text


def _ref(workspace: Path, path: Any = "", digest: Any = "") -> dict | None:
    sha = str(digest or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        sha = ""
    rel = _rel_path(workspace, path)
    if sha and not rel:
        candidate = workspace / "evidence" / sha[:2] / f"{sha}.txt"
        if candidate.is_file():
            rel = candidate.relative_to(workspace).as_posix()
    if rel and not sha:
        candidate = workspace / rel
        if candidate.is_file():
            sha = _file_sha(candidate)
    if not rel and not sha:
        return None
    result = {}
    if rel:
        result["path"] = rel
    if sha:
        result["hash"] = sha
    return result


def _refs_from_value(workspace: Path, value: Any, depth: int = 0) -> list[dict]:
    if depth > 4:
        return []
    out: list[dict] = []
    if isinstance(value, dict):
        path = next((value.get(k) for k in (
            "evidence_path", "evidence_file", "output_path", "path", "rel", "ref",
        ) if value.get(k)), "")
        digest = next((value.get(k) for k in (
            "evidence_sha", "evidence_hash", "sha256", "hash", "sha",
        ) if value.get(k)), "")
        ref = _ref(workspace, path, digest)
        if ref:
            out.append(ref)
        for key, child in value.items():
            if key in {"evidence", "evidence_refs", "detail", "receipt", "receipts"}:
                out.extend(_refs_from_value(workspace, child, depth + 1))
    elif isinstance(value, (list, tuple)):
        for child in value:
            out.extend(_refs_from_value(workspace, child, depth + 1))
    elif isinstance(value, str):
        for match in _EV_MARK.finditer(value):
            ref = _ref(workspace, match.group(2), match.group(1))
            if ref:
                out.append(ref)
        rel = _rel_path(workspace, value)
        if rel and rel.startswith("evidence/") and (workspace / rel).is_file():
            ref = _ref(workspace, rel)
            if ref:
                out.append(ref)
        elif not rel:
            match = _SHA256.fullmatch(value.strip())
            if match:
                ref = _ref(workspace, digest=match.group(0))
                if ref:
                    out.append(ref)
    return out


def _evidence_for_sources(workspace: Path, sources: list) -> list[dict]:
    out: list[dict] = []
    seen = set()
    for source in sources:
        refs = _refs_from_value(workspace, {
            k: source.get(k) for k in (
                "detail", "evidence", "evidence_path", "evidence_file", "evidence_sha",
                "evidence_hash", "evidence_refs", "path", "sha256", "hash",
            ) if k in source
        })
        for ref in refs:
            key = (ref.get("path", ""), ref.get("hash", ""))
            if key not in seen:
                seen.add(key)
                out.append(ref)
    return out[:64]


def _artifact_paths(workspace: Path) -> dict:
    shells = "shells.json" if (workspace / "shells.json").is_file() else ""
    creds_root = workspace / "post-exploit"
    credentials = []
    if creds_root.is_dir():
        credentials = [
            p.relative_to(workspace).as_posix()
            for p in sorted(creds_root.glob("creds_*.json")) if p.is_file()
        ][:64]
    replay: list[str] = []
    handoff: list[str] = []
    try:
        candidates = sorted(p for p in workspace.rglob("*") if p.is_file())
    except OSError:
        candidates = []
    for path in candidates:
        try:
            rel = path.relative_to(workspace).as_posix()
        except ValueError:
            continue
        if rel.startswith((".git/", "evidence/", "post-exploit/")):
            continue
        name = path.name.lower()
        if name.startswith("replay") and len(replay) < 32:
            replay.append(rel)
        elif name.startswith("handoff") and len(handoff) < 32:
            handoff.append(rel)
    return {"shells": shells, "credentials": credentials, "replay": replay, "handoff": handoff}


def _safe_extra(value: Any, depth: int = 0) -> Any:
    """Keep small metadata while excluding flags, secrets and raw/large output."""
    if depth > 4:
        return None
    if isinstance(value, dict):
        out = {}
        for key, child in list(value.items())[:64]:
            name = str(key).lower()
            if any(word in name for word in ("flag", "stdout", "stderr", "raw_output", "password", "secret", "token")):
                continue
            clean = _safe_extra(child, depth + 1)
            if clean is not None:
                out[str(key)] = clean
        return out
    if isinstance(value, (list, tuple)):
        return [_safe_extra(v, depth + 1) for v in list(value)[:32]]
    if isinstance(value, str):
        return value[:240]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:240]


def write_checkpoint(
    workspace: str | Path,
    graph: dict | None,
    run_id: str = "",
    extra: dict | None = None,
) -> dict:
    """Atomically write ``chain.json`` and return the exact persisted dictionary."""
    root = Path(workspace)
    root.mkdir(parents=True, exist_ok=True)
    states = _analyze(graph)
    public_status = chain_status(graph)
    tasks = required_foothold_tasks(graph)
    by_host: dict[str, list[dict]] = {}
    for task in tasks:
        by_host.setdefault(task["host"], []).append(dict(task))
    hosts = {}
    for host in sorted(states):
        st = states[host]
        hosts[host] = {
            "host": host,
            "stage": st["phase"],
            "evidence": _evidence_for_sources(root, st["sources"]),
            "next": by_host.get(host, []) or public_status["hosts"][host]["next"],
        }
    checkpoint = {
        "version": 1,
        "run_id": str(run_id or ""),
        "multi_stage": _multi_stage(graph, states),
        "hosts": hosts,
        "stale": stale_facts(graph),
        "artifacts": _artifact_paths(root),
        "next_tasks": tasks,
    }
    if extra:
        checkpoint["extra"] = _safe_extra(extra)
    target = root / "chain.json"
    tmp_name = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=root, prefix=".chain.", suffix=".tmp", delete=False,
        ) as handle:
            tmp_name = handle.name
            json.dump(checkpoint, handle, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
        tmp_name = ""
    finally:
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass
    return checkpoint


__all__ = [
    "PHASES", "chain_status", "required_foothold_tasks", "chain_brief", "write_checkpoint",
    "postex_evidence", "stale_facts",
]
