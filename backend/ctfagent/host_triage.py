"""Confirmed-graph-only, deterministic per-host value triage.

The module is a pure view: it never writes scores back to the graph and never
remembers that a product was once considered low value.  Product fingerprints
choose where to look first; confirmed vulnerability/foothold evidence can
always change that order on the next snapshot.
"""
from __future__ import annotations

import json
import re
from typing import Any

_HOST_AT = re.compile(r"@(\[[0-9a-fA-F:]+\]|[A-Za-z0-9](?:[\w.-]{0,251}[A-Za-z0-9])?)(?::\d+)?$")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_NEGATIVE = {
    "candidate", "disproved", "excluded", "false", "false_positive", "hypothesis",
    "negative", "out_of_scope", "pending", "pending_review", "proposed", "rejected",
    "unconfirmed", "unverified",
}
_NEGATIVE_TAGS = {
    "candidate", "disproved", "excluded", "false-positive", "hypothesis", "out-of-scope",
    "placeholder", "proposed", "rejected", "unconfirmed", "unverified",
}

# key, display name, fingerprint aliases.  MIP products are deliberately not a
# vulnerability assertion: they only provide a modest ordering prior.
_PRODUCT_SPECS = (
    ("fantasticblog", "FantasticBlog", (r"fantastic\s*blog",), True),
    ("dawa", "Dawa", (r"\bdawa(?:\s+pharmacy)?\b", r"\bdawapharma\b"), True),
    ("joomla", "Joomla", (r"\bjoomla\b",), True),
    ("spring", "Spring", (r"\bspring(?:\s+cloud(?:\s+function)?|\s+framework|\s+boot)?\b", r"\bspring4shell\b"), True),
    ("pluck", "Pluck", (r"\bpluck(?:\s+cms)?\b",), True),
    ("cacti", "Cacti", (r"\bcacti\b",), True),
    ("ed01", "ED01", (r"\bed01(?:[-\s]*cms)?\b",), True),
    ("pgadmin", "PgAdmin", (r"\bpg\s*admin\b",), True),
    ("nexus", "Nexus", (r"\bnexus(?:\s+repository)?\b",), True),
    ("notes", "Notes", (r"\bnotes\s+cms\b",), True),
    ("quiz", "Quiz", (r"\bweb\s+based\s+quiz\s+system\b", r"\bquiz\s+cms\b"), True),
    ("gitea", "Gitea", (r"\bgitea\b",), False),
    ("wordpress", "WordPress", (r"\bwordpress\b", r"\bwp-content\b"), False),
    ("apache", "Apache", (r"\bapache(?:\s+httpd)?\b",), False),
    ("jenkins", "Jenkins", (r"\bjenkins\b",), True),
    ("redis", "Redis", (r"\bredis\b",), True),
)
_MIP_KEYS = frozenset(key for key, _label, _aliases, mip in _PRODUCT_SPECS if mip)
_ORDINARY_KEYS = frozenset({"gitea", "wordpress"})

# Known MIP-chain CVE shapes are weak leads, not proof that the CVE is exploitable.
_KNOWN_CVES = {
    "CVE-2022-28512": "fantasticblog",
    "CVE-2022-30887": "dawa",
    "CVE-2023-23752": "joomla",
    "CVE-2021-41773": "apache",
    "CVE-2022-22965": "spring",
    "CVE-2022-22963": "spring",
    "CVE-2022-0543": "redis",
    "CVE-2022-28524": "ed01",
    "CVE-2022-28525": "ed01",
    "CVE-2023-5002": "pgadmin",
    "CVE-2024-4956": "nexus",
    "CVE-2022-32991": "quiz",
    "CVE-2023-50564": "pluck",
    "CVE-2024-23897": "jenkins",
    "CVE-2023-7130": "notes",
    "CVE-2023-39361": "cacti",
}
_INFO_FINDINGS = frozenset({
    "info", "information", "credential", "credentials", "hardcoded_secret", "key_leak",
})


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
    key = str(node.get("key") or node.get("node_key") or "")
    for prefix in ("target:", "info:host:", "info:scope-expanded:"):
        if key.startswith(prefix):
            host = _clean_host(key[len(prefix):].split("/", 1)[0])
            if host:
                return host
    match = _HOST_AT.search(key)
    if match:
        return _clean_host(match.group(1))
    match = _IPV4.search(key)
    return _clean_host(match.group(0)) if match else ""


def _in_scope(obj: dict) -> bool:
    tags = {str(t).lower() for t in _tags(obj)}
    return not (
        obj.get("scope") is False or obj.get("in_scope") is False
        or str(obj.get("status") or "").lower() == "out_of_scope"
        or "out-of-scope" in tags
    )


def _confirmed(obj: dict) -> bool:
    if not isinstance(obj, dict) or not _in_scope(obj):
        return False
    status = str(obj.get("verification_status") or obj.get("status") or "").strip().lower()
    tags = {str(t).lower() for t in _tags(obj)}
    return not (
        status in _NEGATIVE or tags & _NEGATIVE_TAGS
        or obj.get("confirmed") is False or obj.get("verified") is False
    )


def _blob(obj: dict) -> str:
    detail = obj.get("detail")
    if isinstance(detail, dict):
        detail = " ".join(f"{k}={v}" for k, v in detail.items())
    elif isinstance(detail, (list, tuple)):
        detail = " ".join(str(x) for x in detail)
    return " ".join(str(obj.get(k) or "") for k in ("key", "node_key", "title", "description")) + " " + str(detail or "")


def _explicit_products(obj: dict) -> list[str]:
    out: list[str] = []
    for field in ("product", "product_name", "application", "app", "software"):
        value = obj.get(field)
        if isinstance(value, str) and value.strip():
            out.append(value.strip())
    for value in _items(obj.get("products")):
        if isinstance(value, dict):
            value = value.get("name") or value.get("product")
        if str(value or "").strip():
            out.append(str(value).strip())
    return out


def _product_keys(obj: dict) -> set[str]:
    explicit = _explicit_products(obj)
    text = (_blob(obj) + " " + " ".join(explicit)).lower()
    out: set[str] = set()
    for key, _label, aliases, _mip in _PRODUCT_SPECS:
        if any(re.search(rx, text, re.I) for rx in aliases):
            out.add(key)
            continue
        # Short names such as Notes and Quiz are accepted when they are in an
        # explicit product field, without matching generic prose elsewhere.
        if any(re.search(rf"^{key}$", re.sub(r"[^a-z0-9]", "", item.lower())) for item in explicit):
            out.add(key)
    return out


def _display_products(keys: set[str]) -> list[str]:
    return [label for key, label, _aliases, _mip in _PRODUCT_SPECS if key in keys]


def _state(states: dict[str, dict], host: str) -> dict:
    return states.setdefault(host, {
        "product_ids": set(), "other_products": set(), "versions": {}, "cves": set(),
        "vuln_keys": set(), "foothold_keys": set(), "credentials": 0, "generic_cms": False,
    })


def _absorb_product(state: dict, obj: dict) -> None:
    keys = _product_keys(obj)
    state["product_ids"].update(keys)
    explicit = _explicit_products(obj)
    known_labels = {label.lower() for label in _display_products(keys)}
    known_aliases = [
        rx for key, _label, aliases, _mip in _PRODUCT_SPECS if key in keys for rx in aliases
    ]
    for product in explicit:
        clean = " ".join(product.split())[:60]
        if not clean or clean.lower() in known_labels or any(re.search(rx, clean, re.I) for rx in known_aliases):
            continue
        # Keep an explicit unknown product visible without letting arbitrary
        # titles become products.  Explicit target products stay above CMS.
        if not any(re.search(re.escape(clean), label, re.I) for label in known_labels):
            state["other_products"].add(clean)
    version = str(obj.get("version") or "").strip()
    if version:
        for key in keys or {"unknown"}:
            state["versions"].setdefault(key, version[:30])
    text = _blob(obj)
    for key, label, _aliases, _mip in _PRODUCT_SPECS:
        if key not in keys or key in state["versions"]:
            continue
        match = re.search(rf"{re.escape(label)}\s*[/:-]?\s*v?(\d+\.\d+(?:\.\d+)?)", text, re.I)
        if match:
            state["versions"][key] = match.group(1)
    if re.search(r"\bcms\b|内容管理系统", text, re.I):
        state["generic_cms"] = True


def _absorb_cves(state: dict, obj: dict) -> None:
    state["cves"].update(m.group(0).upper() for m in _CVE.finditer(_blob(obj)))


def triage_hosts(graph: dict | None) -> list[dict]:
    """Return ``[{host, score, reason, ...}]`` sorted by descending value.

    Unknown hosts score 50 (neutral), ordinary CMS/Gitea/WordPress start lower,
    and recognised MIP products start higher.  Confirmed vuln/foothold evidence
    is stronger than every product prior and is recomputed from each snapshot.
    """
    graph = graph if isinstance(graph, dict) else {}
    nodes = [n for n in _items(graph.get("nodes")) if isinstance(n, dict) and _in_scope(n)]
    states: dict[str, dict] = {}
    by_key = {str(n.get("key") or ""): n for n in nodes if n.get("key")}
    assigned: dict[str, str] = {}
    for node in nodes:
        host = _node_host(node)
        if host:
            _state(states, host)
            if node.get("key"):
                assigned[str(node["key"])] = host

    # CONTAINS is same-host topology.  PIVOTS_TO deliberately does not propagate
    # product or vulnerability evidence between different hosts.
    edges = [e for e in _items(graph.get("edges")) if isinstance(e, dict)]
    for _ in range(max(1, min(8, len(nodes)))):
        changed = False
        for edge in edges:
            if str(edge.get("relation") or "") != "CONTAINS":
                continue
            src = str(edge.get("from") or edge.get("src") or "")
            dst = str(edge.get("to") or edge.get("dst") or "")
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

    for node in nodes:
        key = str(node.get("key") or "")
        host = assigned.get(key) or _node_host(node)
        if not host:
            continue
        state = _state(states, host)
        _absorb_product(state, node)
        _absorb_cves(state, node)
        if not _confirmed(node):
            continue
        ntype = str(node.get("type") or "").lower()
        if ntype == "vuln":
            state["vuln_keys"].add(key or f"node:{id(node)}")
        elif ntype == "foothold" or (
            ntype == "goal" and (key.startswith("goal:shell") or node.get("is_rce"))
        ):
            state["foothold_keys"].add(key or f"node:{id(node)}")
        elif ntype == "credential":
            state["credentials"] += 1

    findings = [f for f in _items(graph.get("findings")) if isinstance(f, dict) and _in_scope(f)]
    for index, finding in enumerate(findings):
        node_key = str(finding.get("node_key") or "")
        host = assigned.get(node_key) or _node_host(finding)
        if not host and node_key in by_key:
            host = _node_host(by_key[node_key])
        if not host and len(states) == 1:
            host = next(iter(states))
        if not host:
            continue
        state = _state(states, host)
        _absorb_product(state, finding)
        _absorb_cves(state, finding)
        if not _confirmed(finding):
            continue
        category = str(finding.get("category") or "info").lower()
        evidence_key = node_key or str(finding.get("id") or f"finding:{index}")
        if category in _INFO_FINDINGS:
            if category in {"credential", "credentials"}:
                state["credentials"] += 1
        else:
            state["vuln_keys"].add(evidence_key)

    rows: list[dict] = []
    for host, state in states.items():
        keys = set(state["product_ids"])
        mip_keys = keys & _MIP_KEYS
        ordinary = bool(keys & _ORDINARY_KEYS) or (state["generic_cms"] and not mip_keys)
        if mip_keys:
            score = 74 + min(4, 2 * (len(mip_keys) - 1))
            product_reason = "已知MIP产品"
        elif ordinary:
            score = 32
            product_reason = "普通应用/CMS（非永久排除）"
        elif keys or state["other_products"]:
            score = 44
            product_reason = "明确产品指纹"
        else:
            score = 50
            product_reason = "未知产品，中性"
        reasons = [product_reason]
        if state["versions"].get("apache") == "2.4.49":
            # Apache itself is common infrastructure; this exact confirmed
            # version is the CVE-2021-41773 target shape, not a global prior.
            score = max(score, 74)
            reasons.append("Apache 2.4.49 命中 CVE-2021-41773 目标版本")
        if state["versions"]:
            score += 2
            reasons.append("有版本指纹")
        known_cves = sorted(set(state["cves"]) & set(_KNOWN_CVES))
        if known_cves:
            score += 8
            reasons.append("已知CVE形态 " + ",".join(known_cves[:3]))
        if state["credentials"]:
            score += 6
            reasons.append("已确认凭据")
        if state["vuln_keys"]:
            score += 45
            reasons.append(f"已确认漏洞×{len(state['vuln_keys'])}")
        if state["foothold_keys"]:
            score += 55
            reasons.append(f"已确认foothold×{len(state['foothold_keys'])}")
        products = _display_products(keys) + sorted(state["other_products"])
        product_labels = []
        for key, label, _aliases, _mip in _PRODUCT_SPECS:
            if key in keys:
                version = state["versions"].get(key)
                product_labels.append(label + (f" {version}" if version else ""))
        for product in sorted(state["other_products"]):
            version = state["versions"].get("unknown")
            product_labels.append(product + (f" {version}" if version else ""))
        if product_labels:
            reasons.insert(1, "/".join(product_labels[:4]))
        rows.append({
            "host": host,
            "score": max(0, min(100, int(score))),
            "reason": "；".join(reasons),
            "products": products,
            "product_ids": sorted(keys),
            "cves": sorted(state["cves"]),
            "vulns": len(state["vuln_keys"]),
            "footholds": len(state["foothold_keys"]),
        })
    rows.sort(key=lambda row: (-int(row["score"]), str(row["host"])))
    return rows


# A discoverable alias for callers that think of the pure view as a ranking.
rank_hosts = triage_hosts


def host_triage_brief(graph: dict | None, max_chars: int = 1600) -> str:
    """Dynamic-user text for genuinely multi-host graphs; empty for simple ones."""
    try:
        limit = max(0, int(max_chars))
    except (TypeError, ValueError):
        limit = 1600
    rows = triage_hosts(graph)
    if limit == 0 or len(rows) < 2:
        return ""
    header = "多主机价值排序（仅依据本轮已确认图；分数决定验证先后，不绕过 scope/依赖）："
    footer = (
        "先验证高价值主机的定向漏洞/foothold路线；低价值主机只做低成本指纹与最小验证，"
        "不跑大字典、全端口或爆破。Gitea/WordPress不是天然良性也不永久拉黑；"
        "出现实际漏洞证据后按下一快照重新升权。"
    )

    def render(items: list[dict]) -> str:
        lines = [header]
        lines.extend(
            f"{index}. {row['host']} score={row['score']}：{row['reason']}"
            for index, row in enumerate(items, 1)
        )
        lines.append(footer)
        return "\n".join(lines)

    visible = list(rows)
    text = render(visible)
    while len(text) > limit and len(visible) > 2:
        visible.pop()  # already sorted; drop only the lowest-value tail
        text = render(visible)
    if len(text) <= limit:
        return text
    # Tiny budgets still get a valid bounded string rather than failing the turn.
    return text[:limit]


def _from_keys(intent: dict) -> list[str]:
    raw = intent.get("from_keys") or intent.get("from") or []
    if isinstance(raw, str):
        try:
            decoded = json.loads(raw)
            raw = decoded if isinstance(decoded, list) else [raw]
        except Exception:
            raw = [raw]
    return [str(x) for x in _items(raw)]


def intent_hosts(intent: dict, graph: dict | None = None, *, triages: list[dict] | None = None) -> list[str]:
    """Resolve only hosts supported by intent source keys/fields or product names."""
    rows = triages if triages is not None else triage_hosts(graph)
    known = {str(row["host"]): row for row in rows}
    if not known:
        return []
    direct = _clean_host((intent or {}).get("host"))
    if direct in known:
        return [direct]

    nodes = [n for n in _items((graph or {}).get("nodes")) if isinstance(n, dict)]
    by_key = {str(n.get("key") or ""): n for n in nodes if n.get("key")}
    found: list[str] = []
    for key in _from_keys(intent or {}):
        node = by_key.get(key)
        host = _node_host(node) if node else _node_host({"key": key})
        if not host and len(known) == 1 and key in by_key:
            host = next(iter(known))
        if host in known and host not in found:
            found.append(host)
    if found:
        return found

    text = " ".join(str((intent or {}).get(k) or "") for k in (
        "key", "description", "rationale", "strategy_key", "strategy",
    ))
    match = re.search(r"\bhost\s*=\s*([A-Za-z0-9_.:-]+)", text, re.I)
    if match and _clean_host(match.group(1)) in known:
        return [_clean_host(match.group(1))]
    mentioned = [host for host in known if re.search(rf"(?<![\w.]){re.escape(host)}(?![\w.])", text, re.I)]
    if mentioned:
        return sorted(mentioned)
    keys = _product_keys({"description": text})
    if keys:
        product_matches = [host for host, row in known.items() if keys & set(row.get("product_ids") or [])]
        if product_matches:
            return sorted(product_matches)
    return []


__all__ = ["host_triage_brief", "intent_hosts", "rank_hosts", "triage_hosts"]
