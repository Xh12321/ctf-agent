"""Token-derived hosted mission identity.

Only the truncated SHA-256 fingerprint is used as a namespace/log-safe identity.
The token itself is never returned by metadata helpers or written to logs here.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any


def mission_fingerprint(token: str) -> str:
    value = token if isinstance(token, bytes) else str(token or "").encode("utf-8")
    return hashlib.sha256(value).hexdigest()[:16]


def mission_namespace(token: str) -> str:
    return f"hosted-{mission_fingerprint(token)}"


def mission_metadata(token: str) -> dict:
    return {
        "mission_fingerprint": mission_fingerprint(token),
        "mission_namespace": mission_namespace(token),
    }


def _config(raw: Any) -> dict:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (TypeError, ValueError):
            return {}
    return raw if isinstance(raw, dict) else {}


def config_mission_fingerprint(config: Any) -> str:
    """Read a fingerprint, deriving it only for legacy parents lacking one."""
    cfg = _config(config)
    existing = str(cfg.get("mission_fingerprint") or "").strip().lower()
    if existing:
        return existing
    benchmark = cfg.get("benchmark") if isinstance(cfg.get("benchmark"), dict) else {}
    token = benchmark.get("token")
    if token in (None, ""):
        return ""
    return mission_fingerprint(token)


def config_matches_mission(config: Any, token: str) -> bool:
    expected = mission_fingerprint(token)
    actual = config_mission_fingerprint(config)
    return bool(actual) and hmac.compare_digest(actual, expected)


def matching_parent_id(rows: list[dict] | None, token: str) -> str:
    """Select only a same-token parent; legacy rows must contain that same token."""
    for row in rows or []:
        if not isinstance(row, dict) or not row.get("id"):
            continue
        if config_matches_mission(row.get("config"), token):
            return str(row["id"])
    return ""


__all__ = [
    "config_matches_mission", "config_mission_fingerprint", "matching_parent_id",
    "mission_fingerprint", "mission_metadata", "mission_namespace",
]
