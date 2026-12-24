"""Pure, privacy-preserving wrong-flag burst calculations.

The caller supplies events read from SQLite, so a fresh process reaches exactly
the same decision as the process which originally received the submissions.
"""
from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Iterable

RECENT_WINDOW_SECONDS = 60.0
BURST_THRESHOLD = 3
COOLDOWN_SECONDS = 30.0


def candidate_hash(value: Any) -> str:
    """Stable identity for a candidate without storing another plaintext copy."""
    return hashlib.sha256(str(value or "").strip().encode("utf-8")).hexdigest()


def evidence_hash(value: Any) -> str:
    """Stable evidence fingerprint; empty evidence stays visibly empty."""
    text = str(value or "").strip()
    return hashlib.sha256(text.encode("utf-8")).hexdigest() if text else ""


def _payload(event: Any) -> dict:
    if not isinstance(event, dict):
        return {}
    value = event.get("payload") or {}
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return {}
    return value if isinstance(value, dict) else {}


def _timestamp(event: Any) -> float | None:
    if not isinstance(event, dict):
        return None
    try:
        value = float(event.get("ts"))
    except (TypeError, ValueError, OverflowError):
        return None
    return value if math.isfinite(value) else None


def _candidate_identity(payload: dict) -> str:
    digest = str(payload.get("candidate_hash") or "").strip()
    value = str(payload.get("value") or "").strip()
    # Legacy plaintext and new hash-only records share one identity namespace,
    # so a format migration cannot make one wrong value look like two.
    digest = digest or (candidate_hash(value) if value else "")
    return "sha256:" + digest if digest else ""


def evaluate_flag_burst(events: Iterable[dict], now: float) -> dict:
    """Calculate the current burst state from persisted flag events.

    Only definitive platform rejections count: transport errors do not. Repeated
    copies of one wrong value count once. A correct flag (or its explicit
    ``burst_recovered`` audit event) closes the preceding burst. Cooldown starts
    at the most recent distinct error, rather than at the third error.
    """
    try:
        current = float(now)
    except (TypeError, ValueError, OverflowError):
        current = 0.0
    if not math.isfinite(current):
        current = 0.0

    parsed: list[tuple[float, str, dict]] = []
    for event in events or ():
        ts = _timestamp(event)
        if ts is None or ts > current or not isinstance(event, dict):
            continue
        parsed.append((ts, str(event.get("type") or ""), _payload(event)))

    recovered_at = float("-inf")
    for ts, event_type, payload in parsed:
        if event_type == "burst_recovered":
            recovered_at = max(recovered_at, ts)
        elif event_type == "flag" and bool(payload.get("correct")):
            recovered_at = max(recovered_at, ts)

    recent: dict[str, float] = {}
    for ts, event_type, payload in parsed:
        if event_type != "flag" or ts <= recovered_at:
            continue
        if current - ts > RECENT_WINDOW_SECONDS:
            continue
        # A transport failure is not a platform verdict. Requiring the correct
        # field also prevents unrelated/legacy flag records becoming errors.
        if "correct" not in payload or bool(payload.get("correct")) or payload.get("error"):
            continue
        identity = _candidate_identity(payload)
        if identity:
            recent[identity] = max(ts, recent.get(identity, float("-inf")))

    recent_60s = len(recent)
    last_error_at = max(recent.values(), default=0.0)
    remaining = (
        max(0.0, last_error_at + COOLDOWN_SECONDS - current)
        if recent_60s >= BURST_THRESHOLD else 0.0
    )
    return {
        "recent_60s": recent_60s,
        "cooldown": remaining,
        "last_error_at": last_error_at,
        # Once time is up, exactly the recovery attempts require provenance.
        "evidence_required": recent_60s >= BURST_THRESHOLD,
    }


# Short alias for callers/tests which prefer a verb.
compute_flag_burst = evaluate_flag_burst
