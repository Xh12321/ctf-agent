"""Bounded read-only wrap-up state shared by loop and cleanup hooks."""
from __future__ import annotations

WRAP_SECONDS = 30.0
WRAP_ALLOWED_TOOLS = frozenset({
    "write_handoff", "resolve_intent", "read_file", "write_file", "write_coverage",
    "kb_search", "vuln_search", "query_graph", "submit_methods", "report_finding",
    "get_findings", "findings_list", "read_exchange", "read_session", "stop_session",
})


def begin_wrap(state: dict | None, reason: str, pass_n: int, now: float, instance_epoch=None) -> dict:
    old = state if isinstance(state, dict) else {}
    if old.get("active"):
        return dict(old)
    return {
        "active": True, "read_only": True, "reason": str(reason or "wrap_up")[:120],
        "pass_n": int(pass_n or 0), "instance_epoch": instance_epoch,
        "started_at": float(now), "ends_at": float(now) + WRAP_SECONDS,
        "cleanup_done": False,
    }


def wrap_remaining(state: dict | None, now: float) -> float:
    if not isinstance(state, dict) or not state.get("active"):
        return 0.0
    return max(0.0, float(state.get("ends_at") or now) - float(now))


def should_finish_wrap(state: dict | None, now: float, cleanup_done: bool = False) -> bool:
    if not isinstance(state, dict) or not state.get("active"):
        return True
    return bool(cleanup_done or wrap_remaining(state, now) <= 0)


def finish_wrap(state: dict | None, now: float) -> dict:
    old = dict(state or {})
    old.update({"active": False, "read_only": False, "finished_at": float(now), "cleanup_done": True})
    return old


def wrap_tool_allowed(name: str) -> bool:
    return str(name or "") in WRAP_ALLOWED_TOOLS


def wrap_event(state: dict) -> dict:
    return {k: state.get(k) for k in (
        "reason", "pass_n", "instance_epoch", "started_at", "ends_at", "read_only", "cleanup_done",
    )}
