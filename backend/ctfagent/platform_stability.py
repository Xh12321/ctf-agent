"""Pure consecutive-observation rules for benchmark platform state."""
from __future__ import annotations

from copy import deepcopy
from typing import Any

CATALOG_CONFIRM_THRESHOLD = 3
CONTAINER_CONFIRM_THRESHOLD = 2
# 「容器开着」的状态集合。
#
# 2026-12-24 更正（依据 TSecBench 接入文档 §5.1 + 实测）：平台的 container_status 只有
# pending / available / stop_pending / stopped 四种，**available 就是"已就绪、可访问"**，
# 根本不会返回 running。此前这里不含 available，于是：
#   · 每道健康运行的题（available）连看两次就被判"非运行"→ 建议重开（30 题全中）；
#   · 复用路径永远拿不到可用容器，每轮都重新 start。
# 2026-11-09 HELM 那次"available 复用后一直 502"，真正缺的是**复用前的探活**，
# 那个探活现在就在复用路径里（addrs_tcp_alive + 入口健康 rebind），不靠状态名兜底。
CONTAINER_RUNNING_STATES = frozenset({"running", "started", "up", "healthy", "available"})
# 「明确没开」的状态：只有这些才值得累计"连续非运行"，未知状态一律不累计。
CONTAINER_CLOSED_STATES = frozenset({"stopped", "stop_pending"})


def display_container_status(bm: Any) -> str:
    """对外展示用的容器状态：**已通关的题一律算关闭**。

    平台不会因为我们通关就把容器收掉（收口是我们自己 close），而整篇 config 的并发
    覆盖又可能把 `container_status` 写回 `available`。展示层以 `is_completed` 为准，
    免得复盘表/控制台出现"分拿到了，容器还开着"。
    """
    bm = bm if isinstance(bm, dict) else {}
    if bm.get("is_completed") is True:
        return "stopped"
    return str(bm.get("container_status") or "").strip().lower() or "unknown"


def container_is_open(status: Any) -> bool:
    return str(status or "stopped").strip().lower() in CONTAINER_RUNNING_STATES


def _counter(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _catalog_state(state: dict | None) -> dict:
    state = state if isinstance(state, dict) else {}
    streaks_raw = state.get("missing_streaks") if isinstance(state.get("missing_streaks"), dict) else {}
    confirmed_raw = state.get("missing_confirmed") if isinstance(state.get("missing_confirmed"), list) else []
    return {
        "empty_streak": _counter(state.get("empty_streak")),
        "empty_confirmed": bool(state.get("empty_confirmed")),
        "missing_streaks": {str(k): _counter(v) for k, v in streaks_raw.items() if str(k)},
        "missing_confirmed": sorted({str(x) for x in confirmed_raw if str(x)}),
    }


def _code(value: Any) -> str:
    return str(value or "").strip()


def observe_catalog(
    state: dict | None,
    challenges: list[dict] | None,
    expected_codes: list[str] | set[str] | tuple[str, ...] = (),
) -> tuple[dict, dict]:
    """Observe one successful list response (``None`` means request failure).

    Empty catalogs need three consecutive responses before confirmation.  A
    locally known challenge missing from non-empty catalogs has its own 3-streak.
    Recovery clears the corresponding streak and confirmation immediately.
    """
    old = _catalog_state(state)
    if challenges is None:
        return deepcopy(old), {
            "platform_ok": False, "observation": "error", "empty_pending": False,
            "empty_confirmed": old["empty_confirmed"], "newly_confirmed_missing": [],
            "recovered_missing": [], "missing_pending": dict(old["missing_streaks"]),
        }
    new = deepcopy(old)
    expected = sorted({_code(x) for x in (expected_codes or ()) if _code(x)})
    remote = sorted({
        _code(ch.get("unique_code")) for ch in (challenges or [])
        if isinstance(ch, dict) and _code(ch.get("unique_code"))
    })
    report: dict[str, Any] = {
        "platform_ok": True,
        "newly_confirmed_missing": [],
        "recovered_missing": [],
    }
    if not challenges:
        new["empty_streak"] = old["empty_streak"] + 1
        new["empty_confirmed"] = new["empty_streak"] >= CATALOG_CONFIRM_THRESHOLD
        report.update({
            "observation": "empty",
            "empty_pending": not new["empty_confirmed"],
            "empty_confirmed": new["empty_confirmed"],
            "empty_streak": new["empty_streak"],
            "missing_pending": dict(new["missing_streaks"]),
        })
        return new, report

    new["empty_streak"] = 0
    new["empty_confirmed"] = False
    remote_set = set(remote)
    confirmed = set(new["missing_confirmed"])
    streaks: dict[str, int] = {}
    for code in expected:
        if code in remote_set:
            if old["missing_streaks"].get(code) or code in confirmed:
                report["recovered_missing"].append(code)
            confirmed.discard(code)
            continue
        streak = old["missing_streaks"].get(code, 0) + 1
        streaks[code] = streak
        if streak >= CATALOG_CONFIRM_THRESHOLD and code not in confirmed:
            report["newly_confirmed_missing"].append(code)
        if streak >= CATALOG_CONFIRM_THRESHOLD:
            confirmed.add(code)
    new["missing_streaks"] = streaks
    new["missing_confirmed"] = sorted(confirmed)
    report.update({
        "observation": "ok" if not streaks else "missing",
        "empty_pending": False,
        "empty_confirmed": False,
        "empty_streak": 0,
        "missing_pending": {k: v for k, v in streaks.items() if v < CATALOG_CONFIRM_THRESHOLD},
    })
    return new, report


def _container_state(state: dict | None) -> dict:
    state = state if isinstance(state, dict) else {}
    return {
        "unhealthy_streak": _counter(state.get("unhealthy_streak")),
        "reopen_suggested": bool(state.get("reopen_suggested")),
        "stable_status": str(state.get("stable_status") or ""),
        "pending_status": str(state.get("pending_status") or ""),
    }


def observe_container(
    state: dict | None, status: Any, *, expect_running: bool | None = None,
) -> tuple[dict, dict]:
    """Require two consecutive non-running states before suggesting a reopen.

    `expect_running`（2026-12-25 实测补充）：
    · True  —— 这道题**本该在跑**（已启动过、且还没通关），非运行才累计；
    · False —— 没启动过 / 已通关：不累计，直接返回 `not_tracked`；
    · None  —— 旧行为：只要此前见过"开着"，现在不开就算掉线（过渡判定）。

    为什么会多这一层：同步任务会对**全部**题目做观测（包括从没 start 过的 24 道），
    以前它们一路从 `stopped` 累计到 2 次就报"建议重开"，日志被 30 条误报刷满，
    真出事的那道题反而淹没在其中。
    """
    old = _container_state(state)
    observed = str(status or "unknown").strip().lower() or "unknown"
    new = deepcopy(old)
    if container_is_open(observed):
        recovered = bool(old["unhealthy_streak"] or old["reopen_suggested"])
        new.update({
            "unhealthy_streak": 0, "reopen_suggested": False,
            "stable_status": observed, "pending_status": "",
        })
        return new, {
            "observation": "healthy", "reopen_suggested": False,
            "new_reopen_suggestion": False, "recovered": recovered,
            "unhealthy_streak": 0,
        }
    # 该不该把"不运行"当成异常：默认看过渡（此前见过开着），显式 expect_running 优先。
    if expect_running is None:
        tracked = bool(old["stable_status"]) and container_is_open(old["stable_status"])
    else:
        tracked = bool(expect_running) and container_is_open(old["stable_status"])
        # 还没见过一次"开着"时，也不把首见的不运行当掉线（可能是刚提交 start）
        tracked = tracked and bool(old["stable_status"])
    if not tracked:
        return deepcopy(old), {
            "observation": "not_tracked", "reopen_suggested": False,
            "new_reopen_suggestion": False, "recovered": False,
            "unhealthy_streak": old["unhealthy_streak"],
        }
    streak = old["unhealthy_streak"] + 1
    suggested = streak >= CONTAINER_CONFIRM_THRESHOLD
    new["unhealthy_streak"] = streak
    new["reopen_suggested"] = suggested
    new["pending_status"] = "" if suggested else observed
    # A single anomaly never replaces the last confirmed status.
    if suggested or not new["stable_status"]:
        new["stable_status"] = observed if suggested else ""
    return new, {
        "observation": "unhealthy",
        "reopen_suggested": suggested,
        "new_reopen_suggestion": suggested and not old["reopen_suggested"],
        "recovered": False,
        "unhealthy_streak": streak,
    }


def observe_container_config(
    config: dict | None, status: Any, *, expect_running: bool | None = None,
) -> tuple[dict, dict]:
    """Apply ``observe_container`` to a project config without mutating it."""
    out = deepcopy(config) if isinstance(config, dict) else {}
    benchmark = out.get("benchmark") if isinstance(out.get("benchmark"), dict) else {}
    benchmark = deepcopy(benchmark)
    state = _container_state(out.get("container_stability"))
    if not state["stable_status"]:
        state["stable_status"] = str(
            benchmark.get("container_status") or out.get("container_status") or ""
        )
    new_state, report = observe_container(state, status, expect_running=expect_running)
    out["container_stability"] = new_state
    out["container_reopen_suggested"] = bool(new_state["reopen_suggested"])
    if new_state["stable_status"]:
        benchmark["container_status"] = new_state["stable_status"]
    out["benchmark"] = benchmark
    report["stable_status"] = new_state["stable_status"]
    return out, report


__all__ = [
    "CATALOG_CONFIRM_THRESHOLD", "CONTAINER_CONFIRM_THRESHOLD",
    "CONTAINER_CLOSED_STATES", "CONTAINER_RUNNING_STATES",
    "container_is_open", "observe_catalog", "observe_container", "observe_container_config",
]
