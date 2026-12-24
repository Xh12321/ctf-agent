"""托管运行：容器启动后自行拉题开打。"""
from __future__ import annotations

from .llm_gateway import hosted_enabled
from .mission import matching_parent_id, mission_fingerprint, mission_metadata


def hosted_focus_codes() -> list[str]:
    """启动时限题列表。空=全量。题号来自环境变量，不写进源码。"""
    from .benchmark import parse_focus_codes
    from .config import settings

    return parse_focus_codes(getattr(settings, "benchmark_focus_codes", "") or "")


def hosted_parent_extra() -> dict:
    from .config import settings
    extra = {
        "autopilot": True, "track": "ctf", "objective": "flag",
        "benchmark_platform": str(getattr(settings, "benchmark_platform", "") or "tsecbench"),
        **mission_metadata(str(getattr(settings, "benchmark_token", "") or "").strip()),
    }
    focus = hosted_focus_codes()
    if focus:
        extra["focus_codes"] = focus
    return extra


async def _apply_focus_to_parent(parent_id: str) -> None:
    """复用已有父项目时，把当前环境变量里的 focus 写进 config；环境里没设就清掉旧的。"""
    focus = hosted_focus_codes()
    if not focus:
        from .projects import get_project, update_config

        parent = await get_project(parent_id)
        cfg = dict((parent or {}).get("config") or {})
        if parent and cfg.get("focus_codes"):
            cfg.pop("focus_codes", None)
            await update_config(parent_id, cfg)
            print("[startup] hosted：已清除旧的限题列表（环境里未设置 focus）")
        return
    from .projects import get_project, update_config

    parent = await get_project(parent_id)
    if not parent:
        return
    cfg = dict(parent.get("config") or {})
    if parse_focus_equal(cfg.get("focus_codes"), focus):
        return
    cfg["focus_codes"] = focus
    await update_config(parent_id, cfg)
    print(f"[startup] hosted：限题 {len(focus)} 道 unique_code")


def parse_focus_equal(current, wanted: list[str]) -> bool:
    from .benchmark import parse_focus_codes

    return parse_focus_codes(current) == list(wanted or [])


async def _maybe_platform_self_check(parent_id: str) -> None:
    import os

    flag = str(os.environ.get("CTF_AGENT_PLATFORM_SELFTEST") or "").strip().lower()
    if flag not in ("1", "true", "yes", "on"):
        return
    try:
        from .benchmark import platform_self_check
        from .projects import get_project

        parent = await get_project(parent_id)
        res = await platform_self_check(parent or {})
        print(f"[selftest] 平台接入自检: {res}")
        if not res.get("ok"):
            print("[selftest] 自检失败：交旗/详情路径可能不对，先修再接题")
    except Exception as e:
        print(f"[selftest] 自检异常: {e}")


async def _backfill_mission_metadata(parent_id: str, token: str) -> None:
    """Legacy same-token parents join their namespace without touching children/flags."""
    from .projects import get_project, update_config

    parent = await get_project(parent_id)
    if not parent:
        return
    cfg = dict(parent.get("config") or {})
    wanted = mission_metadata(token)
    if all(cfg.get(key) == value for key, value in wanted.items()):
        return
    cfg.update(wanted)
    await update_config(parent_id, cfg)


async def ensure_hosted_benchmark() -> dict | None:
    """Ensure one autopilot parent per token-derived mission namespace."""
    if not hosted_enabled():
        return None
    from .config import settings
    from .db import db
    from .projects import create_benchmark_project

    base = (settings.benchmark_base_url or "").strip()
    token = (settings.benchmark_token or "").strip()
    if not base or not token:
        print("[startup] hosted：尚未注入 BENCHMARK_BASE_URL / BENCHMARK_TOKEN，无法自动开打")
        return None
    rows = await db.fetchall(
        "SELECT id, config FROM projects WHERE kind='benchmark' AND parent_id IS NULL ORDER BY created_at"
    )
    pid = matching_parent_id(rows, token)
    if pid:
        try:
            await _backfill_mission_metadata(pid, token)
            await _apply_focus_to_parent(pid)
        except Exception as e:
            print(f"[startup] hosted：更新任务配置失败：{e}")
        print(f"[startup] hosted：复用评测项目 {pid} namespace=hosted-{mission_fingerprint(token)}")
        await _maybe_platform_self_check(pid)
        return None
    # A different token is a different mission: leave every old row untouched and
    # create a fresh parent so no child project, flag or container state is reused.
    extra = hosted_parent_extra()
    proj = await create_benchmark_project(
        f"ctf-agent-{mission_fingerprint(token)}",
        base,
        token,
        extra,
    )
    focus = extra.get("focus_codes") or []
    await _maybe_platform_self_check(str(proj.get("id") or ""))
    if focus:
        print(
            f"[startup] hosted：已创建评测项目 {proj['id']}，"
            f"限题 {len(focus)} 道，autopilot 即将开打"
        )
    else:
        print(f"[startup] hosted：已创建评测项目 {proj['id']}，autopilot 即将拉题开打")
    return proj
