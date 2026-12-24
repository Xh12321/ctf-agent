"""二次验证 / 红队评级自动任务开关。持久化在 proxy-settings.json，缺键当开。

除了上面两个「做不做这一项」的持久化开关，本模块还提供**赛道级总闸**：
`review_auto_enabled` / `finding_page_auto_enabled`。纯 CTF（objective=flag）生产模式
默认不自动拉后台复核与漏洞页，SRC/红队/混合默认保持原行为；显式配置（含 env）可重开。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..proxy.pool import _merge_settings, _settings_path

KEY_SECONDARY = "finding_secondary_verify"
KEY_RATING = "finding_redteam_rating"


def _as_bool(value: Any, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    s = str(value).strip().lower()
    if s in ("1", "true", "yes", "on"):
        return True
    if s in ("0", "false", "no", "off"):
        return False
    return default


def _read_settings() -> dict[str, Any]:
    p: Path = _settings_path()
    if not p.is_file():
        return {}
    try:
        loaded = json.loads(p.read_text(encoding="utf-8") or "{}")
    except Exception:
        return {}
    return loaded if isinstance(loaded, dict) else {}


def get_review_flags() -> dict[str, bool]:
    data = _read_settings()
    return {
        "secondary_verify": _as_bool(data.get(KEY_SECONDARY), True),
        "redteam_rating": _as_bool(data.get(KEY_RATING), True),
    }


def set_review_flags(
    *,
    secondary_verify: bool | None = None,
    redteam_rating: bool | None = None,
) -> dict[str, bool]:
    updates: dict[str, Any] = {}
    if secondary_verify is not None:
        updates[KEY_SECONDARY] = bool(secondary_verify)
    if redteam_rating is not None:
        updates[KEY_RATING] = bool(redteam_rating)
    if updates:
        _merge_settings(updates)
    return get_review_flags()


# ---------------------------------------------------------------------------
# 赛道级自动任务总闸
#
# 持久化开关（secondary_verify / redteam_rating）只表示「用户允许做这一项」，
# 不区分赛道。生产模式的额外约束按 objective 落在 config.settings：
#   CTF（objective=flag）       review_auto_ctf=False / finding_page_auto_ctf=False
#   SRC/红队/混合（agent）      review_auto_nonctf=True / finding_page_auto_nonctf=True
# 两组都是 bool 配置项，环境变量可直接覆盖（CTF_AGENT_REVIEW_AUTO_CTF 等），
# 因此「显式配置重开 CTF 后台复核/页面」不需要改代码。
# ---------------------------------------------------------------------------

def _settings_bool(name: str, default: bool) -> bool:
    try:
        from ..config import settings
        return _as_bool(getattr(settings, name, None), default)
    except Exception:
        return default


def _track_suffix(objective: str | None) -> str:
    """CTF=flag；其余（SRC/红队/混合/未知）统一按非 CTF 处理。"""
    try:
        from ..objective import objective_allows_flag
        return "ctf" if objective_allows_flag(objective) else "nonctf"
    except Exception:
        return "nonctf"


def review_auto_enabled(objective: str | None) -> bool:
    """后台 finding-review（二次验证/红队评级）是否允许**自动**拉起。

    与 get_review_flags() 是「与」关系：这里关掉时，session 的
    _kick_review / _review_loop / _spawn_review_batch 都不再排队或 claim
    复核任务；显式打开赛道开关后才恢复。手动复核入口不经过这里。
    """
    suffix = _track_suffix(objective)
    return _settings_bool(f"review_auto_{suffix}", suffix == "nonctf")


def finding_page_auto_enabled(objective: str | None) -> bool:
    """漏洞页五段是否允许**自动**撰写。CTF 默认关，非 CTF 默认开。"""
    suffix = _track_suffix(objective)
    return _settings_bool(f"finding_page_auto_{suffix}", suffix == "nonctf")
