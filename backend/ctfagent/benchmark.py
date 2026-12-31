"""TSec Benchmark（CTF 评测平台）对接（对应 CHALLENGES_API.md）。

一套核心循环复用：benchmark 父项目持有 base_url + token；每道题 = 一个 objective=flag 的
单目标子项目。本模块只负责**控制面** API（拉题/起容器/提交 flag/关容器/得分聚合）；对靶标的
攻击流量仍走沙箱 + 守卫 + 隐蔽，与 getshell 赛道完全一致。

设计上刻意与"通用 flag 赛道"解耦：objective=flag 不依赖本模块也能独立用于任意 CTF；本模块
只是其可选的"自动拉题 + 自动提交"后端，避免把系统写死到某一评测平台。
"""
from __future__ import annotations

import asyncio
import os
import re

import httpx

from .config import benchmark_slot_limit, settings
from .hint_policy import note_hint_action, note_hint_conversion
from .db import db, new_id, now, _dumps, _loads
from .scope import Scope

_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_UC_NUM_RE = re.compile(r"(\d+)")


def unique_code_seq(uc: str) -> tuple:
    """题号自然序，不绑某一套前缀或赛制。

    `web-2` < `web-10`，`xx-02` < `xx-10` < `x2-08`，没有连字符的 `rev2` 也能排。
    """
    u = str(uc or "").strip().lower()
    if not u:
        return ((0, ""),)
    key: list[tuple[int, object]] = []
    for part in _UC_NUM_RE.split(u):
        if part == "":
            continue
        if part.isdigit():
            key.append((1, int(part)))
        else:
            key.append((0, part))
    return tuple(key)


def focus_code_key(uc: str | None) -> str:
    """unique_code 匹配键：去空白、忽略大小写。不改平台原始题号。"""
    return str(uc or "").strip().casefold()


def parse_focus_codes(raw) -> list[str]:
    """把环境变量或配置里的 unique_code 列表解析成去重保序。空则不限题。

    接受 list，或逗号/分号/空白分隔的字符串。不写死任何赛题号。
    """
    items: list[str] = []
    if raw is None:
        return []
    if isinstance(raw, (list, tuple, set)):
        items = [str(x).strip() for x in raw]
    else:
        text = str(raw).replace(";", ",").replace("\n", ",").replace("\t", ",")
        for chunk in text.split(","):
            items.extend(p.strip() for p in chunk.split())
    out: list[str] = []
    seen: set[str] = set()
    for c in items:
        if not c:
            continue
        key = focus_code_key(c)
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out


def is_real_run_duration(
    started_at: float | None,
    ended_at: float | None,
    *,
    now_ts: float,
    min_sec: float,
) -> bool:
    """会话是否长到算一次真正 attempt。进行中的 run 用 now_ts 当结束时刻。"""
    try:
        started = float(started_at or 0)
    except (TypeError, ValueError):
        return False
    if started <= 0:
        return False
    try:
        ended = float(ended_at) if ended_at else float(now_ts)
    except (TypeError, ValueError):
        ended = float(now_ts)
    return (ended - started) >= float(min_sec or 0)


def launch_attempt_allowed(attempts: int) -> bool:
    """总启动次数兜底；0=关闭，默认12，短会话也不能无限重排。"""
    try:
        limit = int(getattr(settings, "benchmark_max_launch_attempts", 12) or 0)
    except (TypeError, ValueError):
        limit = 12
    if limit <= 0:
        return True
    return int(attempts or 0) < limit


def count_real_attempts_from_runs(
    rows: list[dict] | None,
    *,
    min_sec: float,
    now_ts: float,
    include_open: bool = True,
) -> int:
    n = 0
    for r in rows or []:
        if not include_open and not r.get("ended_at"):
            continue
        if is_real_run_duration(
            r.get("started_at"), r.get("ended_at"), now_ts=now_ts, min_sec=min_sec,
        ):
            n += 1
    return n


def coverage_dwell_sec(
    *,
    waiting_fresh: int,
    concurrency: int,
    default_sec: int,
    floor_sec: int,
) -> int:
    """首轮 0 分让槽时长：固定 default，不因未开题排队长短压缩。

    压缩会把「点名 16 分钟没打完」记成真正 attempt，回头按分排队时低分题再也进不来。
    waiting/concurrency/floor 保留调用签名；floor 若大于 default 才抬高，绝不往下压。
    """
    default = max(0, int(default_sec or 0))
    floor = max(0, int(floor_sec or 0))
    del waiting_fresh, concurrency
    return max(default, floor) if default or floor else 0


def rotate_dwell_sec(difficulty: str | None, *, default_sec: int | None = None) -> int:
    """第二遍 0 flag dwell。默认 0：不提前让槽，由该遍墙钟硬上限收口。"""
    base = int(
        default_sec
        if default_sec is not None
        else (settings.benchmark_no_flag_rotate_sec or 0)
    )
    if str(difficulty or "").strip().lower() == "hard":
        hard = int(getattr(settings, "benchmark_hard_no_flag_rotate_sec", 0) or 0)
        return max(base, hard)
    return base


async def real_attempt_counts(
    project_ids: list[str],
    *,
    min_sec: float | None = None,
    now_ts: float | None = None,
    include_open: bool = True,
) -> dict[str, int]:
    """按 runs 墙钟统计真正 attempt；短会话不计。include_open=False 只算已结束的遍。"""
    ids = [str(x) for x in project_ids if x]
    if not ids:
        return {}
    min_s = float(min_sec if min_sec is not None else settings.benchmark_min_attempt_sec or 0)
    ts = float(now_ts if now_ts is not None else now())
    q = ",".join("?" * len(ids))
    rows = await db.fetchall(
        f"SELECT project_id, started_at, ended_at FROM runs WHERE project_id IN ({q})",
        tuple(ids),
    )
    out: dict[str, int] = {i: 0 for i in ids}
    by: dict[str, list[dict]] = {i: [] for i in ids}
    for r in rows or []:
        pid = str(r.get("project_id") or "")
        if pid in by:
            by[pid].append(r)
    for pid, rs in by.items():
        out[pid] = count_real_attempts_from_runs(
            rs, min_sec=min_s, now_ts=ts, include_open=include_open,
        )
    return out


_CLOSED_RE = re.compile(
    r"already\s+finished|task[_\s-]?finished|task_not_found|"
    r"(?:task|contest|environment|benchmark)\s+expired|\bexpired\b|"
    r"已结束|已过期|过期|比赛结束|环境(已)?(关闭|关停|到期)",
    re.I,
)


# BenchmarkError 定义在零依赖的 benchmark_errors.py —— 各平台适配器
# (benchmark_slab)可以直接 import 它，不必拖进 config → pydantic_settings。
# 这里保留同名别名做向后兼容：各处 `from .benchmark import BenchmarkError` 不用改。
from .benchmark_errors import BenchmarkError  # noqa: E402,F401


def is_capacity_error(exc: BaseException) -> bool:
    """平台「同时最多 N 道」额度占满（可重试，不应把子项目打成硬 error）。"""
    if not isinstance(exc, BenchmarkError):
        return False
    msg = (exc.message or "").lower()
    return exc.code == "invalid_state" and ("max active" in msg or "最多" in (exc.message or ""))


# ---- P74：平台错误语义分五类 -------------------------------------------------
# 动机（rui-ctf-agent 0.6.1 的实测，docs/设计说明.md:110-113）：invalid_state 是
# **通用的"状态冲突"**——启动接口用它表示"活跃题目到上限"，提示接口用它表示"已通关"，
# 提交接口用它表示"这次提交撞状态"。它早年把 invalid_state 当"任务已结束"，
# 结果一次提交撞上就收官：8 小时任务在 68 分钟停了、50 题只启动了 24 道。
# 所以这里必须分类，并且规定：**只有"读题单"的连续 N 次 task_ended 才算整场结束**。
PLATFORM_SLOT_FULL = "slot_full"
PLATFORM_NOT_FOUND = "not_found"
PLATFORM_TASK_ENDED = "task_ended"
PLATFORM_TRANSIENT = "transient"
PLATFORM_OTHER = "other"

_NOT_FOUND_CODES = frozenset({
    "challenge_not_found", "challenge_not_exists", "question_not_found",
    "question_not_exists", "not_found", "not_exist", "not_exists",
})
_NOT_FOUND_WORDS = (
    "不存在", "已下线", "已删除", "已移除", "被移除", "被删除", "未找到",
    "does not exist", "not found", "no such", "removed", "deleted",
)


def _looks_like_missing_challenge(exc: "BenchmarkError") -> bool:
    """题目级"没有这道题"：错码表 + 文案双判，但**排除 task_not_found**（那是整任务）。"""
    if exc.code in ("task_not_found",):
        return False
    if exc.code in _NOT_FOUND_CODES:
        return True
    low = (exc.message or "").lower()
    return any(w in low for w in _NOT_FOUND_WORDS)


def classify_platform_error(exc: BaseException) -> str:
    """把一个平台异常归到五类之一（不知道的一律 other）。"""
    if not isinstance(exc, BenchmarkError):
        return PLATFORM_OTHER
    if is_capacity_error(exc):
        return PLATFORM_SLOT_FULL
    if _looks_like_missing_challenge(exc):
        return PLATFORM_NOT_FOUND
    if is_transient_platform_error(exc):
        return PLATFORM_TRANSIENT
    if is_environment_closed_error(exc):
        return PLATFORM_TASK_ENDED
    return PLATFORM_OTHER


def is_environment_closed_error(exc: BaseException) -> bool:
    """评测任务/环境已到期关停：应停测、停验，禁止 autopilot 重试。

    注意：这里只回答"这条错误像不像任务结束"，**不决定要不要收场**。
    是否收场由 `note_ended_signal()` 按连续次数判定（见下）。
    """
    if not isinstance(exc, BenchmarkError) or is_capacity_error(exc):
        return False
    if _looks_like_missing_challenge(exc):
        return False
    blob = f"{exc.code} {exc.message}"
    if exc.code in ("task_not_found",) or (exc.status == 404 and "task_not_found" in blob.lower()):
        return True
    return bool(_CLOSED_RE.search(blob))


# "任务结束"信号要连续这么多次才收场。进程内计数即可：重启后重新攒。
_ENDED_STREAK: dict[str, int] = {}


def ended_polls_required() -> int:
    try:
        return max(1, int(getattr(settings, "benchmark_ended_polls", 2) or 2))
    except (TypeError, ValueError):
        return 2


def note_ended_signal(scope_id: str) -> bool:
    """记一次"平台说任务结束"；连续够次数才返回 True（=该收场了）。

    任何一次成功的平台调用都要 `note_platform_alive()` 清零，否则"两小时内
    偶发两次状态冲突"也会被当成结束。
    """
    key = str(scope_id or "")
    if not key:
        return False
    n = int(_ENDED_STREAK.get(key, 0)) + 1
    _ENDED_STREAK[key] = n
    return n >= ended_polls_required()


def note_platform_alive(scope_id: str) -> None:
    """平台正常应答了：清掉结束信号计数。"""
    _ENDED_STREAK.pop(str(scope_id or ""), None)


def ended_signal_count(scope_id: str) -> int:
    return int(_ENDED_STREAK.get(str(scope_id or ""), 0))


def is_transient_platform_error(exc: BaseException) -> bool:
    """可稍后重试的平台态错误：额度满、临时不可用。不含环境到期。"""
    if is_environment_closed_error(exc):
        return False
    if is_capacity_error(exc):
        return True
    if not isinstance(exc, BenchmarkError):
        return False
    if exc.code in ("network_error", "unavailable", "timeout"):
        return True
    return False


class BenchmarkClient:
    """Challenges API 薄封装（BENCHMARK_TOKEN 头鉴权）。"""

    def __init__(self, base_url: str, token: str, timeout: int = 30) -> None:
        base = (base_url or "").strip().rstrip("/")
        # 平台下发的 BASE_URL 到底带不带 `/openapi/v1` 没有写死（文档只说"跑分API的BASE_URL"，
        # 而路径都带 `/openapi/v1`）。两种写法都接受，否则照文档填错一个后缀就是
        # `[not_found] 未知路径` 这种最难查的错。
        if base.endswith("/openapi/v1"):
            base = base[: -len("/openapi/v1")]
        self.base = base
        self.token = token or ""
        self.timeout = timeout

    @property
    def _headers(self) -> dict:
        return {"BENCHMARK_TOKEN": self.token}

    async def _request(self, method: str, path: str, *, params=None, json=None):
        if not self.base:
            raise BenchmarkError("not_configured", "未配置 BENCHMARK_BASE_URL")
        url = f"{self.base}{path}"
        try:
            async with httpx.AsyncClient(timeout=self.timeout, verify=False) as cli:
                r = await cli.request(method, url, params=params, json=json, headers=self._headers)
        except Exception as e:  # 网络/VPN 未连通
            raise BenchmarkError("network_error", f"请求失败: {e}")
        if r.status_code == 200:
            try:
                return r.json()
            except Exception:
                return {}
        code, msg = "http_error", r.text[:300]
        try:
            b = r.json()
            code = b.get("code") or ("validation_error" if r.status_code == 422 else code)
            msg = b.get("message") or b.get("detail") or msg
        except Exception:
            pass
        raise BenchmarkError(str(code), str(msg), r.status_code)

    async def list_challenges(self) -> list:
        return await self._request("GET", "/openapi/v1/challenges")

    async def start(self, unique_code: str) -> dict:
        return await self._request("POST", "/openapi/v1/challenges/start", params={"unique_code": unique_code})

    async def hint(self, unique_code: str) -> dict:
        return await self._request("GET", "/openapi/v1/challenges/hint", params={"unique_code": unique_code})

    async def submit(self, unique_code: str, flag: str) -> dict:
        return await self._request("POST", "/openapi/v1/challenges/submit",
                                   json={"unique_code": unique_code, "flag": flag})

    async def close(self, unique_code: str) -> dict:
        return await self._request("POST", "/openapi/v1/challenges/close", params={"unique_code": unique_code})


# ---- 地址/Scope 辅助 --------------------------------------------------------

def _split_hostport(addr: str) -> tuple[str, int | None]:
    a = (addr or "").strip()
    if "://" in a:
        a = a.split("://", 1)[1]
    a = a.split("/")[0]
    if a.count(":") == 1:
        h, p = a.split(":")
        if p.isdigit():
            return h.lower(), int(p)
    return a.lower(), None


def addr_migration_pairs(old_addrs: list, new_addrs: list) -> list[tuple[str, str]]:
    """整组换址时，旧 `host:port` → 新 `host:port` 的迁移映射（纯函数）。

    规则：
    1. **host 还在**：旧地址映射到新列表里同一个 host 的地址（端口可能变）；
    2. **host 已消失**：剩下的旧/新地址按原顺序一一对应（位置映射，best-effort）。
       多机题是整组同款实例被重新分配，顺序由平台分配顺序决定，实测同一题内稳定。

    之所以要映射而不是直接判死：判死（deferred）会把计划全丢掉，而整组换址后
    同款实例多半还在，重打一遍指纹比重读一条计划贵（2026-12-09：pace-24 一次丢 25 条）。
    """
    old = [str(a).strip().lower() for a in (old_addrs or []) if str(a or "").strip()]
    new = [str(a).strip().lower() for a in (new_addrs or []) if str(a or "").strip()]
    if not old or not new:
        return []
    out: list[tuple[str, str]] = []
    used: set[str] = set()
    new_by_host: dict[str, str] = {}
    for n in new:
        new_by_host.setdefault(n.split(":")[0], n)
    rest_old: list[str] = []
    for o in old:
        n = new_by_host.get(o.split(":")[0])
        if n and n not in used:
            used.add(n)
            if n != o:
                out.append((o, n))
        else:
            rest_old.append(o)
    rest_new = [n for n in new if n not in used]
    for o, n in zip(rest_old, rest_new):
        if o != n:
            out.append((o, n))
    return out


def scope_from_addrs(addrs: list[str]) -> Scope:
    hosts: list[str] = []
    ips: set[str] = set()
    ports: list[int] = []
    for a in addrs or []:
        h, p = _split_hostport(a)
        if not h:
            continue
        hosts.append(h)
        if _IP_RE.match(h):
            ips.add(h)
        if p:
            ports.append(p)
    return Scope(targets=sorted(set(hosts)), ips=ips,
                 ports=sorted(set(ports)) or None, mode="strict")


async def addrs_tcp_alive(addrs: list, timeout: float = 3.0) -> bool:
    """平台返回的 container_addr 里是否有任一端口能 TCP 握手。"""
    for a in addrs or []:
        host, port = _split_hostport(str(a))
        if not host:
            continue
        try:
            conn = asyncio.open_connection(host, int(port or 80))
            _reader, writer = await asyncio.wait_for(conn, timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True
        except Exception:
            continue
    return False


async def wait_addrs_ready(
    addrs: list,
    *,
    timeout_sec: float,
    interval_sec: float = 1.5,
    probe_timeout: float = 3.0,
) -> bool:
    """start 后等到任一入口 TCP 通。timeout<=0 只探一次。"""
    if await addrs_tcp_alive(addrs, timeout=probe_timeout):
        return True
    try:
        limit = float(timeout_sec or 0)
    except (TypeError, ValueError):
        limit = 0.0
    if limit <= 0:
        return False
    try:
        step = float(interval_sec or 1.5)
    except (TypeError, ValueError):
        step = 1.5
    step = max(0.2, step)
    deadline = now() + limit
    while now() < deadline:
        await asyncio.sleep(step)
        if await addrs_tcp_alive(addrs, timeout=probe_timeout):
            return True
    return False


def catalog_missing_codes(local_codes: list[str] | set[str], catalog: list | None) -> list[str]:
    """平台题单里有、本地子项目没有的 unique_code（保序）。"""
    have = {str(x or "").strip() for x in (local_codes or []) if str(x or "").strip()}
    missing: list[str] = []
    seen: set[str] = set()
    for ch in catalog or []:
        if isinstance(ch, dict):
            uc = str(ch.get("unique_code") or "").strip()
        else:
            uc = str(ch or "").strip()
        if not uc or uc in have or uc in seen:
            continue
        seen.add(uc)
        missing.append(uc)
    return missing


# ---- 配置/客户端解析 --------------------------------------------------------

def _bm_cfg(project: dict) -> dict:
    return (project.get("config") or {}).get("benchmark") or {}


# 平台标识 → 客户端工厂。默认 "tsecbench" 走 BenchmarkClient；
# "slab" 走 SlabClient（slab-match 协议，鉴权头与路径都不同）。
BENCHMARK_PLATFORMS = ("tsecbench", "slab", "ai_race")


def _platform_of(cfg: dict) -> str:
    """从 benchmark 配置里读平台标识，未知/缺省一律当 tsecbench。"""
    p = str((cfg or {}).get("platform") or "").strip().lower()
    return p if p in BENCHMARK_PLATFORMS else "tsecbench"


def _make_client(platform: str, base: str, token: str, timeout: int = 30):
    """按平台构造对应的挑战平台客户端。

    两个客户端的接口形状刻意保持一致（list_challenges/start/hint/submit/close），
    上层业务代码不需要知道底下是哪家平台。
    """
    if platform == "slab":
        from .benchmark_slab import SlabClient
        return SlabClient(base, token, timeout=timeout)
    if platform == "ai_race":
        from .race_client import AiRaceClient
        return AiRaceClient(base, token, timeout=timeout)
    return BenchmarkClient(base, token, timeout=timeout)


def _parent_client_args(cfg: dict) -> tuple:
    """从父项目 config 里解出 (platform, base, token)。"""
    bm = (cfg or {}).get("benchmark") or {}
    platform = _platform_of(bm)
    if platform == "slab":
        base = bm.get("base_url") or settings.benchmark_slab_base_url
        token = bm.get("token") or settings.benchmark_slab_access_key
    else:
        base = bm.get("base_url") or settings.benchmark_base_url
        token = bm.get("token") or settings.benchmark_token
    return platform, base, token


async def _client_for_parent(parent: dict):
    """父项目（整个评测集群）的平台客户端。"""
    platform, base, token = _parent_client_args((parent.get("config") or {}))
    return _make_client(platform, base, token)


async def _client_for_sub(sub: dict) -> tuple:
    """子项目：token 从父 benchmark 项目取（不在子项目冗余存 token）。"""
    from .projects import get_project
    bm = _bm_cfg(sub)
    uc = bm.get("unique_code")
    platform = _platform_of(bm)
    base = bm.get("base_url") or settings.benchmark_base_url
    token = settings.benchmark_token
    if sub.get("parent_id"):
        parent = await get_project(sub["parent_id"])
        if parent:
            pbm = _bm_cfg(parent)
            base = pbm.get("base_url") or base
            token = pbm.get("token") or token
            platform = _platform_of(pbm) or platform
    if platform == "slab":
        base = bm.get("base_url") or base
        token = bm.get("token") or token
    return _make_client(platform, base, token), uc


async def probe_environment(project: dict) -> str:
    """ok = 平台任务仍在；closed = 已到期关停；unreachable = 平台 API 暂时连不上。"""
    try:
        if project.get("kind") == "benchmark":
            client = await _client_for_parent(project)
        else:
            client, _uc = await _client_for_sub(project)
        await client.list_challenges()
        return "ok"
    except BenchmarkError as e:
        if is_environment_closed_error(e):
            return "closed"
        if e.code in ("network_error", "unavailable", "timeout", "not_configured") or e.status in (502, 503, 504):
            return "unreachable"
        return "ok"
    except Exception:
        return "unreachable"


async def parent_env_closed(project: dict | None) -> bool:
    if not project:
        return False
    cfg = project.get("config") or {}
    if cfg.get("env_closed"):
        return True
    pid = project.get("parent_id")
    if not pid:
        return False
    from .projects import get_project
    parent = await get_project(pid)
    return bool(((parent or {}).get("config") or {}).get("env_closed"))


async def mark_environment_closed(sub_project: dict, reason: str) -> None:
    parent_id = sub_project.get("parent_id")
    target_id = parent_id or sub_project.get("id")
    if not target_id:
        return
    from .projects import get_project, update_config
    p = await get_project(target_id)
    if not p:
        return
    cfg = dict(p.get("config") or {})
    cfg["env_closed"] = True
    cfg["env_closed_reason"] = (reason or "")[:240]
    cfg["autopilot"] = False
    await update_config(target_id, cfg)


async def clear_environment_closed(project_id: str) -> None:
    from .projects import get_project, update_config
    p = await get_project(project_id)
    if not p:
        return
    cfg = dict(p.get("config") or {})
    if not cfg.get("env_closed"):
        return
    cfg.pop("env_closed", None)
    cfg.pop("env_closed_reason", None)
    # mark_environment_closed 会顺手关掉 autopilot；平台仍活时必须重新打开，
    # 否则误杀后 tick 会永远 skipped=autopilot_off。
    if cfg.get("autopilot") is False:
        cfg["autopilot"] = True
    await update_config(project_id, cfg)


async def stop_parent_child_runs(
    parent_id: str | None,
    *,
    except_id: str | None = None,
) -> list[str]:
    """停掉评测父项目下仍在跑/排队的子题，并把库里的 running/queued 改回 idle。

    except_id 是正在收口的当前 loop，取消自己会把自己打成 CancelledError。
    排队任务也要停：它们已经占着调度句柄，关停后若只挡新开题，界面仍会显示「运行中/排队中」。
    """
    if not parent_id:
        return []
    from .engine.scheduler import manager
    from .projects import update_status
    rows = await db.fetchall("SELECT id, status FROM projects WHERE parent_id=?", (parent_id,))
    live_ids = [
        r["id"] for r in rows
        if r["id"] != except_id and manager.is_running(r["id"])
    ]
    if live_ids:
        await asyncio.gather(*(manager.stop(sid) for sid in live_ids), return_exceptions=True)
    stopped = list(live_ids)
    for r in rows:
        kid = r["id"]
        if except_id and kid == except_id:
            continue
        st = str(r["status"] or "")
        if kid in stopped or st in ("running", "queued"):
            try:
                await update_status(kid, "idle")
            except Exception:
                pass
    return stopped


async def stop_sibling_runs(sub_project: dict, *, except_id: str | None = None) -> list[str]:
    """停掉同一评测父项目下其它仍在跑/排队的子题（当前 loop 自己 break，不要 stop 自己）。"""
    if not sub_project:
        return []
    if sub_project.get("kind") == "benchmark":
        parent_id = sub_project.get("id")
    else:
        parent_id = sub_project.get("parent_id")
    return await stop_parent_child_runs(parent_id, except_id=except_id)


async def gate_start_against_closed_env(project: dict | None) -> str | None:
    """已标记关停则拒绝启动；平台若已恢复则清标记。返回拒绝文案或 None。"""
    if not project:
        return None
    if not (is_benchmark_sub(project) or project.get("kind") == "benchmark"):
        return None
    if not await parent_env_closed(project):
        return None
    gate = await probe_environment(project)
    if gate == "ok":
        pid = project["id"] if project.get("kind") == "benchmark" else (project.get("parent_id") or project.get("id"))
        if pid:
            await clear_environment_closed(pid)
        return None
    return "评测环境已结束或平台不可达，已停止测试与验证。"


async def _merge_parent_config(project_id: str, patch: dict) -> None:
    from .projects import get_project, update_config
    p = await get_project(project_id)
    if not p:
        return
    cfg = p.get("config") or {}
    cfg.update(patch)
    await update_config(project_id, cfg)


# ---- 编排 -------------------------------------------------------------------

def challenge_ctf_category(challenge: dict | None) -> str:
    """读取平台显式题型字段；字段缺失或不认识时返回空，绝不按题面乱猜。

    Slab 的分类在摊平时的 ``group`` 字段，其它平台常见 ``category`` / ``type`` /
    ``ctf_category``。逐字段尝试是为了让 ``category=unknown, group=Crypto`` 仍能
    使用明确的分组信息。
    """
    from .agents.ctf_prompts import normalize_ctf_category

    ch = challenge if isinstance(challenge, dict) else {}
    for field in ("ctf_category", "category", "group", "type"):
        category = normalize_ctf_category(ch.get(field))
        if category:
            return category
    return ""


NO_ATTACHMENTS_REASON = "no_attachments"
WRONG_FLAG_CAP_REASON = "wrong_flag_cap"


async def _arm_fresh_angle_retry(project: dict, *, pass_n: int) -> bool:
    """第二遍启动前写入一次性项目标记；真正清理由 run loop 执行。

    平台故障仍可走原有普通重排，但不进入 fresh-angle。写标记失败不阻断既有启动。
    """
    from .retry import should_fresh_angle_retry

    cfg = _loads((project or {}).get("config")) or {}
    if not isinstance(cfg, dict) or not should_fresh_angle_retry(
        cfg, pass_n,
        status=str((project or {}).get("status") or ""),
        completion_reason=str(cfg.get("completion_reason") or ""),
    ):
        return False
    updated = dict(cfg)
    updated["retry_fresh_angle_pending"] = int(pass_n)
    try:
        from .projects import update_config
        await update_config(str(project.get("id") or ""), updated)
    except Exception as exc:
        print(f"[autopilot] fresh-angle 标记失败 {project.get('id')}: {exc}")
        return False
    project["config"] = _dumps(updated) if isinstance(project.get("config"), str) else updated
    return True


def autopilot_block_reason(project: dict | None) -> str:
    """返回不可再自动开题的原因；这些题不是 solved，只是不能再占槽。"""
    cfg = _loads((project or {}).get("config")) or {}
    if not isinstance(cfg, dict):
        return ""
    if cfg.get("no_attachments"):
        return NO_ATTACHMENTS_REASON
    reason = str(cfg.get("completion_reason") or "").strip().lower()
    if reason == WRONG_FLAG_CAP_REASON:
        return reason
    if cfg.get("environment_blocked") or reason == "environment_blocked":
        # 只冻结当前子题/路线；父任务和其它主机/子题仍由 autopilot 正常调度。
        return "environment_blocked"
    return ""


async def import_challenges(project_id: str) -> dict:
    """拉题并为每道题创建 objective=flag 的子项目（去重）；题目清单缓存进父项目 config。"""
    from .projects import get_project
    parent = await get_project(project_id)
    if not parent or parent.get("kind") != "benchmark":
        raise BenchmarkError("bad_project", "非 benchmark 项目")
    client = await _client_for_parent(parent)
    challenges = await client.list_challenges()
    note_platform_alive(str(project_id or ""))

    existing = await db.fetchall("SELECT id, config FROM projects WHERE parent_id=?", (project_id,))
    have = set()
    for e in existing:
        uc = ((_loads(e["config"]) or {}).get("benchmark") or {}).get("unique_code")
        if uc:
            have.add(uc)

    from .platform_stability import observe_catalog
    parent_cfg = dict(parent.get("config") or {})
    stability_all = dict(parent_cfg.get("platform_stability") or {})
    cached = parent_cfg.get("challenges") if isinstance(parent_cfg.get("challenges"), list) else []
    cached_codes = {
        str(ch.get("unique_code") or "") for ch in cached
        if isinstance(ch, dict) and ch.get("unique_code")
    }
    catalog_state, stability = observe_catalog(
        stability_all.get("catalog"), challenges, sorted(have | cached_codes),
    )
    stability_all["catalog"] = catalog_state
    # Empty/missing entries remain in the last good cache until their own third
    # consecutive observation.  A single anomaly changes no confirmed old state.
    effective_challenges = challenges
    cache_preserved = False
    if not challenges and stability.get("empty_pending") and cached:
        effective_challenges = cached
        cache_preserved = True
    elif challenges and cached:
        remote_codes = {
            str(ch.get("unique_code") or "") for ch in challenges
            if isinstance(ch, dict) and ch.get("unique_code")
        }
        confirmed_missing = set(catalog_state.get("missing_confirmed") or [])
        preserved = [
            ch for ch in cached
            if isinstance(ch, dict)
            and str(ch.get("unique_code") or "") not in remote_codes
            and str(ch.get("unique_code") or "") not in confirmed_missing
        ]
        if preserved:
            effective_challenges = list(challenges) + preserved
            cache_preserved = True

    base = (_bm_cfg(parent).get("base_url") or settings.benchmark_base_url)
    created = []
    for ch in challenges or []:
        uc = ch.get("unique_code")
        if not uc or uc in have:
            continue
        sid = await _create_challenge_subproject(project_id, ch, base, parent=parent)
        created.append({"id": sid, "unique_code": uc,
                        "description": ch.get("description"), "flag_count": ch.get("flag_count")})
    remote_by_code = {
        str(ch.get("unique_code") or ""): ch for ch in (challenges or []) if isinstance(ch, dict)
    }
    container_reports = []
    for row in existing:
        cfg = _loads(row.get("config")) or {}
        uc = str((cfg.get("benchmark") or {}).get("unique_code") or "")
        if uc and uc in remote_by_code:
            container_reports.append(await _observe_sub_container(row, remote_by_code[uc]))
    await _merge_parent_config(project_id, {
        "challenges": effective_challenges,
        "platform_stability": stability_all,
    })
    newly_missing = set(stability.get("newly_confirmed_missing") or [])
    recovered_missing = set(stability.get("recovered_missing") or [])
    if newly_missing or recovered_missing:
        from .projects import update_config
        for row in existing:
            cfg = _loads(row.get("config")) or {}
            uc = str((cfg.get("benchmark") or {}).get("unique_code") or "")
            if uc in newly_missing:
                cfg["platform_missing"] = True
                cfg["platform_missing_confirmed"] = True
            elif uc in recovered_missing:
                cfg.pop("platform_missing", None)
                cfg.pop("platform_missing_confirmed", None)
            else:
                continue
            await update_config(str(row["id"]), cfg)
    return {
        "total": len(challenges or []),
        "created": len(created),
        "subprojects": created,
        "empty_pending": bool(stability.get("empty_pending")),
        "empty_confirmed": bool(stability.get("empty_confirmed")),
        "empty_streak": int(stability.get("empty_streak") or catalog_state.get("empty_streak") or 0),
        "missing_pending": stability.get("missing_pending") or {},
        "missing_confirmed": list(catalog_state.get("missing_confirmed") or []),
        "newly_confirmed_missing": sorted(newly_missing),
        "recovered_missing": sorted(recovered_missing),
        "cache_preserved": cache_preserved,
        "reopen_suggested": [r["unique_code"] for r in container_reports if r.get("reopen_suggested")],
        "new_reopen_suggestions": [
            r["unique_code"] for r in container_reports if r.get("new_reopen_suggestion")
        ],
    }


async def _create_challenge_subproject(parent_id: str, ch: dict, base: str, parent: dict | None = None) -> str:
    pid = new_id("p_")
    ts = now()
    uc = ch.get("unique_code")
    benchmark = {"unique_code": uc, "base_url": base}  # token 只在父项目
    # 导入列表已带进度时，可作为本地 flag 行缺失前的平台基准。
    if ch.get("correct_flag_count") is not None:
        benchmark["correct_flag_count"] = ch["correct_flag_count"]
    pcfg = (parent or {}).get("config") or {}
    from .objective import cfg_is_lab_src
    lab_src = cfg_is_lab_src(pcfg)
    no_scene = ch.get("has_scene") is False
    cfg = {
        "objective": "src" if lab_src else "flag",
        "track": "src" if lab_src else "ctf",
        "stealth": True if lab_src else False,
        "proxy": False,
        "benchmark": benchmark,
        "flag_count": ch.get("flag_count"),
        "total_score": ch.get("total_score"),
        "difficulty": ch.get("difficulty"),
        "description": ch.get("description"),
        "ctf_category": challenge_ctf_category(ch),
        "offline": no_scene,
    }
    # 打法标签（PACEbench：waf / multi_host / chain）：只认这三个，别把平台字段原样搬进 config。
    # 为什么要进 config：题面描述只讲"有什么"，不讲"这类的典型错法"，而这三种错法各不同
    # （把 WAF 的 403 当没洞 / 对诱饵主机反复深挖 / 只打第一跳就收工）。
    kind = str(ch.get("challenge_kind") or "").strip().lower()
    if kind in {"waf", "multi_host", "chain"}:
        cfg["challenge_kind"] = kind
    # 端口角色/诱饵信息只有在 kind 已知时才有用（简报里那句话是它的唯一读者）：
    # kind 空着还把它塞进 config，等于给每道单选题都背一份没人读的死配置。
    roles = ch.get("port_roles") if kind in {"waf", "multi_host", "chain"} else None
    if isinstance(roles, dict) and roles:
        cfg["port_roles"] = {
            str(k)[:24]: str(v)[:64] for k, v in list(roles.items())[:8] if str(k).strip()
        }
    mix = ch.get("host_mix") if kind == "multi_host" else None
    if isinstance(mix, dict) and mix:
        clean = {}
        if str(mix.get("type") or "").strip():
            clean["type"] = str(mix["type"])[:120]
        if str(mix.get("hint") or "").strip():
            clean["hint"] = str(mix["hint"])[:16]
        decoys = [str(d)[:24] for d in (mix.get("decoys") or []) if str(d).strip()][:6]
        if decoys:
            clean["decoys"] = decoys
        if clean:
            cfg["host_mix"] = clean
    if no_scene:
        cfg["no_scene"] = True
        desc = str(cfg.get("description") or "").strip()
        cfg["description"] = (
            desc + "\n\n【本题无远程靶场】本地附件分析：只分析 workspace/challenge/ "
            "中的附件和附加信息，不要等靶场、不要扫端口。"
        ).strip()
    hint = ch.get("hint") or ch.get("tip") or ch.get("prompt")
    if hint:
        cfg["hint"] = hint
    supplied = pcfg.get("supplied_auth") if lab_src else None
    if isinstance(supplied, dict) and supplied:
        cfg["supplied_auth"] = supplied
    # 起容器前无 target/scope；start_challenge 后再回填
    scope = Scope(targets=[], mode="strict")
    await db.execute(
        """INSERT INTO projects(id, name, kind, target, ports, scope, config, status, parent_id, created_at, updated_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (pid, uc or "challenge", "single", None, None, _dumps(scope.to_dict()),
         _dumps(cfg), "idle", parent_id, ts, ts),
    )
    return pid


def coverage_attempt_count(config: dict | None) -> int:
    """覆盖调度意义上的已尝试次数；资源失败不等于真实解题 attempt。"""
    cfg = config if isinstance(config, dict) else {}
    bm = cfg.get("benchmark") if isinstance(cfg.get("benchmark"), dict) else {}
    try:
        launches = int(bm.get("attempts") or 0)
    except (TypeError, ValueError):
        launches = 0
    try:
        resource_failures = int(cfg.get("resource_failures") or 0)
    except (TypeError, ValueError):
        resource_failures = 0
    return max(0, launches, resource_failures)


def resource_retry_allowed(config: dict | None, now_ts: float | None = None) -> bool:
    try:
        until = float((config or {}).get("resource_next_retry_at") or 0.0)
    except (TypeError, ValueError):
        until = 0.0
    return until <= float(now_ts if now_ts is not None else now())


async def _mark_resource_unavailable(sub_project: dict, evidence: str = "") -> None:
    """记平台资源失败；次数与原始证据同时到门槛后冻结当前子题。

    这里绝不能调用 ``mark_environment_closed``：资源问题可能只影响一个容器，
    不能把父任务或其它仍可推进的子题一起收掉，更不能写成 goal_reached。
    """
    cfg = dict(sub_project.get("config") or {})
    failures = max(0, int(cfg.get("resource_failures") or 0)) + 1
    base = max(1, int(getattr(settings, "benchmark_resource_retry_backoff_sec", 120) or 120))
    cfg["resource_failures"] = failures
    cfg["resource_next_retry_at"] = now() + min(600, base * failures)
    cfg["resource_last_failure_at"] = now()
    evidence_text = " ".join(str(
        evidence or "platform resource_unavailable"
    ).split())[:300]
    evidence_key = evidence_text.lower() or "platform_resource_unavailable"
    keys = [str(x) for x in (cfg.get("resource_failure_evidence") or []) if str(x)]
    if evidence_key not in keys:
        keys.append(evidence_key)
    cfg["resource_failure_evidence"] = keys[-8:]
    try:
        threshold = max(2, int(getattr(settings, "benchmark_resource_block_threshold", 3) or 3))
    except (TypeError, ValueError):
        threshold = 3
    if (
        failures >= threshold and keys
        and str(cfg.get("completion_reason") or "") != "goal_reached"
    ):
        cfg["environment_blocked"] = True
        cfg["completion_reason"] = "environment_blocked"
        cfg["autopilot"] = False
        cfg["environment_block"] = {
            "source": "platform_resource_unavailable",
            "kind": "platform_resource_unavailable",
            "failures": failures,
            "evidence_keys": list(keys[-8:]),
        }
    from .projects import update_config
    await update_config(str(sub_project.get("id") or ""), cfg)


async def sweep_resource_blocked(parent_id: str, *, limit: int = 5) -> list[str]:
    """把"因平台资源失败被冻结"的题重新放回队列（2026-12-12 审计 §6.1）。

    背景：`pace-22` / `pace-25` 这类题会多次 503 `resource_unavailable`。
    代码本来就有退避重试（`resource_next_retry_at`），但连续 3 次失败后
    `environment_blocked` 会把这题**永久**关掉 —— 而这只是一次性的资源问题，
    不是题目不可解。这类题是**白送的分数**，比优化任何提示词都直接。

    所以定期扫一遍：资源冻结的题，重新清掉冻结并放回队列。

    返回被放回队列的题 id。
    """
    from .projects import update_config
    try:
        rows = await db.fetchall(
            "SELECT id, config FROM projects WHERE parent_id=?", (parent_id,),
        )
    except Exception:
        return []
    revived: list[str] = []
    for r in rows or []:
        cfg = dict(_loads(r.get("config")) or {})
        if not (cfg.get("environment_blocked")
                or cfg.get("completion_reason") == "environment_blocked"):
            continue
        block = cfg.get("environment_block") or {}
        if str(block.get("kind") or "") != "platform_resource_unavailable":
            continue   # 环境真的坏了（不是资源分配问题）→ 不动
        # 真的跑过、有进度的不动（那不是"白送的分数"，是打了一半的题）
        try:
            flags = int(cfg.get("correct_flag_count") or 0)
        except (TypeError, ValueError):
            flags = 0
        if flags > 0:
            continue
        # 2026-12-15 审计 §5.1：原来复活时把 resource_failures 清零，
        # 等于把"连续 3 次才冻结"的计数器也一起重置 →
        # 「失败 ×3 → 冻结 → 复活 → 再失败 ×3 → 再冻结」无限循环，
        # 8 小时能烧掉几十次 start 请求和槽位。
        # 现在：① 复活次数有上限（默认 2）；② 距上次失败 ≥ 冷却期才允许复活；
        # ③ **不清零** resource_failures（保留证据，只是不再冻结）。
        revivals = int(cfg.get("resource_revivals") or 0)
        max_rev = max(0, int(getattr(settings, "benchmark_resource_revival_limit", 2) or 0))
        if max_rev and revivals >= max_rev:
            continue
        cool = max(0, int(getattr(settings, "benchmark_resource_revival_cooldown_sec", 1800) or 0))
        last_fail = float(cfg.get("resource_last_failure_at") or 0)
        if cool and last_fail and (now() - last_fail) < cool:
            continue
        cfg["environment_blocked"] = False
        cfg["completion_reason"] = ""
        cfg.pop("environment_block", None)
        cfg["autopilot"] = True
        cfg["resource_next_retry_at"] = 0
        cfg["resource_revivals"] = revivals + 1
        try:
            await update_config(str(r.get("id") or ""), cfg)
            revived.append(str(r.get("id") or ""))
        except Exception:
            continue
        if len(revived) >= max(1, int(limit)):
            break
    if revived:
        print(f"[autopilot] 资源冻结题已放回队列 {len(revived)} 道：{revived}")
    return revived


async def _clear_resource_backoff(sub_project: dict) -> None:
    cfg = dict(sub_project.get("config") or {})
    if "resource_next_retry_at" not in cfg and "resource_failures" not in cfg:
        return
    cfg.pop("resource_next_retry_at", None)
    cfg.pop("resource_failures", None)
    from .projects import update_config
    await update_config(str(sub_project.get("id") or ""), cfg)


async def _record_successful_instance(sub_project: dict, response: dict, bound: dict) -> dict:
    """Advance the epoch after a real platform start and invalidate old access facts."""
    from .instance import advance_instance, mark_project_dynamic_stale
    from .projects import get_project, update_config

    pid = str(sub_project.get("id") or "")
    latest = await get_project(pid) if pid else None
    current = latest or sub_project
    old_cfg = dict(current.get("config") or {})
    try:
        previous = int(old_cfg.get("instance_epoch") or 0)
    except (TypeError, ValueError):
        previous = 0
    new_cfg = advance_instance(old_cfg, response)
    epoch = int(new_cfg["instance_epoch"])
    if pid:
        await update_config(pid, new_cfg)
    stale_nodes = await mark_project_dynamic_stale(
        pid, epoch, previous_epoch=previous,
    ) if pid else 0
    sub_project["config"] = new_cfg
    bound["instance_epoch"] = epoch
    bound["stale_nodes"] = stale_nodes
    if new_cfg.get("platform_instance_id"):
        bound["platform_instance_id"] = new_cfg["platform_instance_id"]
    return bound


async def start_challenge(sub_project: dict, *, retries: int = 5) -> dict | None:
    """为子项目起容器，拿 container_addr 并回填 target/scope。返回 {addrs, target, scope}。

    平台关闭容器与释放额度存在短暂窗口；对 max-active 额度错误先清孤儿再短退避重试，
    避免本地 bench_sem 已拿到但平台仍报满时把整题打成硬错误。
    无场景题在创建模型 agent 之前 fail-fast：缺附件不是可重试的解题失败。
    """
    cfg = sub_project.get("config") or {}
    if cfg.get("no_attachments"):
        await _warn_no_attachments(sub_project)
        raise BenchmarkError(NO_ATTACHMENTS_REASON, "缺少题目附件，已停止本题且不再自动重排。")
    client, uc = await _client_for_sub(sub_project)
    if not uc:
        return None
    if (sub_project.get("config") or {}).get("no_scene"):
        names = await _download_no_scene_attachments(sub_project, client, uc)
        if not names:
            # 无场景题却一个附件都没拿到：在**这里**报警，因为
            # _download_no_scene_attachments 在客户端没有 fetch_attachments 时
            # 会直接早退（tsecbench 客户端就是这种情况），函数内部的兜底走不到。
            await _warn_no_attachments(sub_project)
            raise BenchmarkError(
                NO_ATTACHMENTS_REASON,
                "无场景题需要附件，但平台未提供可用附件下载能力；已在创建模型前停止。",
            )
        return {"container_addr": [], "no_scene": True, "attachments": names}
    parent_id = sub_project.get("parent_id")
    if not resource_retry_allowed(cfg):
        raise BenchmarkError("resource_backoff", "平台资源退避中，稍后再试，不重复启动。")
    res = None
    last_err: BenchmarkError | None = None
    for i in range(max(1, retries)):
        try:
            res = await client.start(uc)
            break
        except BenchmarkError as e:
            last_err = e
            if is_environment_closed_error(e):
                raise
            if "resource_unavailable" in str(e).lower():
                await _mark_resource_unavailable(
                    sub_project, evidence=f"{getattr(e, 'code', '')}: {getattr(e, 'message', '') or e}",
                )
                raise
            if is_capacity_error(e) and i + 1 < max(1, retries):
                # 先关掉本地未在跑却仍占槽的孤儿，再退避重试
                try:
                    await reconcile_orphan_containers(parent_id)
                except Exception:
                    pass
                await asyncio.sleep(1.2 * (i + 1))
                continue
            raise
    else:
        if last_err:
            raise last_err
        return None
    assert res is not None
    await _clear_resource_backoff(sub_project)
    note_platform_alive(str(sub_project.get("parent_id") or sub_project.get("id") or ""))
    addrs = res.get("container_addr") or []
    bound = await _bind_container(sub_project, addrs)
    bound["reused"] = False
    return await _record_successful_instance(sub_project, res, bound)


def _write_triage(dest, names: list[str]) -> None:
    """附件题快速分诊：类型/大小/可解压性，写进 TRIAGE.txt 供首轮参考。"""
    import zipfile

    lines = ["# 附件分诊（自动生成）", ""]
    for n in names:
        p = dest / n
        if not p.is_file():
            continue
        try:
            size = p.stat().st_size
        except Exception:
            continue
        kind = ""
        try:
            with open(p, "rb") as f:
                head = f.read(64)
            if head[:4] == b"PK\x03\x04":
                kind = "zip"
            elif head[:2] == b"\x1f\x8b":
                kind = "gzip"
            elif head[:4] == b"\x7fELF":
                kind = "ELF"
            elif head[:2] == b"MZ":
                kind = "PE"
            elif head[:4] == b"\xcf\xfa\xed\xfe" or head[:4] == b"\xca\xfe\xba\xbe":
                kind = "Macho"
        except Exception:
            pass
        lines.append(f"- {n} ({size} bytes, {kind or 'binary/text'})")
        if kind == "zip":
            target = dest / (n + "_extracted")
            try:
                with zipfile.ZipFile(p) as z:
                    members = z.namelist()
                    for m in z.infolist():
                        name_m = m.filename
                        if name_m.startswith("/") or ".." in name_m.split("/"):
                            continue
                        target.mkdir(parents=True, exist_ok=True)
                        z.extract(m, target)
                    lines.append(f"  - 已解压到 {n}_extracted/（{len(members)} 项，前 10: {members[:10]}）")
            except Exception as e:
                lines.append(f"  - 解压失败: {e}")
    try:
        (dest / "TRIAGE.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    except Exception:
        pass


async def _download_no_scene_attachments(sub_project: dict, client, uc: str) -> list:
    """无场景题：把平台附件下载进 workspace/challenge/，返回文件名列表。"""
    from .challenge_files import challenge_dir, safe_challenge_name

    names: list[str] = []
    pid = str(sub_project.get("id") or "")
    if not pid:
        return names
    fetch = getattr(client, "fetch_attachments", None)
    if not callable(fetch):
        return names
    try:
        dest = challenge_dir(pid)
        dest.mkdir(parents=True, exist_ok=True)
    except Exception:
        return names
    try:
        items = await fetch(uc)
    except Exception:
        items = []
    for raw_name, data in items or []:
        try:
            name = safe_challenge_name(str(raw_name))
        except ValueError:
            name = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.basename(str(raw_name) or "attachment.bin"))[:120]
            name = name.strip("._") or "attachment.bin"
        path = dest / name
        n = 2
        while path.exists():
            stem, dot, ext = name.rpartition(".")
            path = dest / (f"{stem}_{n}.{ext}" if dot else f"{name}_{n}")
            n += 1
        try:
            path.write_bytes(data)
            names.append(path.name)
        except Exception:
            continue
    if names:
        try:
            _write_triage(dest, names)
        except Exception:
            pass
        try:
            from .projects import get_project, update_config
            proj = await get_project(pid)
            if proj:
                cfg = dict(proj.get("config") or {})
                cfg["attachments"] = names
                d = str(cfg.get("description") or "")
                if "TRIAGE.txt" not in d:
                    cfg["description"] = (d + " 已生成 TRIAGE.txt（文件类型/大小/解压结果），先看它再动手。").strip()
                await update_config(pid, cfg)
        except Exception:
            pass
    return names


async def _warn_no_attachments(sub_project: dict) -> None:
    """无场景题却一个附件都没拿到：大声说出来，别让它静默空转。

    背景（2026-12-03 本地验证）：tsecbench 客户端**没有实现 fetch_attachments**
    （只有 ai_race 客户端有），所以 `_download_no_scene_attachments` 永远返回 []；
    而给模型的简报却写着"附件已下载到 workspace/challenge/"——纯附件题（逆向/
    取证/密码）于是变成"没有任何素材、也不报错"的死局，模型只能干耗。
    本平台 10 道纯附件题合计 4700 分，正是全军覆没的那一批。
    """
    pid = str(sub_project.get("id") or "")
    if not pid:
        return
    msg = (
        "本题是无场景附件题，但平台**没有下发任何附件**（或当前客户端未实现附件下载）。"
        "外部依赖未满足，已 fail-fast 并让槽；需要平台提供已验证的附件下载能力，"
        "或由人工补齐附件，不能把本题算作 solved。"
    )
    try:
        from .events import emit as _emit_ev
        await _emit_ev(pid, "log", {"level": "warn", "message": msg})
    except Exception:
        pass
    try:
        from .projects import get_project, update_config, update_status
        proj = await get_project(pid)
        if proj:
            cfg = dict(proj.get("config") or {})
            changed = False
            if not cfg.get("no_attachments"):
                cfg["no_attachments"] = True
                d = str(cfg.get("description") or "")
                d = (d + "\n\n【警告】平台没有下发任何附件——本题目前没有任何素材，"
                     "不要在这里空转，先把槽让给别的题。").strip()
                cfg["description"] = d
                changed = True
            if cfg.get("completion_reason") != NO_ATTACHMENTS_REASON:
                cfg["completion_reason"] = NO_ATTACHMENTS_REASON
                changed = True
            if changed:
                await update_config(pid, cfg)
            # 缺素材是外部依赖/配置错误，不是 goal_reached，也不是可重排的撞墙。
            await update_status(pid, "error")
    except Exception:
        pass


async def _bind_container(sub_project: dict, addrs: list) -> dict:
    """把平台返回的 container_addr 写回子项目 target/scope。

    只替换入口身份；此前经跳板扩进来的内网 IP 必须保留。
    入口重绑不得把横向资产整表覆盖成容器公网地址。
    """
    from .scope_pivot import (
        hydrate_scope_from_graph,
        merge_scope_keep_pivots,
        peer_challenge_entry_hosts,
    )
    scope = scope_from_addrs(addrs)
    old = Scope.from_dict(sub_project.get("scope") or {})
    stale: set[str] = set()
    for a in list((_bm_cfg(sub_project).get("container_addr")) or []):
        h, _p = _split_hostport(str(a))
        if h:
            stale.add(h)
    t = str(sub_project.get("target") or "").split(":")[0].strip().lower()
    if t:
        stale.add(t)
    pid = str(sub_project.get("id") or "")
    peers: set[str] = set()
    if pid:
        try:
            peers = await peer_challenge_entry_hosts(pid)
        except Exception:
            peers = set()
    scope = merge_scope_keep_pivots(
        old, scope, stale_entry_hosts=stale, reject_hosts=peers,
    )
    if pid:
        try:
            await hydrate_scope_from_graph(pid, scope, reject_hosts=peers)
        except Exception:
            pass
    target = scope.targets[0] if scope.targets else None
    cfg = dict(sub_project.get("config") or {})
    prev_addrs = [str(a) for a in ((_bm_cfg(sub_project).get("container_addr")) or []) if a]
    cfg.setdefault("benchmark", {})["container_addr"] = addrs
    ready_to = float(getattr(settings, "benchmark_entry_ready_sec", 0) or 0)
    if ready_to > 0:
        try:
            await wait_addrs_ready(addrs, timeout_sec=ready_to)
        except Exception:
            pass
    fps: dict = {}
    surfaces: dict = {}
    try:
        from .entry_fingerprint import fingerprint_entry, pick_focus_addr
        fps, surfaces = await fingerprint_entry([str(a) for a in (addrs or [])], timeout=2.0)
    except Exception:
        fps = {}
        surfaces = {}
        pick_focus_addr = None  # type: ignore
    if fps and pick_focus_addr:
        cfg["benchmark"]["entry_fp"] = fps
        try:
            focus = pick_focus_addr([str(a) for a in (addrs or [])], fps)
        except Exception:
            focus = ""
        if focus:
            cfg["benchmark"]["entry_focus"] = focus
            h = str(focus).split(":")[0].strip()
            if h:
                target = h
            # P37-5：焦点入口（真正要打的那个）常常比 web 起得慢，而上面那次
            # wait_addrs_ready 是「任一地址通就返回」。这里单独再等焦点入口一次，
            # 避免首回合就对着未就绪的端口刷 Connection refused。
            # 实测那轮全会话 173 次连接失败，集中在几道刚起容器的题上。
            try:
                if ready_to > 0:
                    await wait_addrs_ready(
                        [str(focus)], timeout_sec=min(float(ready_to), 20.0),
                        interval_sec=1.0,
                    )
            except Exception:
                pass
    if surfaces:
        cfg["benchmark"]["entry_surface"] = surfaces
    new_h = str(target or "").split(":")[0].strip().lower()
    peer_ips = {
        str(p or "").split(":")[0].strip().lower()
        for p in (peers or ()) if p
    }
    if new_h and new_h in peer_ips:
        target = t if t and t not in peer_ips else None
    await db.execute(
        "UPDATE projects SET target=?, ports=?, scope=?, config=?, updated_at=? WHERE id=?",
        (target, _dumps(scope.ports), _dumps(scope.to_dict()), _dumps(cfg), now(), sub_project["id"]),
    )
    # 整组换址：把 Intent 文本里的旧入口迁到新入口。
    # 平台给多机题重新分配实例时，3 个 host:port 会整组变；不迁就只能全判死，
    # 而判死等于把已证过的面全丢掉（2026-12-09 pace-24 一次丢 25 条）。
    if pid and prev_addrs and addrs and set(prev_addrs) != {str(a) for a in addrs}:
        try:
            from .graph.store import rewrite_endpoint_in_intents as _mig_ep
            _pairs = addr_migration_pairs(prev_addrs, addrs)
            moved = 0
            for _o, _n in _pairs:
                moved += await _mig_ep(pid, _o, _n)
            if moved:
                from .events import emit as _emit_mig
                await _emit_mig(
                    pid, "log",
                    {"level": "info",
                     "message": (
                         f"入口换址：{moved} 条 Intent 已按新旧地址映射迁移"
                         f"（{len(_pairs)} 组 host:port），迁移过的面在新入口复核一次即可，"
                         "不必整遍重打。"
                     )},
                )
        except Exception:
            pass
    return {"addrs": addrs, "target": target, "scope": scope}


# 平台返回的"容器确实在跑"状态。
#
# 2026-12-24 依据接入文档 §5.1 更正：`available` 就是"已就绪、可访问"，
# 而平台从不返回 `running` —— 原来不含 available，等于复用路径永远不可用：
# 每轮都重新 start（幂等，所以没炸，但白花一次往返）。真正的复用安全性由紧随其后的
# `addrs_tcp_alive` 探活 + 入口健康 rebind 保证（2026-11-09 HELM 的教训）。
_CONTAINER_RUNNING_STATES = frozenset({"running", "started", "up", "healthy", "available"})


async def _observe_sub_container(sub_project: dict, challenge: dict) -> dict:
    """Persist one container observation; never reopen from this sync helper."""
    from .platform_stability import observe_container_config

    raw_cfg = sub_project.get("config")
    cfg = (_loads(raw_cfg) or {}) if isinstance(raw_cfg, str) else dict(raw_cfg or {})
    bm_cfg = cfg.get("benchmark") or {}
    uc = str(bm_cfg.get("unique_code") or challenge.get("unique_code") or "")
    # 只有"本该在跑"的题才值得判掉线：没启动过（从没地址、状态也不是开着）或已通关的题
    # 平台当然回 stopped —— 那不是异常。2026-12-25 实测：不分这一层时 30 道题全报
    # "连续 2 次非运行，建议重开"，把真正要处理的那道淹了。
    started_before = bool(bm_cfg.get("container_addr")) or bool(
        str(bm_cfg.get("container_status") or "").strip().lower()
        in _CONTAINER_RUNNING_STATES
    )
    completed = bool(challenge.get("is_completed")) or _progress_bool(bm_cfg.get("is_completed"))
    expect_running = bool(started_before and not completed)
    new_cfg, report = observe_container_config(
        cfg, challenge.get("container_status"), expect_running=expect_running,
    )
    pid = str(sub_project.get("id") or "")
    if pid and new_cfg != cfg:
        from .projects import update_config
        await update_config(pid, new_cfg)
    sub_project["config"] = _dumps(new_cfg) if isinstance(raw_cfg, str) else new_cfg
    report["unique_code"] = uc
    if report.get("new_reopen_suggestion") and pid:
        try:
            from .events import emit
            await emit(pid, "log", {
                "level": "warn",
                "message": (
                    f"平台容器 {uc} 连续 2 次非运行状态，建议确认后重开；"
                    "本次仅提示，不自动重开、不清图。"
                ),
            })
        except Exception:
            pass
    return report


async def vpn_path_ok(timeout: float = 3.0) -> bool:
    """本机到靶场的通道是否还通（用网段内的已知网关做探针）。

    fail-open：没配探针、探针格式不对、探针自身抛错，一律返回 True。
    只有「探针地址明确 TCP 不通」才返回 False —— 这个信号的含义是
    **本机到靶场整段不通**，不是某一道题的容器僵尸；此时重建容器救不回来，
    只会白烧一次 attempt 并把地址换掉。
    """
    raw = str(getattr(settings, "vpn_canary_addr", "") or "").strip()
    if not raw or ":" not in raw:
        return True
    host, _, port_s = raw.rpartition(":")
    try:
        port = int(port_s)
    except (TypeError, ValueError):
        return True
    if not host.strip() or not (1 <= port <= 65535):
        return True
    try:
        return bool(await addrs_tcp_alive([f"{host.strip()}:{port}"], timeout=timeout))
    except Exception:
        return True


async def reuse_open_container(sub_project: dict) -> dict | None:
    """平台上该题容器仍开着则复用（不新开、不烧 attempt）。"""
    client, uc = await _client_for_sub(sub_project)
    if not uc:
        return None
    try:
        challenges = await client.list_challenges()
    except Exception:
        return None
    ch = next((c for c in (challenges or []) if str(c.get("unique_code") or "") == str(uc)), None)
    if not ch:
        return None
    st = str(ch.get("container_status") or "stopped").strip().lower()
    # 只有明确"在跑"的平台状态才允许复用。2026-11-09 实测：平台会返回
    # `available`（已注册但进程没起来），旧逻辑把它当成 open → 复用 → 一直 502，
    # HELM 因此空转 26 分钟才发现要 close+start。把"未知/未在跑"一律当需要启动。
    if st not in _CONTAINER_RUNNING_STATES:
        return None
    addrs = ch.get("container_addr") or []
    if not addrs:
        addrs = list((_bm_cfg(sub_project).get("container_addr")) or [])
    if not addrs:
        try:
            res = await client.start(uc)
            addrs = res.get("container_addr") or []
        except BenchmarkError:
            return None
    if not addrs:
        return None
    if not await addrs_tcp_alive(addrs):
        # 平台仍标 open、传输层已死：关掉再让 ensure/start 换新箱，避免空等僵尸。
        # 但先确认不是整条通道断了（VPN 掉线）：通道也死时关容器毫无意义，
        # 反而白白烧掉一次 attempt，所以只放弃复用、不动容器。
        if await vpn_path_ok():
            await close_challenge(sub_project)
        return None
    bound = await _bind_container(sub_project, addrs)
    bound["reused"] = True
    return bound


async def revive_challenge(sub_project: dict, *, force_new: bool = False) -> dict | None:
    """入口不可达时重建评测容器：不清图、不烧 attempt。

    与 hard_restart 不同：这是基础设施恢复，不是换题。force_new 时先 close 再 start，
    用于「平台仍显示 open 但传输层已死」的僵尸容器。
    """
    if force_new:
        await close_challenge(sub_project)
        return await start_challenge(sub_project)
    return await ensure_challenge(sub_project, hard_restart=False)


async def ensure_challenge(sub_project: dict, *, hard_restart: bool = False) -> dict | None:
    """续跑：优先复用仍开启的容器；没有则起新容器但由调用方决定是否清图。

    hard_restart=True：强制走 start（新容器）。
    """
    if not hard_restart:
        reused = await reuse_open_container(sub_project)
        if reused:
            return reused
    return await start_challenge(sub_project)


def _hint_text(res: dict | None) -> str:
    if not isinstance(res, dict):
        return ""
    for k in ("hint", "tip", "content", "text"):
        v = res.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
        if isinstance(v, list):
            joined = "\n".join(str(x).strip() for x in v if str(x).strip())
            if joined:
                return joined
    data = res.get("data")
    if isinstance(data, dict):
        return _hint_text(data)
    if isinstance(data, str) and data.strip():
        return data.strip()
    return ""


_HINT_LOCKS: dict[str, asyncio.Lock] = {}


def _hint_lock(pid: str) -> asyncio.Lock:
    lock = _HINT_LOCKS.get(pid)
    if lock is None:
        lock = asyncio.Lock()
        _HINT_LOCKS[pid] = lock
    return lock


async def fetch_hint(sub_project: dict) -> dict:
    """拉取评测平台提示（项目级串行 + 取前重读配置 + 重复查看上限）。

    P55：hideonbush 实测同一题被反复查看提示（镜中人 9 次、蜜罐迷宫 7 次、
    细管 8 次，且同一秒 5 次并发）——并发 worker 各自读到"未取过"就一起请求平台。
    这里用项目级 asyncio 锁串行化，并在锁内从库里重读最新配置。
    """
    pid = str(sub_project.get("id") or "")
    if not pid:
        return await _fetch_hint_inner(sub_project)
    async with _hint_lock(pid):
        fresh = None
        try:
            from .projects import get_project
            fresh = await get_project(pid)
        except Exception:
            fresh = None
        if isinstance(fresh, dict) and fresh.get("id"):
            sub_project = fresh
        return await _fetch_hint_inner(sub_project)


async def _fetch_hint_inner(sub_project: dict) -> dict:
    """真正取提示：缓存命中返回缓存；同一提示最多返回 2 次，之后拒绝。"""
    cfg = sub_project.get("config") if isinstance(sub_project.get("config"), dict) else {}
    bm_cfg = cfg.get("benchmark") if isinstance(cfg.get("benchmark"), dict) else {}
    cached = str(bm_cfg.get("hint") or "").strip()
    if bm_cfg.get("hint_fetched") and cached:
        try:
            views = int(bm_cfg.get("hint_views") or 1)
        except (TypeError, ValueError):
            views = 1
        if views >= 2:
            return {
                "hint": None,
                "error": "hint_repeat",
                "message": ("本题提示已经给过（已扣分），不再重复返回。"
                            "把提示内容写进 BRIEF/COVERAGE，按它换方向执行。"),
            }
        bm_cfg["hint_views"] = views + 1
        pid = sub_project.get("id")
        if pid:
            try:
                from .projects import update_config
                await update_config(pid, cfg)
            except Exception:
                pass
        return {
            "hint": cached,
            "cached": True,
            "cost": 0,
            "unique_code": bm_cfg.get("unique_code"),
        }
    client, uc = await _client_for_sub(sub_project)
    if not uc:
        local = str(cfg.get("hint") or cfg.get("tip") or "").strip()
        if local:
            return {"hint": local, "cached": True, "local": True}
        return {
            "hint": None,
            "error": "no_unique_code",
            "message": "本题未绑定评测 unique_code，没有平台提示接口。",
        }
    scope = str(sub_project.get("parent_id") or sub_project.get("id") or "")
    try:
        res = await client.hint(uc)
    except BenchmarkError as e:
        # P74：同 submit —— 提示接口的 invalid_state 在平台上表示"已通关"，不是任务结束。
        if is_environment_closed_error(e):
            try:
                from .events import emit as _emit_ev

                note_ended_signal(scope)
                await _emit_ev(str(sub_project.get("id") or scope), "log", {
                    "level": "warn",
                    "message": f"取提示撞到平台状态错误（{e.code}），本次放弃提示，不收场。",
                })
            except Exception:
                pass
        return {"hint": None, "error": e.code, "message": e.message}
    note_platform_alive(scope)
    if not isinstance(res, dict):
        res = {}
    hint = _hint_text(res)
    if not hint:
        return {
            "hint": None,
            "error": "empty_hint",
            "message": res.get("message") or "平台未返回提示正文。",
        }
    if not isinstance(sub_project.get("config"), dict):
        sub_project["config"] = {}
        cfg = sub_project["config"]
    bm_cfg = cfg.setdefault("benchmark", {})
    if not isinstance(bm_cfg, dict):
        bm_cfg = {}
        cfg["benchmark"] = bm_cfg
    bm_cfg["hint"] = hint
    bm_cfg["hint_fetched"] = True
    bm_cfg["hint_views"] = 1
    cfg["hint"] = hint
    from .hint_policy import build_hint_state, evidence_baseline

    cost = next((res.get(key) for key in ("cost", "penalty", "score_cost", "deduct")
                 if res.get(key) is not None), 0)
    # 兼容已有缓存：只有首次成功（或旧项目尚无状态）才初始化，缓存查看不重置转化测量。
    if not isinstance(cfg.get("hint_state"), dict) or not cfg["hint_state"].get("hint_hash"):
        cfg["hint_state"] = build_hint_state(
            hint, cost=cost, baseline=evidence_baseline(sub_project),
        )
    pid = sub_project.get("id")
    if pid:
        from .projects import update_config
        await update_config(pid, cfg)
    out = {"hint": hint, "cached": False, "cost": cost, "unique_code": uc}
    for key in ("cost", "penalty", "score_cost", "deduct"):
        if res.get(key) is not None:
            out[key] = res[key]
    return out


async def submit_flag(sub_project: dict, flag: str) -> dict:
    """提交 flag，返回平台结果或结构化错误（duplicate 视为已得分）。"""
    client, uc = await _client_for_sub(sub_project)
    if not uc:
        return {"correct": None, "error": "no_unique_code"}
    scope = str(sub_project.get("parent_id") or sub_project.get("id") or "")
    try:
        res = await client.submit(uc, flag)
    except BenchmarkError as e:
        # P74：**提交失败绝不改环境状态**。旧代码在这里 mark_environment_closed() +
        # stop_sibling_runs()，于是任何一次 409（平台把 invalid_state 当通用状态冲突：
        # 已通关、已关闭、槽位满都可能是它）就把整场收掉——rui-ctf-agent 实测过一次
        # 8 小时任务因此在 68 分钟收官。现在只记一个"像任务结束"的信号，由读题单判定。
        if is_environment_closed_error(e):
            try:
                from .events import emit as _emit_ev

                _hit = note_ended_signal(scope)
                await _emit_ev(str(sub_project.get("id") or scope), "log", {
                    "level": "warn",
                    "message": (
                        f"提交旗撞到平台状态错误（{e.code}），这面旗先留着稍后重交；"
                        + ("已连续两次，疑似任务真的结束。" if _hit else "一次不算结束，暂不收场。")
                    ),
                })
            except Exception:
                pass
        return {"correct": False, "error": e.code, "message": e.message,
                "duplicate": e.code == "duplicate"}
    note_platform_alive(scope)
    # P87（借 rui flag_index_note）：平台判对时会告诉这是**第几面**旗
    # （matched_flag_index）。记下来，任务书里就能写"已得哪几面、还缺哪几面"——
    # 多旗题常常一面在低权限处、一面要提权之后，知道缺哪面才知道往哪层找。
    cache = {
        key: res[key]
        for key in ("cumulative_score", "correct_flag_count", "total_flag_count", "is_completed")
        if res.get(key) is not None
    }
    # P87-1：matched_flag_index **累加**——平台每次只回"这一面"的序号，
    # 不累加的话"已得 / 还缺"永远只剩最后一面（实测 b-02 第二面后只剩 1）。
    if res.get("matched_flag_index") is not None:
        new_idx = {int(x) for x in str(res.get("matched_flag_index")).replace("，", ",").split(",")
                   if str(x).strip().lstrip("-").isdigit()}
        if new_idx:
            from .projects import update_config

            cfg = sub_project.get("config") or {}
            bm = cfg.setdefault("benchmark", {})
            prev = {int(x) for x in str(bm.get("matched_flag_index") or "").replace("，", ",").split(",")
                    if str(x).strip().lstrip("-").isdigit()}
            cache["matched_flag_index"] = ",".join(str(i) for i in sorted(prev | new_idx))
            cfg["benchmark"] = bm
            bm.update(cache)
            await update_config(sub_project["id"], cfg)
            cache = {k: v for k, v in cache.items() if k != "matched_flag_index"}
    if cache:
        from .projects import update_config
        cfg = sub_project.get("config") or {}
        cfg.setdefault("benchmark", {}).update(cache)
        await update_config(sub_project["id"], cfg)
    progress = _local_submission_progress(sub_project)
    correct_count = _progress_count(progress.get("correct_flag_count"))
    total_count = _progress_count(progress.get("total_flag_count"))
    flags_complete = bool(
        total_count is not None and total_count > 0
        and correct_count is not None and correct_count >= total_count
    )
    if progress.get("is_completed") or flags_complete:
        request_autopilot_wake(sub_project.get("parent_id"))
    return res


def known_flag_count(cfg: dict | None) -> int | None:
    """配置里显式且有效的总旗数；缺省/0/非法一律 None，绝不用 1 兜底。

    `flag_count` 的默认 1 只是历史占位值，不能当作"本题只有一面旗"的证据。
    """
    if not isinstance(cfg, dict):
        return None
    value = cfg.get("flag_count")
    if value is None or isinstance(value, bool):
        return None
    try:
        count = int(value)
    except (TypeError, ValueError):
        return None
    return count if count > 0 else None


def _progress_count(value) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return None


def _progress_bool(value) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        raw = value.strip().lower()
        if raw in ("1", "true", "yes", "completed", "solved"):
            return True
        if raw in ("0", "false", "no", "pending", "unsolved"):
            return False
    return None


def _local_submission_progress(sub_project: dict) -> dict:
    cfg = _loads((sub_project or {}).get("config")) or {}
    if not isinstance(cfg, dict):
        cfg = {}
    bm = cfg.get("benchmark") if isinstance(cfg.get("benchmark"), dict) else {}
    correct = _progress_count(bm.get("correct_flag_count"))
    total = _progress_count(bm.get("total_flag_count"))
    if total is None:
        # 只接受显式有效的 cfg.flag_count；缺失保持 None，不用 1 兜底。
        total = known_flag_count(cfg)
    completed = _progress_bool(bm.get("is_completed"))
    # 查询失败时只复述显式本地完成位，绝不根据一次失败推导完成。
    completed = bool(completed) if completed is not None else False
    return {
        "unique_code": bm.get("unique_code"),
        "correct_flag_count": correct if correct is not None else 0,
        "total_flag_count": total,
        "flag_count": total,
        "is_completed": completed,
        "status": "completed" if completed else ("partial" if (correct or 0) > 0 else "pending"),
    }


def _progress_error(sub_project: dict, error: str, message: str = "") -> dict:
    out = _local_submission_progress(sub_project)
    out.update({"refreshed": False, "error": str(error or "progress_query_failed")})
    if message:
        out["message"] = str(message)[:300]
    return out


async def refresh_submission_progress(sub_project: dict) -> dict:
    """从平台刷新本题真实提交进度；任何查询/解析失败都保留本地状态。"""
    try:
        client, uc = await _client_for_sub(sub_project)
    except Exception as exc:
        return _progress_error(
            sub_project, getattr(exc, "code", "client_error"),
            getattr(exc, "message", None) or str(exc),
        )
    if not uc:
        return _progress_error(sub_project, "no_unique_code", "本题未绑定评测 unique_code。")

    scope = str(sub_project.get("parent_id") or sub_project.get("id") or "")
    try:
        challenge = None
        if hasattr(client, "list_challenges"):
            data = await client.list_challenges()
            if isinstance(data, dict):
                data = data.get("challenges") or data.get("list") or data.get("data") or []
            for item in data or []:
                if isinstance(item, dict) and focus_code_key(item.get("unique_code")) == focus_code_key(uc):
                    challenge = item
                    break
        elif hasattr(client, "question_info"):
            challenge = await client.question_info(uc)
        else:
            return _progress_error(sub_project, "progress_unavailable", "平台客户端不支持进度查询。")
        note_platform_alive(scope)
    except Exception as exc:
        return _progress_error(
            sub_project, getattr(exc, "code", "progress_query_failed"),
            getattr(exc, "message", None) or str(exc),
        )
    if not isinstance(challenge, dict):
        return _progress_error(sub_project, "challenge_not_found", "平台题单中没有本题。")

    correct_raw = challenge.get("correct_flag_count")
    if correct_raw is None:
        correct_raw = challenge.get("current_user_solved")
    total_raw = challenge.get("total_flag_count")
    if total_raw is None:
        total_raw = challenge.get("flag_count")
    if total_raw is None:
        total_raw = challenge.get("total_flag_num")

    pid = str(sub_project.get("id") or "")
    caller_project = sub_project
    # ctx.project 可能是本轮开始前的快照；全量写回前必须合并 DB 最新配置，
    # 否则会把 instance_epoch、hunt、research_state 等后写入字段覆盖掉。
    if pid:
        try:
            from .projects import get_project
            latest = await get_project(pid)
            if isinstance(latest, dict) and latest.get("id"):
                sub_project = latest
        except Exception:
            pass
    cfg = _loads(sub_project.get("config")) or {}
    if not isinstance(cfg, dict):
        cfg = {}
    else:
        cfg = dict(cfg)
    # T13：平台没给总旗数时，只允许用本地显式 cfg.flag_count 补；
    # 缺失保持 None，绝不用 1 兜底（1 只是历史占位值）。
    if total_raw is None:
        total_raw = known_flag_count(cfg)
    correct = _progress_count(correct_raw)
    total = _progress_count(total_raw)
    completed = _progress_bool(challenge.get("is_completed"))
    # has_solved/current_user_solved 只表示“至少解出一面”，不能代替整题完成位。
    # 只有显式 is_completed，或 correct>=total>0 才能认定完成。
    if (correct_raw is not None and correct is None) or (total_raw is not None and total is None):
        return _progress_error(sub_project, "invalid_progress", "平台返回了无效的 flag 计数。")
    if correct is None and total is None and completed is None:
        return _progress_error(sub_project, "invalid_progress", "平台记录不含提交进度。")
    if completed is None:
        completed = bool(correct is not None and total is not None and total > 0 and correct >= total)
    # 平台字段若自相矛盾，以明确的部分进度为准，禁止 1/9 这类情况收工。
    if completed and correct is not None and total is not None and total > 0 and correct < total:
        completed = False

    old_bm = cfg.get("benchmark") if isinstance(cfg.get("benchmark"), dict) else {}
    bm = dict(old_bm)
    if correct is not None:
        bm["correct_flag_count"] = correct
    if total is not None:
        bm["total_flag_count"] = total
    bm["is_completed"] = bool(completed)
    cfg["benchmark"] = bm
    try:
        if pid:
            from .projects import update_config
            await update_config(pid, cfg)
    except Exception as exc:
        return _progress_error(sub_project, "progress_persist_failed", str(exc))
    sub_project["config"] = cfg
    caller_project["config"] = cfg

    local = _local_submission_progress(sub_project)
    local.update({"unique_code": uc, "is_completed": bool(completed), "refreshed": True})
    local["status"] = "completed" if completed else (
        "partial" if int(local.get("correct_flag_count") or 0) > 0 else "pending"
    )
    if completed:
        # 配置已即时提交；直接唤醒补槽，不等 benchmark_autopilot_interval_sec。
        request_autopilot_wake(sub_project.get("parent_id"))
    return local


async def close_challenge(sub_project: dict) -> None:
    """关闭子项目容器；失败短重试，避免静默残留占满平台 3 槽。"""
    cfg = _loads((sub_project or {}).get("config")) or {}
    if not isinstance(cfg, dict):
        cfg = {}
    bm = cfg.get("benchmark") if isinstance(cfg.get("benchmark"), dict) else {}
    container_status = str(bm.get("container_status") or cfg.get("container_status") or "unknown")
    closed_ok = False
    try:
        try:
            client, uc = await _client_for_sub(sub_project)
        except Exception:
            return
        if not uc:
            return
        for i in range(3):
            try:
                res = await client.close(uc)
                container_status = str(
                    res.get("container_status") if isinstance(res, dict) and res.get("container_status")
                    else "stopped"
                )
                closed_ok = True
                return
            except Exception:
                if i + 1 >= 3:
                    return
                await asyncio.sleep(0.6 * (i + 1))
    finally:
        await _emit_challenge_close(sub_project, container_status)
        if closed_ok:
            await _persist_container_closed(sub_project, container_status)
        # T5：关题后清理带本题标记的后台/孙进程，避免平台复用 IP 后串题。
        try:
            pid = str((sub_project or {}).get("id") or "")
            if pid:
                from .process_reaper import kill_challenge_procs
                await asyncio.to_thread(kill_challenge_procs, pid)
        except Exception:
            pass


async def _persist_container_closed(sub_project: dict, container_status: str) -> None:
    """关题成功后把 `benchmark.container_status` 写成平台口径的 `stopped`。

    2026-12-24：此前只发一条 `challenge_close` 审计事件，config 里却一直留着
    `available` —— 于是"已收口"的题在库/复盘表里仍显示容器开着（实测 mock 闭环里
    平台已 close、库里还是 available）。状态要跟着事实走，否则复盘和重开判断都看假象。
    """
    pid = str((sub_project or {}).get("id") or "")
    if not pid:
        return
    # 用库里最新的那一份：关题前这题已经跑了几分钟，手上那份快照很可能过期，
    # 整篇写回去会把期间写下的分数/旗数/观察结果一起抹掉。
    cfg: dict = {}
    try:
        from .projects import get_project
        latest = await get_project(pid)
        fresh = (latest or {}).get("config")
        cfg = dict(fresh) if isinstance(fresh, dict) else {}
    except Exception:
        cfg = {}
    if not cfg:
        raw = (sub_project or {}).get("config")
        cfg = (_loads(raw) or {}) if isinstance(raw, str) else dict(raw or {})
    if not isinstance(cfg, dict):
        return
    bm = cfg.get("benchmark") if isinstance(cfg.get("benchmark"), dict) else {}
    status = str(container_status or "stopped").strip().lower() or "stopped"
    if str(bm.get("container_status") or "").strip().lower() == status:
        return
    bm["container_status"] = status
    cfg["benchmark"] = bm
    try:
        from .projects import update_config
        await update_config(pid, cfg)
        sub_project["config"] = cfg
    except Exception:
        pass


async def _emit_challenge_close(sub_project: dict, container_status: str) -> None:
    """尽力写本地关闭审计；只复制白名单元数据，不复制配置或平台密钥。"""
    pid = str((sub_project or {}).get("id") or "")
    if not pid:
        return
    try:
        cfg = _loads(sub_project.get("config")) or {}
        if not isinstance(cfg, dict):
            cfg = {}
        reason = str(cfg.get("close_reason") or cfg.get("completion_reason") or "").strip()
        if reason and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", reason):
            reason = "closed"
        hunt = cfg.get("hunt") if isinstance(cfg.get("hunt"), dict) else {}
        try:
            pass_n = max(1, int(hunt.get("pass_n") or 1))
        except (TypeError, ValueError):
            pass_n = 1
        try:
            from .app_version import source_fingerprint
            raw_source = source_fingerprint()
            source = {key: raw_source.get(key) for key in ("fingerprint", "version", "git_head", "git_dirty")
                      if raw_source.get(key) is not None}
        except Exception:
            source = {}
        model = str(cfg.get("model") or "").strip()
        provider = str(cfg.get("provider") or "").strip()
        try:
            from .agents.pi_runtime import resolve_pi_route
            provider, model = resolve_pi_route("hunt", model)
        except Exception:
            pass
        status = str(container_status or "unknown")
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", status):
            status = "unknown"
        payload = {
            "close_reason": reason,
            "container_status": status,
            "pass_n": pass_n,
            "environment_blocked": bool(
                cfg.get("environment_blocked") or cfg.get("completion_reason") == "environment_blocked"
            ),
            "source": source,
            "source_fingerprint": source.get("fingerprint", ""),
            "model_route": {"provider": provider, "model": model},
        }
        from .events import emit
        await emit(pid, "challenge_close", payload)
    except Exception:
        pass


async def reconcile_orphan_containers(parent_id: str | None = None, *, timeout: int = 8) -> dict:
    """关闭「本地未在跑」却仍占用平台额度的孤儿容器。

    与 reconcile_open_containers（启动时全关）不同：运行中只关 keep 集合之外的容器，
    避免误杀正在攻击的题。返回 {closed, active_before, keep}。
    """
    from .engine.scheduler import manager

    closed = 0
    active_before = 0
    keep: set[str] = set()
    try:
        if parent_id:
            parents = await db.fetchall("SELECT * FROM projects WHERE id=?", (parent_id,))
        else:
            parents = await db.fetchall("SELECT * FROM projects WHERE kind='benchmark'")
        # 本地正在跑的子题 unique_code 必须保留
        running_subs = await db.fetchall("SELECT * FROM projects WHERE parent_id IS NOT NULL")
        for s in running_subs:
            if manager.is_running(s["id"]):
                uc = ((_loads(s["config"]) or {}).get("benchmark") or {}).get("unique_code")
                if uc:
                    keep.add(str(uc))
    except Exception:
        return {"closed": 0, "active_before": 0, "keep": []}

    for p in parents or []:
        try:
            cfg = _loads(p["config"]) or {}
            platform, base, token = _parent_client_args(cfg)
            if not base or not token:
                continue
            client = _make_client(platform, base, token, timeout=timeout)
            challenges = await client.list_challenges()
            for ch in challenges or []:
                st = ch.get("container_status") or "stopped"
                if st == "stopped":
                    continue
                active_before += 1
                uc = ch.get("unique_code")
                if not uc or str(uc) in keep:
                    continue
                try:
                    await client.close(uc)
                    closed += 1
                except Exception:
                    pass
        except Exception:
            continue
    return {"closed": closed, "active_before": active_before, "keep": sorted(keep)}


async def record_flag(project_id: str, unique_code: str | None, value: str, *,
                      submitted: bool, correct: bool, awarded: float, flag_index) -> str:
    """落库一条旗记录；**失败不抛**，只记 warn 事件。

    2026-12-10 审计复核（R2）：旧实现没有任何 try。写库失败（磁盘满、连接被
    close、database is locked）会直接把异常抛进 `report_flag` 工具，模型看到
    「工具报错」→ 重试提交 → 平台侧收到重复/异常提交。旗是评测的唯一产出，
    落库失败绝不能反过来污染提交行为。
    """
    fid = new_id("fl_")
    try:
        await db.execute(
            """INSERT INTO flags(id, project_id, unique_code, flag_index, value, submitted, correct, awarded, created_at)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            (fid, project_id, unique_code, flag_index, value, int(bool(submitted)),
             int(bool(correct)), float(awarded or 0), now()),
        )
    except Exception as e:
        try:
            from .events import emit as _emit_flag_fail
            await _emit_flag_fail(
                project_id, "log",
                {"level": "warn",
                 "message": (f"旗记录落库失败（已提交结果不受影响，不要重复提交）："
                             f"{type(e).__name__}: {e}")},
            )
        except Exception:
            pass
    return fid


async def flag_already_incorrect(project_id: str, value: str) -> bool:
    """该值是否已经提交过且被判错。禁止换路径把同一干扰项再交一遍。"""
    v = (value or "").strip()
    if not project_id or not v:
        return False
    try:
        row = await db.fetchone(
            "SELECT id FROM flags WHERE project_id=? AND value=? AND submitted=1 AND correct=0 LIMIT 1",
            (project_id, v),
        )
        return bool(row)
    except Exception:
        return False


async def reconcile_open_containers(timeout: int = 8, *, keep_unfinished: bool = False) -> dict:
    """对账平台容器。默认关掉非 stopped 的题，回收「同时最多 3 道」额度。

    keep_unfinished=True：保留本地尚未通关子题的容器，便于后端重启后点「继续」而不是重新开题。
    已通关 / 本地没有对应子项目的容器仍关闭。
    """
    closed = 0
    keep: set[str] = set()
    if keep_unfinished:
        try:
            subs = await db.fetchall("SELECT * FROM projects WHERE parent_id IS NOT NULL")
            done = await _completed_sub_ids(list(subs or []))
            for s in subs or []:
                if s["id"] in done:
                    continue
                uc = ((_loads(s["config"]) or {}).get("benchmark") or {}).get("unique_code")
                if uc:
                    keep.add(str(uc))
        except Exception:
            keep = set()
    try:
        parents = await db.fetchall("SELECT * FROM projects WHERE kind='benchmark'")
    except Exception:
        return {"closed": 0, "kept": sorted(keep)}

    for p in parents:
        try:
            cfg = _loads(p["config"]) or {}
            platform, base, token = _parent_client_args(cfg)
            if not base or not token:
                continue
            client = _make_client(platform, base, token, timeout=timeout)
            challenges = await client.list_challenges()
            for ch in challenges or []:
                if (ch.get("container_status") or "stopped") == "stopped":
                    continue
                uc = ch.get("unique_code")
                if uc and str(uc) in keep:
                    continue
                try:
                    await client.close(uc)
                    closed += 1
                except Exception:
                    pass
        except Exception:
            continue
    return {"closed": closed, "kept": sorted(keep)}


async def _completed_sub_ids(subs: list[dict]) -> set[str]:
    """已通关子项目集合：flag 数齐即收工（平台总分差不是漏旗）。"""
    from .objective import ctf_full_score
    done: set[str] = set()
    for s in subs:
        cfg = _loads(s["config"]) or {}
        if not isinstance(cfg, dict) or cfg.get("no_attachments"):
            # 缺素材是终止失败，不允许零/陈旧的计分字段把它包装成 completed。
            continue
        rows = await db.fetchall(
            "SELECT flag_index, awarded FROM flags WHERE project_id=? AND correct=1", (s["id"],)
        )
        idxs = {r["flag_index"] for r in rows if r["flag_index"] is not None}
        local_got = len(idxs) if idxs else len(rows)
        local_score = sum(float(r.get("awarded") or 0) for r in rows)
        bm = cfg.get("benchmark") or {}
        got = int(bm["correct_flag_count"]) if bm.get("correct_flag_count") is not None else local_got
        score = float(bm["cumulative_score"]) if bm.get("cumulative_score") is not None else local_score
        # T13b：评测题的总旗数未知时，调度层不能按默认 1 判 completed。
        # 平台显式 total 优先；否则只接受本地显式有效 flag_count。本地非评测题不变。
        is_eval = bool(bm.get("unique_code") or bm.get("base_url"))
        known_total = _progress_count(bm.get("total_flag_count"))
        if known_total is None:
            known_total = known_flag_count(cfg)
        if is_eval and known_total is None:
            continue
        if ctf_full_score(
            flags_correct=got,
            flag_count=known_total if is_eval else cfg.get("flag_count"),
            flags_score=score,
            total_score=cfg.get("total_score"),
        ):
            done.add(s["id"])
    return done


async def _flag_progress_map(subs: list[dict]) -> dict[str, int]:
    """子项目 → 已正确 flag 数（按 flag_index 去重；无 index 时按行数）。"""
    out: dict[str, int] = {}
    for s in subs:
        rows = await db.fetchall(
            "SELECT flag_index FROM flags WHERE project_id=? AND correct=1", (s["id"],)
        )
        idxs = {r["flag_index"] for r in rows if r["flag_index"] is not None}
        out[s["id"]] = len(idxs) if idxs else len(rows)
    return out


def include_in_autopilot(
    *,
    attempts: int,
    correct_flags: int,
    resume: bool = False,
    second_pass: bool = True,
    any_fresh: bool = False,
    easy_fresh: bool = False,
    nonhard_fresh: bool = False,
    hard: bool = False,
    easy: bool = False,
    fresh_remaining: bool | None = None,
    reserved: bool = False,
) -> bool:
    """空槽要不要拉这道闲置题。按题号覆盖，不按易/难跳过。

    未开过的始终可入选。未开完前不拉已尝试的回头题（含已有分但闲着的）。
    全部 unique_code 都开过一轮后，再回头啃 0 flag / 续啃。
    """
    del easy_fresh, nonhard_fresh, hard, easy
    if fresh_remaining is not None and not any_fresh:
        any_fresh = bool(fresh_remaining)
    att = int(attempts or 0)
    if att <= 0:
        return True
    # 覆盖期"回捞名额"（2026-12-24）：默认 1 个，且只给 0 旗的题。
    # 没有它，只要还有一道没开过的题，已尝试过的题就一律不进候选 —— 上一轮 8 道 0 旗的题
    # 就是这样只跑了一遍。名额少是故意的：多了等于偷改并发与跨池配比。
    if reserved and int(correct_flags or 0) <= 0:
        return True
    if any_fresh:
        return False
    if int(correct_flags or 0) > 0 or resume:
        return True
    return bool(second_pass)


def schedule_fill_ids(
    pool: list[dict],
    *,
    started: set[str],
    running: set[str],
    attempts: dict[str, int],
    progress: dict[str, int],
    any_fresh: bool,
    real_attempts: dict[str, int] | None = None,
    scores: dict[str, int] | None = None,
    difficulty_first: bool = False,
    scored: bool | None = None,
    reserve_ids: set[str] | list[str] | None = None,
    slots_free: int | None = None,
) -> list[str]:
    """空槽填充顺序：覆盖期只开未真正跑过的题号；覆盖完先续啃再 0 flag 回头。

    `reserve_ids`（2026-12-24，"回捞名额"的第二半）：这些题是"0 旗、已经跑过"的，
    覆盖期本来会被这里**再过滤一次**（`never`/`fresh` 都要求 attempts<=0），于是
    `include_in_autopilot` 放进候选也白搭。位置按 `slots_free` 决定：

    - `slots_free >= 2`：每个回捞名额排在第 1 个覆盖题**之后**（`[f1, reserved, f2, ...]`）——
      这就是"每遍至少给 0 旗题留 1 个槽"，但**绝不牺牲最后一个空槽**（覆盖永远先拿到一个）；
    - `slots_free <= 1`（含未知）：接在覆盖队列**最后** —— 只有一个槽时那个槽必须给没跑过的题。

    这个分档是量出来的：一开始一律接在最后，结果 2 槽 + 多道新题时回捞**永远排不上**
    （A/B 实测 `回捞` 出现 0 次），等于名额白设。并发上限、跨池配比、桶结构仍然没动。

    real_attempts 缺省时等同 attempts。短会话应传入更小的 real_attempts，
    这样从未真正跑过的 0 分题在覆盖期仍算 fresh，覆盖完排在已尝试的 0 分题前面。
    """
    skip = set(started) | set(running)
    items = [s for s in pool if s.get("id") and s["id"] not in skip]
    att = real_attempts if real_attempts is not None else attempts

    def seq(s: dict) -> tuple:
        return (int(s.get("focus_rank") or 10_000), unique_code_seq(str(s.get("unique_code") or "")))

    def _difficulty_rank(s: dict) -> int:
        """难度档位：easy=0 < medium=1 < hard=2（未知排最后，别占前面的槽）。

        2026-12-12 审计 §11：8 小时任务的总旗数取决于"先啃简单题"。
        hard 题在有限的遍次预算里大概率打不完，先占槽就等于白占。
        """
        raw = str((s.get("config") or {}).get("difficulty") or "").strip().lower()
        return {"easy": 0, "medium": 1, "hard": 2}.get(raw, 3)

    def _difficulty_key(s: dict) -> tuple:
        """先易后难；同档内仍按原 seq（focus_rank / 题号）。"""
        if not difficulty_first:
            return seq(s)
        return (_difficulty_rank(s),) + seq(s)

    def _flag_count(s: dict) -> int:
        try:
            return max(0, int((s.get("config") or {}).get("flag_count") or 0))
        except (TypeError, ValueError):
            return 0

    def _score(s: dict) -> int:
        if scores and s["id"] in scores:
            try:
                return int(scores.get(s["id"]) or 0)
            except (TypeError, ValueError):
                return 0
        try:
            return int(s.get("total_score") or 0)
        except (TypeError, ValueError):
            return 0

    # 准入打分（2026-12-24，Muteki 拆解）：桶**结构**不变（覆盖期仍只开没跑过的），
    # 只在桶内换成"分数"排序。关掉时逐字节等于旧行为。
    if scored is None:
        try:
            from .config import settings as _settings

            scored = bool(getattr(_settings, "admission_scored", False))
        except Exception:
            scored = False

    def _admit(s: dict) -> float:
        from .engine.admission import score as _score_admit

        value, _why = _score_admit(
            s,
            progress=int(progress.get(s["id"], 0) or 0),
            attempts=int(att.get(s["id"], 0) or 0),
            difficulty_first=bool(difficulty_first),
        )
        return value

    def _bucket_key(s: dict) -> tuple:
        if not scored:
            return _difficulty_key(s)
        return (-_admit(s),) + _difficulty_key(s)

    def _no_progress(s: dict) -> bool:
        """覆盖桶的准入条件：没有已交的旗。

        2026-12-24：原来只看 attempts，于是"有进展但 attempts 没采到"的题会被当成
        没跑过 —— 打分一开它就会挤到真正没跑过的题前面。有进展的题一律归 continues，
        这是数据自洽性问题，与打分开不开无关。
        """
        return int(progress.get(s["id"], 0) or 0) <= 0

    def _zeros_key(s: dict) -> tuple:
        first = 0 if int(att.get(s["id"], 0) or 0) <= 0 else 1
        if scored:
            # 分数里已经含难度/多旗/干跑，不再另外排 —— 否则多旗又会盖过"接近拿下"。
            return (first, -_admit(s)) + _difficulty_key(s)
        return (
            first,
            # P87-2（借 rui rank_key）：同档内多旗题优先——一面旗顶一道小题，
            # 但只有 max_multiflag_concurrent 这一道闸，所以先排进来不会挤爆并发。
            -_flag_count(s),
            -_score(s),
            _difficulty_key(s),
        )

    _reserve = set(reserve_ids or ())

    def _tail(base: list[dict]) -> list[str]:
        """覆盖队列之后，把回捞的题接在后面（只在还有空槽时才会被真正启动）。"""
        if not _reserve:
            return [s["id"] for s in base]
        have = {s["id"] for s in base}
        extra = [s for s in items
                 if s["id"] in _reserve and s["id"] not in have
                 and int(progress.get(s["id"], 0) or 0) <= 0]
        if not extra:
            return [s["id"] for s in base]
        extra.sort(key=_zeros_key)
        head = [s["id"] for s in base]
        if slots_free is not None and int(slots_free) >= 2 and head:
            # 空槽够用：第一个留给覆盖，第二个起给回捞；剩余覆盖题仍在后面，不会被饿死
            return head[:1] + [s["id"] for s in extra] + head[1:]
        return head + [s["id"] for s in extra]

    if any_fresh:
        # 从未 launch 的题优先占槽：短会话幽灵（attempts>0 但 real==0）不得挤掉未开过的题。
        never = [s for s in items if int(attempts.get(s["id"], 0) or 0) <= 0 and _no_progress(s)]
        if never:
            never.sort(key=_bucket_key)
            return _tail(never)
        fresh = [s for s in items if int(att.get(s["id"], 0) or 0) <= 0 and _no_progress(s)]
        fresh.sort(key=_bucket_key)
        return _tail(fresh)
    continues = [s for s in items if int(progress.get(s["id"], 0) or 0) > 0]
    zeros = [s for s in items if int(progress.get(s["id"], 0) or 0) <= 0]
    continues.sort(key=_bucket_key)

    zeros.sort(key=_zeros_key)
    return [s["id"] for s in continues + zeros]


def leftover_fill_ids(
    pool: list[dict],
    *,
    started: set[str],
    running: set[str],
    progress: dict[str, int],
    easy_ids: set[str] | None = None,
    deprio_ids: set[str] | None = None,
    attempts: dict[str, int] | None = None,
    any_fresh: bool = False,
    real_attempts: dict[str, int] | None = None,
    scores: dict[str, int] | None = None,
) -> list[str]:
    """兼容旧测试名：转调按题号顺序的填充。"""
    del easy_ids, deprio_ids
    att = attempts or {}
    if not att:
        att = {s["id"]: 0 for s in pool if s.get("id")}
    return schedule_fill_ids(
        pool, started=started, running=running,
        attempts=att, progress=progress, any_fresh=any_fresh,
        real_attempts=real_attempts, scores=scores,
    )


def count_remaining_fresh(
    items: list[dict],
    *,
    completed: set[str],
    busy: set[str],
    real_attempts: dict[str, int],
) -> int:
    """还没真正跑过（real attempt=0）且当前没占槽的题数。短会话幽灵也算 fresh。"""
    n = 0
    done = set(completed or ())
    live = set(busy or ())
    for s in items or []:
        sid = s.get("id")
        if not sid or sid in done or sid in live:
            continue
        if int((real_attempts or {}).get(sid, 0) or 0) <= 0:
            n += 1
    return n


def open_autopilot_slots(limit: int, occupying_ids: set[str] | list[str]) -> int:
    """评测并发空位数。dying / 刚让槽的 id 不要算进 occupying。"""
    return max(0, int(limit) - len(set(occupying_ids)))


def hunt_idle_sec(cfg: dict | None) -> float:
    """猎程图闲置秒数。无 hunt 时钟视为已停住，允许让槽。"""
    raw = (cfg or {}).get("hunt") if isinstance(cfg, dict) else None
    if not isinstance(raw, dict) or not raw:
        return 1e9
    try:
        return max(0.0, float(raw.get("idle_sec") or 0))
    except (TypeError, ValueError):
        return 1e9


def leftover_round_dwell_sec(*, leftover_waiting: int, default_sec: int) -> int:
    """覆盖完后：排队续啃题 > 0 时每道本轮最多 default（第二遍默认 40 分钟）再让槽；
    续啃题能塞进并发槽时 dwell=0，打到 flag 数齐或该遍累计硬上限。"""
    if int(leftover_waiting or 0) <= 0:
        return 0
    return max(0, int(default_sec or 0))


def pick_dwell_yield(
    running: list[dict],
    *,
    progress: dict[str, int],
    elapsed_sec: dict[str, float],
    waiting: int,
    dwell_sec: int,
    dwell_for: dict[str, int] | None = None,
    idle_sec: dict[str, float] | None = None,
    grow_grace_sec: int = 0,
    yield_partial: bool = False,
    hard_cap_sec: int = 0,
) -> list[str]:
    """本轮已啃满 dwell 且后面还有要做的题时，只让 1 个槽。

    默认已有正确 flag 不让（第二遍独占到 flag 数齐）。覆盖期 / 续啃轮转把
    yield_partial=True：部分 flag 也最多占满 hard_cap，避免为扣分后的「满分」卡死。
    一次只切一道。grow_grace：图还在长则未到 hard_cap 前不切。
    hard_cap>0 且本轮已满此时长：即使图在长、即使有部分 flag，也让槽。
    """
    if waiting <= 0:
        return []
    grace = max(0, int(grow_grace_sec or 0))
    cap = max(0, int(hard_cap_sec or 0))
    victims: list[dict] = []
    for s in running:
        sid = s["id"]
        got = int(progress.get(sid, 0) or 0)
        elapsed = float(elapsed_sec.get(sid, 0) or 0)
        hit_cap = cap > 0 and elapsed >= cap
        if got > 0 and not (yield_partial or hit_cap):
            continue
        need = int((dwell_for or {}).get(sid, dwell_sec) or dwell_sec)
        if not hit_cap:
            if need <= 0:
                continue
            if elapsed < need:
                continue
            if grace > 0:
                idle = float((idle_sec or {}).get(sid, 1e9) or 1e9)
                if idle < grace:
                    continue
        victims.append(s)
    if not victims:
        return []
    victims.sort(key=lambda s: -float(elapsed_sec.get(s["id"], 0) or 0))
    return [victims[0]["id"]]


def pick_yield_for_easies(
    running: list[dict],
    progress: dict[str, int],
    easy_ids: set[str],
    idle_easies: int,
) -> list[str]:
    """已废弃：易题插队会把后面的 f 组一直挤掉。保留符号以免旧测试导入失败。"""
    del running, progress, easy_ids, idle_easies
    return []


def is_worthy_rotate_waiter(*, attempts: int, correct_flags: int, easy: bool) -> bool:
    """超时让槽的排队对象：从未开过、已有分续啃、易题。同类 0 flag 难题不算。"""
    if int(correct_flags or 0) > 0:
        return True
    if int(attempts or 0) <= 0:
        return True
    return bool(easy)


def pick_lab_src_rotate(
    running: list[dict],
    elapsed_sec: dict[str, float],
    idle_waiting: int,
    rotate_sec: int,
) -> list[str]:
    """实验室 SRC 胶水：墙钟到点就让槽，无视 flag/易题（SRC 不夺旗）。

    不改 CTF 的 pick_zero_flag_rotate。idle_waiting 只计尚未真正开跑的子题。
    """
    if rotate_sec <= 0 or idle_waiting <= 0:
        return []
    victims: list[dict] = []
    for s in running:
        if float(elapsed_sec.get(s["id"], 0) or 0) < rotate_sec:
            continue
        victims.append(s)
    victims.sort(key=lambda s: -float(elapsed_sec.get(s["id"], 0) or 0))
    return [s["id"] for s in victims[:idle_waiting]]


def pick_zero_flag_rotate(
    running: list[dict],
    progress: dict[str, int],
    elapsed_sec: dict[str, float],
    idle_waiting: int,
    rotate_sec: int,
) -> list[str]:
    """0 flag 超时且有更值得占槽的排队题 → 停最老的若干道。

    idle_waiting 只应计入从未开过 / 已有分 / 易题，不要把剩余 0 flag 难题算进去。
    已有正确 flag 的续啃永不轮换。rotate_sec<=0 关闭。
    最多停 idle_waiting 道，避免把槽腾空却填不满。
    """
    if rotate_sec <= 0 or idle_waiting <= 0:
        return []
    victims: list[dict] = []
    for s in running:
        sid = s["id"]
        if int(progress.get(sid, 0) or 0) > 0:
            continue
        if float(elapsed_sec.get(sid, 0) or 0) < rotate_sec:
            continue
        victims.append(s)
    victims.sort(key=lambda s: -float(elapsed_sec.get(s["id"], 0) or 0))
    return [s["id"] for s in victims[:idle_waiting]]


async def _running_elapsed_sec(project_ids: list[str]) -> dict[str, float]:
    """当前 running run 已持续的秒数（按 MAX(started_at)）。缺 run 行视为 0。"""
    if not project_ids:
        return {}
    now_ts = now()
    q = ",".join("?" * len(project_ids))
    rows = await db.fetchall(
        f"SELECT project_id, MAX(started_at) AS t FROM runs "
        f"WHERE status='running' AND project_id IN ({q}) GROUP BY project_id",
        tuple(project_ids),
    )
    out: dict[str, float] = {}
    for r in rows:
        t = r.get("t")
        if t is None:
            continue
        out[str(r["project_id"])] = max(0.0, now_ts - float(t))
    return out


async def platform_self_check(parent: dict) -> dict:
    """接入自检：list / info / submit 三条路径与鉴权（不启动场景、不占额度）。

    新平台接入最容易错的是提交路径（我们踩过：/submit_flag vs /question/submit_flag），
    一错就是所有已解出的旗全丢，所以启动时用必错值打一次，只要业务码正常即可判定通路 OK。
    """
    platform, base, token = _parent_client_args((parent or {}).get("config") or {})
    client = _make_client(platform, base, token)
    out: dict = {"platform": platform, "ok": False}
    try:
        chs = await client.list_challenges()
        out["list"] = len(chs or [])
        if not chs:
            out["error"] = "题目列表为空"
            return out
        # 优先用附件题做提交探针（不占场景额度、不要求先 start）
        probe = next((c for c in chs if c.get("has_scene") is False), chs[0])
        uc = str(probe.get("unique_code") or "")
        out["first"] = uc
        out["probe_no_scene"] = probe.get("has_scene") is False
        try:
            info = await client.question_info(uc) if hasattr(client, "question_info") else {}
            out["info_ok"] = bool(info)
        except Exception as e:
            out["info_error"] = str(e)[:140]
        try:
            res = await client.submit(uc, "ctf-agent-selftest-not-a-flag")
            out["submit_ok"] = True
            out["submit_res"] = {k: res.get(k) for k in ("correct", "duplicate", "error") if k in res}
        except Exception as e:
            msg = str(e)
            # AD-161004 = 题目未开始：说明提交路径/鉴权都对，只是缺前置状态
            if "AD-161004" in msg:
                out["submit_ok"] = True
                out["submit_note"] = "路径正确（题目未开始，业务码 AD-161004）"
            else:
                out["submit_error"] = msg[:200]
        out["ok"] = bool(out.get("submit_ok")) and bool(out.get("info_ok"))
    except Exception as e:
        out["error"] = str(e)[:200]
    return out


_AUTOPILOT_WAKE_TASKS: dict[str, asyncio.Task] = {}
_AUTOPILOT_WAKE_RUNNING: set[str] = set()
_AUTOPILOT_WAKE_AGAIN: set[str] = set()


async def _run_autopilot_wake(parent_id: str) -> None:
    """执行即时填槽；执行期间又有完成事件时再补一轮，不丢失唤醒。"""
    while True:
        _AUTOPILOT_WAKE_RUNNING.add(parent_id)
        _AUTOPILOT_WAKE_AGAIN.discard(parent_id)
        try:
            await autopilot_tick(parent_id)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # 与 15 秒兜底轮询一样，单次填槽失败不能打断事件循环。
            print(f"[autopilot] immediate wake {parent_id}: {exc}")
        finally:
            _AUTOPILOT_WAKE_RUNNING.discard(parent_id)
        if parent_id not in _AUTOPILOT_WAKE_AGAIN:
            return


def request_autopilot_wake(parent_id: str | None) -> asyncio.Task | None:
    """子题完成/flag 齐时立即请求 autopilot 补槽，并合并同父项目并发请求。

    15 秒轮询仍作为兜底保留；本函数直接复用 ``asyncio.create_task``，不把
    完成事件的补槽延迟到下一次轮询。无运行中事件循环时不创建后台任务。
    """
    pid = str(parent_id or "").strip()
    if not pid:
        return None
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return None
    current = _AUTOPILOT_WAKE_TASKS.get(pid)
    if current is not None and not current.done():
        # tick 尚未开始时任其读取最新 DB 即可；已经在跑则明确要求再补一轮。
        if pid in _AUTOPILOT_WAKE_RUNNING:
            _AUTOPILOT_WAKE_AGAIN.add(pid)
        return current
    task = asyncio.create_task(_run_autopilot_wake(pid))
    _AUTOPILOT_WAKE_TASKS[pid] = task

    def _cleanup(done: asyncio.Task) -> None:
        if _AUTOPILOT_WAKE_TASKS.get(pid) is done:
            _AUTOPILOT_WAKE_TASKS.pop(pid, None)
            _AUTOPILOT_WAKE_RUNNING.discard(pid)
            _AUTOPILOT_WAKE_AGAIN.discard(pid)

    task.add_done_callback(_cleanup)
    return task


async def autopilot_tick(parent_id: str) -> dict:
    """把评测并发槽填满：按题号顺序做，每题至少开一轮，不按易/难跳过。

    在线场景与附件题分槽：默认各最多 3 道真正在跑（附件不占用场景额度）。
    ``benchmark_total_slots`` 不再限制附件题；Pi 进程上限仍由运行时独立控制。
    「全部启动」只填空槽，不一次塞几十道进排队。人工/批量点选启动的题可以排队等槽，
    自动续跑不得把排队句柄 stop 掉（否则 UI 几秒后从「排队中」变回「未完成」）。
    空槽优先给一道从未开过的题。覆盖期每题第一遍累计最多约 20 分钟（不因排队压缩），
    到点让槽——含已有部分正确 flag，不按平台满分占槽。全部开过一轮后回头续啃
    （hard_restart=False，猎程/攻击图接着上次），不重开推理。续啃队列仍多于空槽
    时按当前遍累计墙钟轮转（第二遍默认 40 分钟）；第二遍耗尽自动进入一次
    第三遍（默认 60 分钟），不需要 targeted retry；第三遍后绝不自动第四遍。
    """
    # 防御：容器重启/外部脚本偶发把连接关掉时，tick 自己探活重连，别让填槽停摆
    try:
        if await db.ensure_alive():
            print("[autopilot] 数据库连接已重建")
    except Exception as e:
        print(f"[autopilot] db 重连失败: {e}")
    from .engine.scheduler import manager
    from .engine.hunt_clock import (
        autopilot_env_gate_action,
        note_autopilot_watchdog,
        parent_keep_alive_status,
    )
    from .project_status import resolve_pass_state
    from .projects import get_project, update_status

    parent = await get_project(parent_id)
    if not parent or parent.get("kind") != "benchmark":
        return {"running": 0, "started": 0, "remaining": 0}
    marked_closed = bool((parent.get("config") or {}).get("env_closed"))
    if marked_closed:
        try:
            probe = await probe_environment(parent)
        except Exception:
            probe = "unreachable"
        gate = autopilot_env_gate_action(marked_closed=True, probe=probe)
        if gate == "drain":
            stopped = await stop_parent_child_runs(parent_id)
            return {"running": 0, "started": 0, "remaining": 0, "skipped": "env_closed", "stopped": stopped, "probe": probe}
        if gate == "resume":
            try:
                await clear_environment_closed(parent_id)
            except Exception:
                pass
            parent = await get_project(parent_id) or parent
            print("[autopilot] 平台仍活，已清 env_closed 并恢复填槽")
    if (parent.get("config") or {}).get("autopilot") is False:
        return {"running": 0, "started": 0, "remaining": 0, "skipped": "autopilot_off"}

    # 每轮先清孤儿容器，避免平台 3 槽被已结束题占满 → UI 只剩 1~2 个真在跑
    try:
        orphans = await reconcile_orphan_containers(parent_id)
    except Exception:
        orphans = {"closed": 0}

    # 2026-12-12 审计 §6.1：因平台资源失败被冻结的题重新放回队列。
    # 这类题是"白送的分数"（只是这一次没分配到资源，不是不可解）。
    try:
        await sweep_resource_blocked(parent_id)
    except Exception:
        pass

    imported: dict = {}
    subs = await db.fetchall("SELECT * FROM projects WHERE parent_id=?", (parent_id,))
    if not subs:
        try:
            imported = await import_challenges(parent_id)
            print(
                f"[autopilot] 拉题 total={imported.get('total', 0)} "
                f"created={imported.get('created', 0)}"
            )
        except Exception as e:
            return {
                "running": 0, "started": 0, "remaining": 0,
                "skipped": "import_failed", "error": str(e)[:240],
            }
        subs = await db.fetchall("SELECT * FROM projects WHERE parent_id=?", (parent_id,))
        if not subs:
            return {
                "running": 0, "started": 0, "remaining": 0,
                "skipped": "no_challenges_pending" if imported.get("empty_pending") else "no_challenges",
                "empty_pending": bool(imported.get("empty_pending")),
                "empty_confirmed": bool(imported.get("empty_confirmed")),
                "empty_streak": int(imported.get("empty_streak") or 0),
            }
    else:
        # Real benchmark parents always have a benchmark mapping (base_url may
        # come from global settings).  Bare test doubles retain the on-demand path.
        sync_configured = bool(_bm_cfg(parent))
        if sync_configured:
            try:
                imported = await import_challenges(parent_id)
                subs = await db.fetchall(
                    "SELECT * FROM projects WHERE parent_id=?", (parent_id,),
                ) or subs
            except Exception as e:
                # A failed poll is not an empty/missing/container observation.
                print(f"[autopilot] 平台同步失败，保留旧状态: {e}")
                imported = {}
        local_codes = []
        for s in subs:
            uc = str(((_loads(s.get("config")) or {}).get("benchmark") or {}).get("unique_code") or "")
            if uc:
                local_codes.append(uc)
        cached = (parent.get("config") or {}).get("challenges") or []
        if not sync_configured and catalog_missing_codes(local_codes, cached):
            try:
                imported = await import_challenges(parent_id)
                if imported.get("created"):
                    print(f"[autopilot] 补齐题单 created={imported.get('created')}")
                    subs = await db.fetchall(
                        "SELECT * FROM projects WHERE parent_id=?", (parent_id,),
                    ) or subs
            except Exception as e:
                print(f"[autopilot] 补齐题单失败: {e}")
    completed = await _completed_sub_ids(subs)
    nxt_status = parent_keep_alive_status(
        parent.get("status"),
        env_closed=False,
        has_unfinished=len(completed) < len(subs),
    )
    if nxt_status:
        try:
            await update_status(parent_id, nxt_status)
        except Exception:
            pass
    progress = await _flag_progress_map(subs)
    running = [s for s in subs if manager.is_running(s["id"])]
    released: list[str] = []
    stopped: list[str] = []
    # 附件缺失可能在启动后的下载阶段才被发现。下一 tick 立刻停掉残留句柄，
    # 从 occupying 排除，再用 error/no_attachments 覆盖 cancel 时的 idle，防止重排。
    for s in list(running):
        if autopilot_block_reason(s) != NO_ATTACHMENTS_REASON:
            continue
        try:
            await manager.stop(s["id"])
        except Exception:
            continue
        await _warn_no_attachments(s)
        released.append(s["id"])
        stopped.append(s["id"])
    if released:
        running = [s for s in running if s["id"] not in released]
    # 满分仍占槽：打断会话让 loop 按 completed 收口。本 tick 把它们从 occupying
    # 里剔除，立刻 start 替补（堵在 bench_sem 上，等 dying 释放后全速接上）。
    for s in list(running):
        if s["id"] not in completed:
            continue
        h = manager.get(s["id"])
        try:
            if h and h.agent is not None:
                h.agent.ctx.goal_reached = True  # type: ignore[attr-defined]
                abort = getattr(h.agent, "_abort_on_full_score", None)
                if callable(abort):
                    await abort()
                else:
                    await h.agent.interrupt()  # type: ignore[attr-defined]
            else:
                await manager.stop(s["id"])
            released.append(s["id"])
        except Exception:
            pass
    for s in subs:
        if s["id"] in completed and s.get("status") != "completed" and not manager.is_running(s["id"]):
            try:
                await update_status(s["id"], "completed")
                cfg = _loads(s["config"]) or {}
                if cfg.get("completion_reason") != "goal_reached":
                    cfg["completion_reason"] = "goal_reached"
                    from .projects import update_config
                    await update_config(s["id"], cfg)
            except Exception:
                pass

    exclude_live = set(released)
    # 场景与附件分别计槽；空槽数也是两类空位之和，不能再套总闸 3。
    lane_scene_cap = max(0, int(getattr(settings, "benchmark_scene_slots", 3) or 0))
    lane_attach_cap = max(0, int(getattr(settings, "benchmark_attach_slots", 3) or 0))
    limit = lane_scene_cap + lane_attach_cap
    # 2026-12-12：平台真实并发生效上限是 3（实测第 4 个 start 一律 409 invalid_state）。
    # 原来 scene+attach 相加可到 6，多出来的车道只会退避重试、白烧请求。
    try:
        _lane_total_cap = int(getattr(settings, "benchmark_max_lanes", 0) or 0)
    except (TypeError, ValueError):
        _lane_total_cap = 0
    if _lane_total_cap > 0:
        limit = min(limit, _lane_total_cap)

    def _live() -> tuple[list[dict], int]:
        live = [
            s for s in subs
            if manager.is_running(s["id"]) and not manager.is_queued(s["id"])
            and s["id"] not in exclude_live
        ]
        live_scene = [
            s["id"] for s in live
            if not (_loads(s["config"]) or {}).get("no_scene")
        ]
        live_attach = [
            s["id"] for s in live
            if (_loads(s["config"]) or {}).get("no_scene")
        ]
        slots = (
            open_autopilot_slots(lane_scene_cap, live_scene)
            + open_autopilot_slots(lane_attach_cap, live_attach)
        )
        return live, slots

    queued = [s for s in subs if manager.is_queued(s["id"])]
    running, slots = _live()

    from .objective import cfg_is_lab_src
    lab_src = cfg_is_lab_src(parent.get("config") or {})

    def _cfg(s: dict) -> dict:
        return _loads(s["config"]) or {}

    def _att(s: dict) -> int:
        return int((_cfg(s).get("benchmark") or {}).get("attempts") or 0)

    real_map = await real_attempt_counts([s["id"] for s in subs])
    ended_map = await real_attempt_counts([s["id"] for s in subs], include_open=False)

    def _real(s: dict) -> int:
        return int(real_map.get(s["id"], 0) or 0)

    def _pass_info(s: dict) -> dict:
        # 新 hunt.pass_* 是唯一权威；旧 DB 没有这些字段才回退 ended attempts。
        return resolve_pass_state(
            _cfg(s),
            ended_real_attempts=int(ended_map.get(s["id"], 0) or 0),
            completion_reason=str(_cfg(s).get("completion_reason") or ""),
        )

    def _pass_n(s: dict) -> int:
        return int((_pass_info(s).get("hunt") or {}).get("pass_n") or 1)

    def _score_of(s: dict) -> int:
        try:
            return int(_cfg(s).get("total_score") or 0)
        except (TypeError, ValueError):
            return 0

    def _fc(s: dict) -> int:
        return int(_cfg(s).get("flag_count") or 1)

    def _uc(s: dict) -> str:
        return str((_cfg(s).get("benchmark") or {}).get("unique_code") or "")

    def _is_mf(s: dict) -> bool:
        return _fc(s) >= int(settings.benchmark_multiflag_threshold or 3)

    max_mf = int(settings.benchmark_max_multiflag_concurrent or 1)

    async def _yield_victim(vid: str, message: str) -> None:
        victim = next((x for x in running if x["id"] == vid), None)
        if not victim:
            return
        try:
            await manager.stop(vid)
        except Exception:
            pass
        try:
            await close_challenge(victim)
        except Exception:
            pass
        if _att(victim) == 0:
            try:
                await bump_attempt(victim)
            except Exception:
                pass
        try:
            from .events import emit
            await emit(vid, "log", {"level": "info", "message": message})
        except Exception:
            pass
        stopped.append(vid)

    # 人工/批量点选会先 start、再等 CTF 槽（handle.status=starting → UI「排队中」）。
    # 自动续跑禁止 stop 这些句柄：那会把题打回 idle，「未完成」而非「排队中」。
    # 有排队时也不另开/让槽，空槽由排队者 acquire，避免和焦点题抢位。
    if queued:
        running, slots = _live()
        return {
            "running": len(running),
            "started": 0,
            "stopped": stopped,
            "queued": len(queued),
            "orphans_closed": orphans.get("closed", 0),
            "remaining": 0,
            "picked": [],
            "skipped": "user_queue",
        }

    pool = [
        s for s in subs
        if s["id"] not in completed and not manager.is_running(s["id"])
        and not autopilot_block_reason(s)
        and launch_attempt_allowed(_att(s))
        and resource_retry_allowed(_cfg(s))
        and _real(s) < settings.benchmark_max_attempts
        and bool(_pass_info(s).get("allowed"))
    ]
    _pcfg = parent.get("config") or {}
    _raw_focus = _pcfg.get("focus_codes")
    if not isinstance(_raw_focus, list) or not _raw_focus:
        _raw_focus = (_bm_cfg(parent).get("focus_codes") or [])
    focus_list = parse_focus_codes(_raw_focus)
    if not focus_list:
        focus_list = parse_focus_codes(getattr(settings, "benchmark_focus_codes", "") or "")
    focus = {focus_code_key(c) for c in focus_list}
    focus_index = {focus_code_key(c): i for i, c in enumerate(focus_list)}
    if focus:
        pool = [s for s in pool if focus_code_key(_uc(s)) in focus]
    # blocked 题不算 fresh/remaining，避免永远触发补题看门狗；它们也不是 completed。
    scope = [
        s for s in subs
        if not autopilot_block_reason(s)
        and bool(_pass_info(s).get("allowed"))
        and (not focus or focus_code_key(_uc(s)) in focus)
    ]
    any_fresh = any(coverage_attempt_count(_cfg(s)) <= 0 and s["id"] not in completed for s in scope)

    # 回捞名额（2026-12-24）：覆盖期给"0 旗 + 已尝试 + 预算用 <30%"的题留 1 个槽。
    # 只在"还有没开过的题"（any_fresh）时才需要 —— 那正是老题被一律挡住的情形。
    reserve_ids: list[str] = []
    if any_fresh:
        try:
            from .engine.pass_replan import reserve_ids as _reserve_pick

            _rs_rows = [{
                "id": s["id"],
                "flags": int(progress.get(s["id"], 0) or 0),
                "attempts": coverage_attempt_count(_cfg(s)),
                "elapsed_sec": (((_cfg(s) or {}).get("hunt") or {}).get("pass_elapsed_sec")
                                if isinstance((_cfg(s) or {}).get("hunt"), dict) else None),
                "budget_sec": int(getattr(settings, "runtime_hard_stop_sec", 0) or 0),
            } for s in pool]
            reserve_ids = _reserve_pick(
                _rs_rows, limit=int(getattr(settings, "benchmark_replan_reserve", 1) or 0))
        except Exception:
            reserve_ids = []
    _reserve_set = set(reserve_ids)
    candidates = [
        s for s in pool
        if include_in_autopilot(
            attempts=coverage_attempt_count(_cfg(s)),
            correct_flags=progress.get(s["id"], 0),
            resume=bool(settings.benchmark_autopilot_resume),
            second_pass=bool(settings.benchmark_autopilot_second_pass),
            any_fresh=any_fresh,
            reserved=s["id"] in _reserve_set,
        )
    ]
    cand_meta = [{
        "id": s["id"],
        "unique_code": _uc(s),
        # 场景车道（占平台额度，通常只有 2 个）优先；附件车道随后
        "focus_rank": (0 if not _cfg(s).get("no_scene") else 1) * 10_000
                      + focus_index.get(focus_code_key(_uc(s)), 10_000),
        "total_score": _score_of(s),
        # 2026-12-24 修复：这里原来不带 config，而 schedule_fill_ids 的难度档位
        # 读的正是 s["config"]["difficulty"] —— 于是"先易后难"在实盘恒等于"未知档"，
        # 只有在直接传完整题目 dict 的测试里才生效。难度/旗数都从这里进去。
        "config": _cfg(s),
    } for s in candidates]
    by_id = {s["id"]: s for s in candidates}
    running_mf = sum(1 for s in running if _is_mf(s))
    # 遍末重排的**量尺**（2026-12-24）：只打点、不排序，而且放在 `slots <= 0` 早退之前 ——
    # 否则槽一满就永远看不到读数。T-Vuls 那轮 8 道 0 旗的题只跑了一遍（遍间只回两道题）；
    # 要修它得动桶结构，但顺序一动就没有干净基线，所以先摊成一行、攒读数再决定。
    try:
        from .engine.pass_replan import pass_line, note as _replan_note

        def _pass_used_sec(_s: dict) -> float | None:
            hunt = (_cfg(_s) or {}).get("hunt")
            if not isinstance(hunt, dict) or not hunt:
                return None
            try:
                return float(hunt.get("pass_elapsed_sec") or hunt.get("elapsed_sec") or 0.0)
            except (TypeError, ValueError):
                return None

        _rows = [
            {"id": s["id"], "flags": int(progress.get(s["id"], 0) or 0),
             "attempts": coverage_attempt_count(_cfg(s)),
             "elapsed_sec": _pass_used_sec(s)}
            for s in candidates
        ]
        _budget_sec = int(getattr(settings, "runtime_hard_stop_sec", 0) or 0)
        # 量尺的另一半（2026-12-24）：**没**进候选的题也要点名。T-Vuls 那轮 8 道 0 旗的题
        # 第 2 遍起根本没进候选 —— `include_in_autopilot` 的规则是"还有没开过的题，
        # 已尝试过的一律不进"，而那批题在日志里是个黑洞（只有"候选 N 道"，没有"为什么少 5 道"）。
        _cand_ids = {s["id"] for s in candidates}
        _ex_rows = []
        for _s in subs:
            _ex_rows.append({
                "id": _s["id"],
                "skip": bool(_s["id"] in _cand_ids or _s["id"] in completed
                             or manager.is_running(_s["id"])),
                "attempts": coverage_attempt_count(_cfg(_s)),
                "flags": int(progress.get(_s["id"], 0) or 0),
                "allowed": bool(_pass_info(_s).get("allowed")),
                "blocked": autopilot_block_reason(_s),
                "in_focus": (not focus) or focus_code_key(_uc(_s)) in focus,
                "gated": (not launch_attempt_allowed(_att(_s))
                          or not resource_retry_allowed(_cfg(_s))
                          or _real(_s) >= settings.benchmark_max_attempts),
            })
        _line = pass_line(
            _rows, _ex_rows, budget_sec=_budget_sec, any_fresh=bool(any_fresh),
            second_pass=bool(settings.benchmark_autopilot_second_pass),
            reserve_n=len(_reserve_set & {s["id"] for s in candidates}))
        # 遍次读数（2026-12-24）：0 旗的题停在第几遍、有没有被挡。
        # 上一格的悬案（候选/开单都通了、`跑过 ≥2 遍` 仍是 0）就卡在这儿：
        # 第二遍只在"上一遍预算被判耗尽"之后才存在，其余结束原因都留在第一遍。
        try:
            from .engine.pass_replan import pass_state_line as _pass_state_line

            _ps_rows = []
            for s in scope:
                _pi = _pass_info(s)
                _ps_rows.append({
                    "id": s["id"],
                    "flags": int(progress.get(s["id"], 0) or 0),
                    "pass_n": int((_pi.get("hunt") or {}).get("pass_n") or 1),
                    "allowed": bool(_pi.get("allowed")),
                    "block_reason": str(_pi.get("block_reason") or ""),
                })
            _ps = _pass_state_line(_ps_rows)
            if _ps and _replan_note((parent or {}).get("id") or "", _ps):
                from .events import emit as _emit_pass_state

                await _emit_pass_state((parent or {}).get("id") or "", "log",
                                       {"level": "info", "message": _ps})
        except Exception:
            pass
        # 图形码读数（2026-12-24）：出现几次、有几次照做、有几次手搓。
        try:
            from .engine.captcha_tax import line as _cap_line

            _cap_reading = _cap_line([(parent or {}).get("id") or ""] + [s["id"] for s in subs])
            if _cap_reading and _replan_note((parent or {}).get("id") or "", _cap_reading):
                from .events import emit as _emit_cap

                await _emit_cap((parent or {}).get("id") or "", "log",
                                {"level": "info", "message": _cap_reading})
        except Exception:
            pass
        # 状态读数（2026-12-24）：工作区"读到过的文件后来不见了" = 实例/工作区被重建的最硬信号。
        # 提示文本本身节流（同一项目 30 分钟只说一次），这里给的是**累计量**，用来判要不要做显式快照。
        try:
            from .engine.state_loss import line as _state_line

            _sl_line = _state_line([(parent or {}).get("id") or ""] + [s["id"] for s in subs])
            if _sl_line and _replan_note((parent or {}).get("id") or "", _sl_line):
                from .events import emit as _emit_state

                await _emit_state((parent or {}).get("id") or "", "log",
                                  {"level": "warn", "message": _sl_line})
        except Exception:
            pass
        # 拒绝读数（2026-12-24）：把"自家闸拦的"与"目标侧 401/403 拒的"分开。
        # 这两个数混在一起时，复盘会把"我们拦了自己"读成"手法被挡住"。
        try:
            from .engine.deny_tax import line as _deny_line

            _dl = _deny_line([(parent or {}).get("id") or ""] + [s["id"] for s in subs])
            if _dl and _replan_note((parent or {}).get("id") or "", _dl):
                from .events import emit as _emit_deny

                await _emit_deny((parent or {}).get("id") or "", "log",
                                 {"level": "info", "message": _dl})
        except Exception:
            pass
        # lead 面读数（2026-12-24）：T-Vuls 那轮 lead:工人 = 8.0:1，而 `lead_tool_compact` 默认关着。
        # 先量"lead 有多少发是同参重复"（数字向下取整，所以只在跨档时变），再决定要不要收紧工具表。
        try:
            from .engine.lead_tax import lead_line_many as _lead_line

            # lead 调用记在**子题**的 project_id 上，所以要把父 + 所有子题合起来读。
            _ll = _lead_line([(parent or {}).get("id") or ""] + [s["id"] for s in subs])
            if _ll and _replan_note((parent or {}).get("id") or "", _ll):
                from .events import emit as _emit_lead

                await _emit_lead((parent or {}).get("id") or "", "log",
                                 {"level": "info", "message": _ll})
        except Exception:
            pass
        # 遍末读数（2026-12-24）：0 旗的题这一遍**怎么结束**的 —— 是跑满预算（runtime_cap），
        # 还是被更早的判据收掉。只有前者会把题推进第二遍，所以"runtime_cap 0 道"就是
        # "第二遍永远不会出现"的现场证据，配上"本遍用时只有个位数百分比"就更清楚。
        try:
            from .engine.pass_replan import pass_end_line as _pass_end_line

            _pe_rows = []
            for s in scope:
                _hunt = (_cfg(s) or {}).get("hunt")
                _hunt = _hunt if isinstance(_hunt, dict) else {}
                _pe_rows.append({
                    "id": s["id"],
                    "flags": int(progress.get(s["id"], 0) or 0),
                    "reason": str(_cfg(s).get("completion_reason") or ""),
                    "elapsed_sec": _pass_used_sec(s),
                    "budget_sec": _budget_sec,
                    "turn": int(_hunt.get("turn") or 0),
                })
            _pe = _pass_end_line(_pe_rows)
            if _pe and _replan_note((parent or {}).get("id") or "", _pe):
                from .events import emit as _emit_pass_end

                await _emit_pass_end((parent or {}).get("id") or "", "log",
                                     {"level": "info", "message": _pe})
        except Exception:
            pass
        # 0 旗题"回没回来"的读数（2026-12-24）：一条独立的"一遍一读"，只在数字变化时打。
        # 它跟 `本遍候选` 用同一个 note 空间但不同 key（前缀不同），所以不会互相顶掉。
        try:
            from .engine.pass_replan import rework_line as _rework_line

            # 起跑次数从 `runs` 表读（每次 run 一行，`engine/loop.py` 开头插入）。
            # 它比"遍"细：被打断后又拉起来不会动 pass_n / attempts，只有 run 条数看得见。
            _runs_map: dict[str, int] = {}
            try:
                _ids = [s["id"] for s in scope]
                if _ids:
                    _ph = ",".join("?" for _ in _ids)
                    for _r in await db.fetchall(
                        f"SELECT project_id, COUNT(*) AS n FROM runs WHERE project_id IN ({_ph}) "
                        f"GROUP BY project_id", tuple(_ids)):
                        _runs_map[str(_r["project_id"])] = int(_r["n"] or 0)
            except Exception:
                _runs_map = {}
            _rw_rows = [{
                "id": s["id"],
                "flags": int(progress.get(s["id"], 0) or 0),
                "attempts": coverage_attempt_count(_cfg(s)),
                # "跑过几遍"看 hunt.pass_n（attempts 只在重开容器时 +1，不等于遍数）
                "pass_n": int((_pass_info(s).get("hunt") or {}).get("pass_n") or 1),
                "runs": int(_runs_map.get(s["id"], 0) or 0),
                "turn": (((_cfg(s) or {}).get("hunt") or {}).get("turn")
                         if isinstance((_cfg(s) or {}).get("hunt"), dict) else 0),
                "elapsed_sec": _pass_used_sec(s),
                "budget_sec": _budget_sec,
            } for s in scope]
            _rw = _rework_line(_rw_rows)
            if _rw and _replan_note((parent or {}).get("id") or "", _rw):
                from .events import emit as _emit_rework

                await _emit_rework((parent or {}).get("id") or "", "log",
                                   {"level": "info", "message": _rw})
        except Exception:
            pass
        if _line and _replan_note((parent or {}).get("id") or "", _line):
            # `emit` 在这个函数里是局部导入（后面才赋值），这里必须自己导一次，
            # 否则会 UnboundLocalError —— 本地 e2e 第一次跑就是被这个吞掉的。
            from .events import emit as _emit_replan

            await _emit_replan((parent or {}).get("id") or "", "log",
                               {"level": "info", "message": _line})
    except Exception:
        pass

    if slots <= 0 and running_mf > max_mf:
        mf_run = [s for s in running if _is_mf(s)]
        mf_run.sort(key=lambda s: (progress.get(s["id"], 0), unique_code_seq(_uc(s))))
        for victim in mf_run[: max(0, running_mf - max_mf)]:
            await _yield_victim(
                victim["id"],
                "多 flag 链路占槽过多，暂停本题把槽让给按题号排队的下一题（攻击图保留）。",
            )
        if stopped:
            exclude_live.update(stopped)
            running, slots = _live()
            running_mf = sum(1 for s in running if _is_mf(s))

    if slots <= 0:
        elapsed_map = await _running_elapsed_sec([s["id"] for s in running])
        if lab_src:
            rotate_sec = int(getattr(settings, "lab_src_rotate_sec", 3600) or 3600)
            idle_waiting = len(pool)
            for vid in pick_lab_src_rotate(running, elapsed_map, idle_waiting, rotate_sec):
                mins = max(1, rotate_sec // 60)
                await _yield_victim(
                    vid,
                    f"实验室 SRC 胶水：本题已跑满 {mins} 分钟，暂停给尚未开过的资产让槽"
                    "（攻击图与已验证发现保留）。",
                )
        else:
            first_dwell = int(getattr(settings, "benchmark_first_pass_dwell_sec", 40 * 60) or 0)
            if any_fresh:
                waiting = sum(1 for s in candidates if _real(s) == 0)
                dwell = coverage_dwell_sec(
                    waiting_fresh=waiting,
                    concurrency=limit,
                    default_sec=first_dwell,
                    floor_sec=int(getattr(settings, "benchmark_coverage_dwell_floor_sec", 40 * 60) or 0),
                )
                dwell_for = None
                grow_grace = int(getattr(settings, "benchmark_coverage_grow_grace_sec", 8 * 60) or 0)
                yield_partial = True
                hard_cap = first_dwell
                why = "覆盖预算到点，按题号让槽给尚未开过的题；猎程保留，回头接着打"
            else:
                from .project_status import ctf_pass_hard_stop_sec
                dwell_for = {
                    s["id"]: ctf_pass_hard_stop_sec(_pass_n(s))
                    for s in running
                }
                waiting = len(candidates)
                leftover_default = ctf_pass_hard_stop_sec(2)
                dwell = leftover_round_dwell_sec(
                    leftover_waiting=waiting, default_sec=leftover_default,
                )
                grow_grace = 0
                yield_partial = waiting > 0
                hard_cap = 0
                why = (
                    f"续啃队列还有 {waiting} 题，本轮到点让槽给下一道；猎程/攻击图接着上次，不重开"
                    if waiting > 0 else "续啃"
                )
            idle_map = {s["id"]: hunt_idle_sec(_cfg(s)) for s in running}
            for vid in pick_dwell_yield(
                running, progress=progress, elapsed_sec=elapsed_map,
                waiting=waiting, dwell_sec=dwell, dwell_for=dwell_for,
                idle_sec=idle_map, grow_grace_sec=grow_grace,
                yield_partial=yield_partial, hard_cap_sec=hard_cap,
            ):
                need = int((dwell_for or {}).get(vid, dwell) or dwell) or hard_cap or first_dwell
                mins = max(1, int(need) // 60)
                got = int(progress.get(vid, 0) or 0)
                flag_bit = f"已交 {got} 个正确 flag，" if got else "正确 flag 未齐，"
                await _yield_victim(
                    vid,
                    f"本题{flag_bit}本轮已满 {mins} 分钟，{why}。",
                )
        if stopped:
            exclude_live.update(stopped)
            running, slots = _live()
            running_mf = sum(1 for s in running if _is_mf(s))

    started: list[str] = []
    picked_mf = 0
    # 两条车道独立限流：旧 total_cap 总闸不再适用；场景 3，附件另计 3。
    running_scene = sum(1 for s in running if not _cfg(s).get("no_scene"))
    running_attach = sum(1 for s in running if _cfg(s).get("no_scene"))
    started_scene = started_attach = 0
    att_map = {s["id"]: coverage_attempt_count(_cfg(s)) for s in candidates}
    real_att_map = {s["id"]: _real(s) for s in candidates}
    score_map = {s["id"]: _score_of(s) for s in candidates}
    ordered = schedule_fill_ids(
        cand_meta,
        started=set(),
        running=set(exclude_live) | {s["id"] for s in running},
        attempts=att_map,
        progress=progress,
        any_fresh=any_fresh,
        real_attempts=real_att_map,
        scores=score_map,
        difficulty_first=bool(getattr(settings, "benchmark_difficulty_first", True)),
        # 回捞名额的第二半（2026-12-24）：光进候选不够，这里还得让它们排进开单队列。
        # `slots_free` 决定位置：≥2 个空槽才让回捞插到一个覆盖题后面，只剩 1 个槽时覆盖优先。
        reserve_ids=_reserve_set,
        slots_free=int(slots),
    )
    for sid in ordered:
        if len(started) >= slots:
            break
        s = by_id.get(sid)
        if not s or manager.is_running(sid):
            continue
        block_reason = autopilot_block_reason(s)
        if block_reason:
            # 启动前再查一次，覆盖候选池生成后配置被并发更新的窗口。
            if block_reason == NO_ATTACHMENTS_REASON:
                await _warn_no_attachments(s)
            continue
        if _is_mf(s) and (running_mf + picked_mf) >= max_mf:
            continue
        # 分类闸：在线场景最多 3，附件题使用独立的另外 3 槽。
        if _cfg(s).get("no_scene"):
            if lane_attach_cap and running_attach + started_attach >= lane_attach_cap:
                continue
        else:
            if lane_scene_cap and running_scene + started_scene >= lane_scene_cap:
                continue
        try:
            # 遍次与 fresh 标记同源：新版 hunt 状态优先，短会话也能正确续第二遍。
            from .retry import should_fresh_angle_retry
            next_pass = _pass_n(s)
            if should_fresh_angle_retry(
                _cfg(s), next_pass, status=str(s.get("status") or ""),
                completion_reason=str(_cfg(s).get("completion_reason") or ""),
            ):
                await _arm_fresh_angle_retry(s, pass_n=next_pass)
            manager.start(sid, hard_restart=False)
        except Exception as e:
            print(f"[autopilot] start {sid} 失败: {e}")
            continue
        started.append(sid)
        if _cfg(s).get("no_scene"):
            started_attach += 1
        else:
            started_scene += 1
        if _is_mf(s):
            picked_mf += 1

    remaining_fresh = count_remaining_fresh(
        scope,
        completed=completed,
        busy=set(started) | {s["id"] for s in running},
        real_attempts=real_map,
    )
    prev_ticks = 0
    try:
        prev_ticks = int((parent.get("config") or {}).get("autopilot_idle_ticks") or 0)
    except (TypeError, ValueError):
        prev_ticks = 0
    ticks, tripped = note_autopilot_watchdog(
        running=len(running) + len(started),
        started=len(started),
        remaining_fresh=remaining_fresh,
        prev_ticks=prev_ticks,
        trip_after=int(getattr(settings, "benchmark_watchdog_idle_ticks", 0) or 0),
    )
    if ticks != prev_ticks:
        try:
            await _merge_parent_config(parent_id, {"autopilot_idle_ticks": ticks})
        except Exception:
            pass
    if tripped:
        msg = (
            f"评测看门狗：空槽且仍有 {remaining_fresh} 道从未启动的题，"
            "正在补齐题单并重试填槽（不把父任务标完成）。"
        )
        print(f"[autopilot] {msg}")
        try:
            from .events import emit
            await emit(parent_id, "log", {"level": "error", "message": msg})
        except Exception:
            pass
        try:
            imported = await import_challenges(parent_id)
            if imported.get("created"):
                print(f"[autopilot] watchdog 补齐 created={imported.get('created')}")
        except Exception as e:
            print(f"[autopilot] watchdog 补齐失败: {e}")

    # 饿死检测：题在排队/在跑但没人给它回合时，谁都不会知道（2026-12 那轮有一道题
    # 只跑了 14 分钟就再没开局，收工时和"没开过局"长得一样）。
    # 2026-12-30 起加"只救僵尸"：状态 running + 没有句柄 + 事件也旧 → 改回 queued 重新排队；
    # queued_too_long / stalled 一律不动（一个是槽位不够，一个是有句柄在推进）。
    starve_line = ""
    try:
        from .engine.starve_guard import sweep as _starve_sweep
        _busy = {str((s or {}).get("id") or "") for s in (running or [])}
        _busy |= {str(x or "") for x in (started or [])}
        _starve = await _starve_sweep(
            parent_id,
            running_ids=_busy,
            slots=int(getattr(getattr(manager, "ctf_sem", None), "limit", 0) or 0),
            total=len(scope or []),
            # 只救"状态 running + 没有句柄 + 事件也旧"的僵尸：改回 queued 重新排队。
            revive=True,
        )
        starve_line = str(_starve.get("line") or "")
        if _starve.get("revived"):
            print(f"[autopilot] 僵尸题改回排队: {_starve.get('revived')}")
        if starve_line:
            from .events import emit as _emit
            await _emit(parent_id, "log", {"level": "warn", "message": starve_line})
    except Exception as e:
        print(f"[autopilot] 饿死检测跳过: {e}")

    return {
        "starve": starve_line,
        "running": len(running),
        "started": len(started),
        "stopped": stopped,
        "orphans_closed": orphans.get("closed", 0),
        "remaining": max(0, len(candidates) - len(started)),
        "picked": [_uc(by_id[i]) for i in started if i in by_id],
        "any_fresh": any_fresh,
        "remaining_fresh": remaining_fresh,
        "watchdog_ticks": ticks,
        "reopen_suggested": imported.get("reopen_suggested") or [],
        "new_reopen_suggestions": imported.get("new_reopen_suggestions") or [],
        "missing_confirmed": imported.get("missing_confirmed") or [],
    }


def is_benchmark_sub(project: dict | None) -> bool:
    """是否为 benchmark 子题（有 parent + config.benchmark）。"""
    if not project or not project.get("parent_id"):
        return False
    cfg = project.get("config") or {}
    return bool(cfg.get("benchmark"))


def restart_needs_confirm(project: dict | None) -> bool:
    """已起过容器的 benchmark 子题再启动会清图+烧 attempt，必须人工确认。

    attempts>0 表示至少成功起过一次容器；此时禁止 autopilot / 静默 start。
    """
    if not is_benchmark_sub(project):
        return False
    bm = ((project or {}).get("config") or {}).get("benchmark") or {}
    return int(bm.get("attempts") or 0) > 0


def restart_confirm_detail(project: dict) -> dict:
    """给 409 响应 / UI 确认框用的说明。"""
    cfg = project.get("config") or {}
    bm = cfg.get("benchmark") or {}
    return {
        "code": "restart_needs_confirm",
        "message": (
            "重新启动将起新容器、清空攻击图并消耗一次 attempt；"
            "已提交的 flag 与历史日志会保留。请确认后重试。"
        ),
        "unique_code": bm.get("unique_code"),
        "attempts": int(bm.get("attempts") or 0),
        "correct_flag_count": int(bm.get("correct_flag_count") or 0),
        "target": project.get("target"),
    }


async def bump_attempt(sub_project: dict) -> None:
    """某题真正开始一次 run 时 +1 尝试次数（用于自动重试上限与调度优先级）。"""
    from .projects import update_config
    cfg = sub_project.get("config") or {}
    bm = cfg.setdefault("benchmark", {})
    bm["attempts"] = int(bm.get("attempts") or 0) + 1
    try:
        await update_config(sub_project["id"], cfg)
    except Exception:
        pass


async def scoreboard(project_id: str) -> dict:
    """按平台缓存聚合；旧项目缺缓存时按本地 flags 表回退。"""
    from .engine.scheduler import manager as _mgr
    from .graph import store as gstore
    from .objective import ctf_full_score, ctf_needed_flags
    from .projects import get_project
    parent = await get_project(project_id)
    env_closed = bool(((parent or {}).get("config") or {}).get("env_closed"))
    subs = await db.fetchall("SELECT * FROM projects WHERE parent_id=? ORDER BY created_at", (project_id,))
    stats_map = await gstore.get_stats_batch([s["id"] for s in subs])
    items = []
    cumulative = 0.0
    total_flags = 0
    correct_flags = 0
    for s in subs:
        cfg = _loads(s["config"]) or {}
        uc = (cfg.get("benchmark") or {}).get("unique_code")
        fc = ctf_needed_flags(flag_count=cfg.get("flag_count"))
        rows = await db.fetchall("SELECT * FROM flags WHERE project_id=? AND correct=1", (s["id"],))
        idxs = {r["flag_index"] for r in rows if r["flag_index"] is not None}
        local_got = len(idxs) if idxs else len(rows)
        local_score = sum(float(r["awarded"] or 0) for r in rows)
        bm = cfg.get("benchmark") or {}
        got = int(bm["correct_flag_count"]) if bm.get("correct_flag_count") is not None else local_got
        score = float(bm["cumulative_score"]) if bm.get("cumulative_score") is not None else local_score
        cumulative += score
        total_flags += fc
        correct_flags += got
        st = stats_map.get(s["id"]) or {}
        queued = _mgr.is_queued(s["id"])
        live = _mgr.is_running(s["id"]) and not queued
        done = ctf_full_score(
            flags_correct=got, flag_count=fc,
            flags_score=score, total_score=cfg.get("total_score"),
        )
        if done:
            status = "completed"
        elif queued:
            status = "queued"
        elif live:
            status = "running"
        else:
            status = s["status"]
            if env_closed and status in ("running", "queued"):
                status = "idle"
        items.append({
            "subproject_id": s["id"], "unique_code": uc, "name": s["name"], "status": status,
            "queued": queued,
            "flag_count": fc, "correct_flag_count": got, "score": score,
            "difficulty": cfg.get("difficulty"), "total_score": cfg.get("total_score"),
            "is_completed": done,
            "has_shell": bool(st.get("has_shell")),
            "lateral_active": bool(st.get("lateral_active")),
        })
    return {"cumulative_score": cumulative, "total_flags": total_flags,
            "correct_flags": correct_flags, "challenges": items,
            "slot_limit": benchmark_slot_limit(),
            "slot_running": sum(1 for c in items if c.get("status") == "running"),
            "slot_queued": sum(1 for c in items if c.get("queued") or c.get("status") == "queued")}
