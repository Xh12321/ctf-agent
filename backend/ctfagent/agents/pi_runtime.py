"""Pi RPC 运行时：拉起 `pi --mode rpc`，用 LF JSONL 对话。

从者 / 角色工人带图工具扩展。
无工具一次性会话按 role 分开，互不复用进程：
御主 supervisor、自进化 evolve、漏洞页 finding-page、交付报告 report-export。
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import subprocess
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from ..config import DEFAULT_MODEL_CHAIN, DEFAULT_MODEL_PROVIDER, REPO_ROOT, settings
from ..engine.turn_close import role_wrote_turn_done

# pid -> (project_id, role)。只在确认进程已死后 pop。
_LIVE: dict[int, tuple[str, str]] = {}
# R4（2026-12-12）：原来 list[tuple] + `.remove(rec)` + `pop(0)` 兜底，
# 同角色并发时可能删掉**别人的**预留（下一步就超出全局/项目上限）。
# 改成按自增 token 存的 dict：释放时按值精确找键，找不到就不动，绝不 pop(0)。
_RESERVED: dict[int, tuple[str, str]] = {}
_RES_SEQ = iter(range(1, 1 << 30))
_SPAWN_COND: asyncio.Condition | None = None

# 猎面技能靠 --skill 注入；Pi 0.74+ 已去掉 --exclude-tools / -a，改用 --no-builtin-tools 禁官方 bash/edit。
ONESHOT_ROLES = frozenset({
    "supervisor", "evolve", "finding-page", "report-export", "oneshot",
})
REVIEW_ROLE = "finding-review"

EmitFn = Callable[..., Awaitable[None]]


def _usable_api_key(raw: str | None) -> str:
    """空串和 $ENV 占位不算已配置。"""
    key = str(raw or "").strip().strip('"').strip("'")
    if not key or key.startswith("$"):
        return ""
    if key.lower() in {"changeme", "your-api-key", "your_api_key", "sk-xxx"}:
        return ""
    return key


def _pi_models_api_key() -> str:
    """设置页写进 pi-models.json 的密钥。优先 defaultProvider。"""
    try:
        data = load_pi_models()
    except Exception:
        return ""
    providers = data.get("providers") if isinstance(data.get("providers"), dict) else {}
    name = str(data.get("defaultProvider") or "").strip()
    order: list[str] = []
    if name:
        order.append(name)
    order.extend(str(k) for k in providers if str(k) not in order)
    for pname in order:
        prov = providers.get(pname)
        if not isinstance(prov, dict):
            continue
        key = _usable_api_key(prov.get("apiKey"))
        if key:
            return key
    return ""


def llm_api_key() -> str:
    env = _usable_api_key(os.environ.get("DEEPSEEK_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))
    if env:
        return env
    return _pi_models_api_key()


def llm_api_key_configured() -> bool:
    return bool(llm_api_key())


def llm_key_missing_message() -> str:
    from ..i18n.strings import msg
    return msg("llm_key_missing")


def pi_max_live_limit() -> int:
    try:
        n = int(getattr(settings, "pi_max_live", None) or 32)
    except (TypeError, ValueError):
        n = 32
    try:
        cap = int(getattr(settings, "pi_max_live_cap", None) or 96)
    except (TypeError, ValueError):
        cap = 96
    if n <= 0:
        n = 32
    if cap <= 0:
        cap = 96
    return max(1, min(n, cap))


def pi_per_project_limit() -> int:
    raw = getattr(settings, "pi_per_project", None)
    if raw in (None, 0, "0"):
        raw = getattr(settings, "claude_per_project", None)
    try:
        n = int(raw or 4)
    except (TypeError, ValueError):
        n = 4
    try:
        cap = int(
            getattr(settings, "pi_per_project_cap", None)
            or getattr(settings, "claude_per_project_cap", None)
            or 8
        )
    except (TypeError, ValueError):
        cap = 8
    if n <= 0:
        n = 4
    if cap <= 0:
        cap = 8
    return max(1, min(n, cap))


def cap_hunt_workers(roles: list[str], *, per_project: int | None = None) -> list[str]:
    """从者占 1 槽，**写互斥**工人截断到 per_project-1；只读 recon 不占槽。

    P32：recon 只读、无副作用，且是 CTF 开局 tactic 占比最高的一类。
    让它不占 per_project 写闸（仍占全局闸），开局就能多铺几路只读侦察
    而不挤掉 web-exploit 的写槽。写互斥角色（web-exploit/rce-hunt/...）仍截断。
    """
    n = (per_project if per_project is not None else pi_per_project_limit()) - 1
    out: list[str] = []
    seen: set[str] = set()
    write_used = 0
    for raw in roles:
        name = str(raw or "").strip().lower()
        if not name or name in seen or name in ONESHOT_ROLES or _is_review_role(name):
            continue
        seen.add(name)
        # 只读 recon 不占写槽（开关默认开），直接放行不消耗 n
        if _is_read_only_role(name) and recon_unthrottled():
            out.append(name)
            continue
        if n <= 0:
            break
        out.append(name)
        write_used += 1
        if write_used >= n:
            break
    return out


def _is_review_role(role: str) -> bool:
    r = (role or "").strip().lower()
    return r == REVIEW_ROLE or r.startswith(REVIEW_ROLE + ":")


# P32：只读侦察角色。recon 天然只读（端口/目录/指纹/子域，无目标写副作用），
# 且是 CTF 开局 tactic 占比最高的一类（P26 实测 fingerprint 122 / content_enum 73）。
# 让 recon 不占 per_project 写互斥闸（仍占全局 pi_max_live 闸），
# 这样开局能多铺几路只读侦察而不挤掉 web-exploit 的写槽。
_READ_ONLY_ROLES = frozenset({"recon"})


def recon_unthrottled() -> bool:
    """只读 recon 是否不占 per_project 闸（默认开；CTF_AGENT_RECON_UNTHROTTLED=off 关）。"""
    try:
        v = getattr(settings, "recon_unthrottled", True)
    except Exception:
        return True
    if isinstance(v, str):
        return v.strip().lower() not in ("0", "false", "off", "no")
    return bool(v)


def _is_read_only_role(role: str) -> bool:
    return (role or "").strip().lower() in _READ_ONLY_ROLES


def _counts_toward_per_project(role: str) -> bool:
    r = (role or "").strip().lower()
    if not r or r in ONESHOT_ROLES or _is_review_role(r):
        return False
    # P32：只读 recon 不占 per_project 写闸（开关默认开）
    if _is_read_only_role(r) and recon_unthrottled():
        return False
    return True


def live_pi_count() -> int:
    _reap_dead()
    return len(_LIVE)


def live_pi_for_project(project_id: str, *, hunt_only: bool = False) -> int:
    want = (project_id or "").strip()
    if not want:
        return 0
    _reap_dead()
    n = 0
    for rec in _LIVE.values():
        if rec[0] != want:
            continue
        if hunt_only and not _counts_toward_per_project(rec[1]):
            continue
        n += 1
    return n


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _reap_dead() -> None:
    dead = [pid for pid in _LIVE if not _pid_alive(pid)]
    for pid in dead:
        _LIVE.pop(pid, None)


def _kill_pid(pid: int, *, sig: int = signal.SIGKILL) -> None:
    try:
        os.killpg(pid, sig)
    except OSError:
        try:
            os.kill(pid, sig)
        except OSError:
            pass


def _proc_env_value(pid: int, key: str) -> str:
    try:
        env = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        return ""
    needle = (key + "=").encode("utf-8")
    i = env.find(needle)
    if i < 0:
        return ""
    if i > 0 and env[i - 1] != 0:
        # 避免前缀误匹配
        return ""
    rest = env[i + len(needle):]
    end = rest.find(b"\0")
    return rest[:end if end >= 0 else None].decode("utf-8", "replace").strip()


def _proc_project_ids(pid: int) -> str:
    return _proc_env_value(pid, "CTF_AGENT_PROJECT_ID")


def _proc_role(pid: int) -> str:
    return _proc_env_value(pid, "CTF_AGENT_PI_ROLE")


def _proc_cmdline(pid: int) -> bytes:
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return b""


def _proc_ppid(pid: int) -> int:
    try:
        text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    for line in text.splitlines():
        if line.startswith("PPid:"):
            try:
                return int(line.split()[1])
            except (IndexError, ValueError):
                return 0
    return 0


def _is_backend_cmd(cmd: bytes) -> bool:
    return b"ctfagent.main" in cmd or b"ctfagent-backend" in cmd


def _is_protected_cmd(cmd: bytes) -> bool:
    """停猎扫 /proc 时不能误杀控制台和反代。"""
    if not cmd or _is_backend_cmd(cmd):
        return True
    blob = cmd.replace(b"\0", b" ").lower()
    first = cmd.split(b"\0", 1)[0].rsplit(b"/", 1)[-1].lower()
    if first in (b"caddy", b"caddy.exe", b"uvicorn"):
        return True
    if b"uvicorn" in blob:
        return True
    return False


def _is_pi_cmdline(cmd: bytes) -> bool:
    if not cmd or _is_backend_cmd(cmd):
        return False
    blob = cmd.replace(b"\0", b" ").lower()
    if b"--mode" in blob and b"rpc" in blob:
        return True
    if b"pi-coding-agent" in blob:
        return True
    first = cmd.split(b"\0", 1)[0]
    base = first.rsplit(b"/", 1)[-1].lower()
    return base in (b"pi", b"pi.exe")


def _children_map() -> dict[int, list[int]]:
    out: dict[int, list[int]] = {}
    try:
        names = os.listdir("/proc")
    except OSError:
        return out
    for name in names:
        if not name.isdigit():
            continue
        pid = int(name)
        ppid = _proc_ppid(pid)
        if ppid <= 0:
            continue
        out.setdefault(ppid, []).append(pid)
    return out


def _descendants(root: int, cmap: dict[int, list[int]] | None = None) -> list[int]:
    cmap = cmap if cmap is not None else _children_map()
    found: list[int] = []
    stack = list(cmap.get(root, []))
    while stack:
        pid = stack.pop()
        found.append(pid)
        stack.extend(cmap.get(pid, []))
    return found


def _kill_tree(root: int, *, sig: int = signal.SIGKILL) -> None:
    kids = _descendants(root)
    for pid in reversed(kids):
        _kill_pid(pid, sig=sig)
    _kill_pid(root, sig=sig)


def _scan_pi_pids(*, project_id: str = "", role: str = "") -> set[int]:
    want_p = (project_id or "").strip()
    want_r = (role or "").strip()
    if not want_p and not want_r:
        return set()
    found: set[int] = set()
    try:
        names = os.listdir("/proc")
    except OSError:
        return found
    cmap = _children_map()
    for name in names:
        if not name.isdigit():
            continue
        pid = int(name)
        cmd = _proc_cmdline(pid)
        if _is_protected_cmd(cmd):
            continue
        env_p = _proc_project_ids(pid)
        env_r = _proc_role(pid)
        if want_p and want_r:
            matched = env_p == want_p and env_r == want_r
        elif want_p:
            matched = env_p == want_p
        else:
            matched = env_r == want_r
        if not matched:
            continue
        found.add(pid)
        found.update(_descendants(pid, cmap))
    return found


def _untrack_dead(pid: int | None) -> bool:
    if not pid:
        return True
    if _pid_alive(pid):
        return False
    _LIVE.pop(pid, None)
    return True


def _spawn_cond() -> asyncio.Condition:
    global _SPAWN_COND
    if _SPAWN_COND is None:
        _SPAWN_COND = asyncio.Condition()
    return _SPAWN_COND


def _notify_spawn() -> None:
    cond = _SPAWN_COND
    if cond is None:
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return

    async def _wake() -> None:
        async with cond:
            cond.notify_all()

    loop.create_task(_wake())


def _can_spawn(project_id: str, role: str) -> bool:
    _reap_dead()
    if live_pi_count() + len(_RESERVED) >= pi_max_live_limit():
        return False
    if _counts_toward_per_project(role) and (project_id or "").strip():
        n = live_pi_for_project(project_id, hunt_only=True)
        n += sum(
            1 for p, r in _RESERVED.values()
            if p == project_id and _counts_toward_per_project(r)
        )
        if n >= pi_per_project_limit():
            return False
    return True


class SpawnSlotTimeout(TimeoutError):
    """Pi 进程闸等待超时。

    继承 TimeoutError 保持旧调用方（`except TimeoutError`）兼容，同时让
    session 层能把「抢不到项目槽」与模型/进程故障区分，快速收口本回合。
    """


def is_spawn_slot_timeout(exc: BaseException | str) -> bool:
    """是否为进程闸等待超时（类型优先，字符串兜底兼容旧序列化异常）。"""
    if isinstance(exc, SpawnSlotTimeout):
        return True
    return "Pi 进程闸等待超时" in str(exc or "")


def spawn_slot_diagnostics(project_id: str = "") -> dict[str, object]:
    """只读诊断：项目已占/已预约槽位与剩余量，供测试与线上排查。

    只做统计（顺带清掉已确认死亡的 pid 记录），不 kill 活进程、不改全局上限。
    """
    _reap_dead()
    want = (project_id or "").strip()
    hunt_live = other_live = 0
    hunt_reserved = other_reserved = 0
    if want:
        for rec in _LIVE.values():
            if rec[0] != want:
                continue
            if _counts_toward_per_project(rec[1]):
                hunt_live += 1
            else:
                other_live += 1
        for p, r in _RESERVED:
            if p != want:
                continue
            if _counts_toward_per_project(r):
                hunt_reserved += 1
            else:
                other_reserved += 1
    limit = pi_per_project_limit()
    used = hunt_live + hunt_reserved
    return {
        "project": want,
        "per_project_limit": limit,
        "max_live_limit": pi_max_live_limit(),
        "live_total": len(_LIVE),
        "reserved_total": len(_RESERVED),
        "project_live_workers": hunt_live,
        "project_live_other": other_live,
        "project_reserved_workers": hunt_reserved,
        "project_reserved_other": other_reserved,
        "project_hunt_used": used,
        "project_free_slots": max(0, limit - used),
    }


async def wait_spawn_slot(
    *, project_id: str = "", role: str = "", timeout: float = 180.0,
    deadline: float | None = None,
) -> None:
    """超额排队，不静默再开；调用方可传入共享的绝对 monotonic deadline。"""
    if deadline is None:
        wait = float(timeout if timeout is not None else 180.0)
        deadline = time.monotonic() + max(0.0, wait)
    else:
        deadline = float(deadline)
    cond = _spawn_cond()
    async with cond:
        while True:
            remain = deadline - time.monotonic()
            if remain <= 0:
                raise SpawnSlotTimeout(
                    f"Pi 进程闸等待超时（全局 {pi_max_live_limit()} / "
                    f"项目 {pi_per_project_limit()}），放弃拉起 {role or 'pi'}"
                )
            if _can_spawn(project_id, role):
                _RESERVED[next(_RES_SEQ)] = ((project_id or "").strip(), (role or "").strip())
                return
            try:
                await asyncio.wait_for(cond.wait(), timeout=min(1.0, remain))
            except TimeoutError:
                continue


def _release_reservation(rec: tuple[str, str]) -> None:
    """按值精确释放一个预留；找不到就什么都不做（绝不再 pop(0) 抢别人的槽）。"""
    for tok, val in list(_RESERVED.items()):
        if val == rec:
            _RESERVED.pop(tok, None)
            return


def note_spawned(pid: int, *, project_id: str = "", role: str = "") -> None:
    rec = ((project_id or "").strip(), (role or "").strip())
    _release_reservation(rec)
    _LIVE[int(pid)] = rec
    _notify_spawn()


def note_spawn_failed(*, project_id: str = "", role: str = "") -> None:
    rec = ((project_id or "").strip(), (role or "").strip())
    _release_reservation(rec)
    _notify_spawn()


def kill_live_for_project(
    project_id: str, *, keep_roles: set[str] | frozenset[str] | None = None,
) -> int:
    """停猎后扫掉仍活着的 Pi 进程树。interrupt/close 超时或被取消时会漏。"""
    want = (project_id or "").strip()
    if not want:
        return 0
    keep = {str(x).strip() for x in (keep_roles or ()) if str(x).strip()}

    def _spare(role: str) -> bool:
        if role in keep:
            return True
        return REVIEW_ROLE in keep and _is_review_role(role)

    targets: set[int] = set()
    _reap_dead()
    for proc_pid, rec in list(_LIVE.items()):
        if rec[0] != want:
            continue
        if _spare(rec[1]):
            continue
        targets.add(proc_pid)
        targets.update(_descendants(proc_pid))
    for proc_pid in _scan_pi_pids(project_id=want):
        if keep and _spare(_proc_role(proc_pid)):
            continue
        targets.add(proc_pid)
    n = 0
    for proc_pid in list(targets):
        _kill_tree(proc_pid, sig=signal.SIGKILL)
        n += 1
    time.sleep(0.05)
    for proc_pid in list(targets):
        if not _pid_alive(proc_pid):
            _LIVE.pop(proc_pid, None)
    _notify_spawn()
    try:
        from ..exec.runner import kill_cmds_for_project
        n += kill_cmds_for_project(want)
    except Exception:
        pass
    # 清理本项目起的常驻后台服务（bgserve）。
    # 它们有意逃过 killpg（否则活不过单次 run_cmd），代价是停猎不会自动死；
    # 本地多题并行时残留监听会干扰下一题，所以在这里按 project 收口。
    # 只在**全量停止**（keep 为空）时做：session.py 的局部停止要保留给审计角色用。
    if not keep:
        try:
            _prune_bgserve(want)
        except Exception:
            pass
    return n


def _prune_bgserve(project_id: str) -> None:
    """调用 tools/bgserve.py prune 清理本项目的残留监听器。失败静默。"""
    import subprocess

    script = REPO_ROOT / "tools" / "bgserve.py"
    if not script.is_file():
        return
    state = Path(os.path.expanduser("~")) / ".ctf-agent-bgserve.json"
    if not state.is_file():
        return   # 没起过服务，省一次子进程
    py = os.environ.get("CTF_AGENT_PY") or "python3"
    try:
        subprocess.run([py, str(script), "prune", "--project", str(project_id)],
                       capture_output=True, timeout=20)
    except Exception:
        pass


def extension_path() -> Path:
    p = REPO_ROOT / "pi" / "extensions" / "ctfagent-tools.ts"
    if p.is_file():
        return p
    return Path(__file__).resolve().parents[3] / "pi" / "extensions" / "ctfagent-tools.ts"


def tools_base_url() -> str:
    """Pi 扩展拉工具列表。必须带 8 位入口，否则安全入口中间件会 404。"""
    port = int(getattr(settings, "port", 2333) or 2333)
    try:
        from ..auth.entry import entry_prefix
        prefix = entry_prefix() or ""
    except Exception:
        prefix = ""
    if prefix and not str(prefix).startswith("/"):
        prefix = "/" + str(prefix)
    return f"http://127.0.0.1:{port}{prefix}"


def pi_bin() -> str:
    return (
        (getattr(settings, "pi_bin", None) or "").strip()
        or os.environ.get("CTF_AGENT_PI_BIN")
        or "pi"
    )


_PI_VERSION_CACHE: dict[str, tuple[int, int, int]] = {}


def pi_cli_version() -> tuple[int, int, int]:
    """读取当前 Pi CLI 版本；失败返回 (0,0,0)，由调用方走保守分支。"""
    binary = pi_bin()
    cached = _PI_VERSION_CACHE.get(binary)
    if cached is not None:
        return cached
    try:
        run = subprocess.run(
            [binary, "--version"], capture_output=True, text=True, timeout=8,
        )
        match = re.search(r"(\d+)\.(\d+)\.(\d+)", (run.stdout or "") + " " + (run.stderr or ""))
        version = tuple(int(x) for x in match.groups()) if match else (0, 0, 0)
    except Exception:
        version = (0, 0, 0)
    _PI_VERSION_CACHE[binary] = version  # type: ignore[assignment]
    return version  # type: ignore[return-value]


def pi_cli_supports_max() -> bool:
    """Pi 1.6+ 的 --thinking 支持 max；0.74 只到 xhigh。"""
    return pi_cli_version() >= (1, 6, 0)


_BUILTIN_MODEL = "deepseek-flash"


def _env_pi_model() -> str:
    """还没有 pi-models.json 时的种子。

    CTF_AGENT_PI_MODEL 与历史 CTF_AGENT_CLAUDE_MODEL 同义。
    只改了其中一个、另一个仍是内置 deepseek-flash 时，用改过的那个。
    """
    pi = (getattr(settings, "pi_model", None) or "").strip()
    claude = (getattr(settings, "claude_model", None) or "").strip()
    if pi and pi != _BUILTIN_MODEL:
        return pi
    if claude and claude != _BUILTIN_MODEL:
        return claude
    return pi or claude or _BUILTIN_MODEL


def _env_pi_provider() -> str:
    return (getattr(settings, "pi_provider", None) or "deepseek").strip() or "deepseek"


def pi_models_file() -> Path:
    return Path(settings.data_dir) / "pi-models.json"


# 角色/内部档位 -> provider 实际参数，收敛到官方三档 low/high/max：
# minimal/low -> low，medium/high -> high，xhigh/max/ultra -> max。
# Pi CLI 的 --thinking 只认 off/minimal/low/medium/high/xhigh（见 pi_thinking_level），
# 所以内部 max/ultra 在 CLI 侧要翻成 xhigh，而直连 provider 仍发 max。
PROVIDER_THINKING_LEVEL_MAP = {
    "minimal": "low", "low": "low", "medium": "high",
    "high": "high", "xhigh": "max", "max": "max", "ultra": "max",
}
PROVIDER_EFFORT_MAP = {
    "minimal": "low", "low": "low", "medium": "high",
    "high": "high", "xhigh": "max", "max": "max", "ultra": "max",
}
_DEEPSEEK_MODEL_IDS = frozenset({"deepseek-flash", "deepseek-reasoner"})


def _merge_reasoning_map(current: Any, target: dict) -> dict:
    """以官方三档口径为准合并 map；用户自定义的额外档位键保留。"""
    merged = dict(target)
    if isinstance(current, dict):
        merged.update({k: v for k, v in current.items() if k not in target})
    return merged


def _has_legacy_map(current: Any, target: dict) -> bool:
    """已有 map 里出现非官方三档值即视为旧口径（缺省键不算，避免给 anthropic 乱加）。"""
    if not isinstance(current, dict):
        return False
    return any(key in current and current.get(key) != target.get(key) for key in target)


def _migrate_model_maps(model: dict, *, openai_api: bool) -> bool:
    """把已有模型定义的旧 map 迁到官方三档口径；只动 map，不覆盖用户其它字段。

    - 内置 deepseek 模型和 OpenAI 兼容 provider 的模型：缺 map 也补默认值；
    - 其它 provider 只有在已经存在旧口径 map 时才迁移。
    """
    if not isinstance(model, dict):
        return False
    builtin = str(model.get("id") or "").strip().lower() in _DEEPSEEK_MODEL_IDS
    raw_compat = model.get("compat")
    compat = raw_compat if isinstance(raw_compat, dict) else {}
    thinking = model.get("thinkingLevelMap")
    effort = compat.get("reasoningEffortMap")
    migrate_thinking = builtin or openai_api or _has_legacy_map(thinking, PROVIDER_THINKING_LEVEL_MAP)
    migrate_effort = builtin or openai_api or _has_legacy_map(effort, PROVIDER_EFFORT_MAP)
    if not (migrate_thinking or migrate_effort):
        return False
    changed = False
    if migrate_thinking:
        target = _merge_reasoning_map(thinking, PROVIDER_THINKING_LEVEL_MAP)
        if target != thinking:
            model["thinkingLevelMap"] = target
            changed = True
    if migrate_effort:
        target = _merge_reasoning_map(effort, PROVIDER_EFFORT_MAP)
        new_compat = dict(compat)
        if target != effort:
            new_compat["reasoningEffortMap"] = target
            changed = True
        if builtin:
            # 只补缺省项：用户显式改过的 compat 键保持原样。
            for key, value in (
                ("requiresReasoningContentOnAssistantMessages", True),
                ("thinkingFormat", "deepseek"),
            ):
                if key not in new_compat:
                    new_compat[key] = value
                    changed = True
        if new_compat != compat:
            model["compat"] = new_compat
            changed = True
    return changed


def _default_deepseek_models() -> list[dict]:
    """内置链涉及的真实模型定义；加载旧配置时也用同一组定义补齐。"""
    common = {
        "input": ["text"],
        "reasoning": True,
        "thinkingLevelMap": dict(PROVIDER_THINKING_LEVEL_MAP),
        "compat": {
            "requiresReasoningContentOnAssistantMessages": True,
            "thinkingFormat": "deepseek",
            "reasoningEffortMap": dict(PROVIDER_EFFORT_MAP),
        },
    }
    flash = {
        **common,
        "id": "deepseek-flash", "name": "deepseek-flash",
        "contextWindow": 1000000, "maxTokens": 384000,
        "cost": {"input": 0.14, "output": 0.28, "cacheRead": 0.028, "cacheWrite": 0},
    }
    reasoner = {
        **json.loads(json.dumps(common)),
        "id": "deepseek-reasoner", "name": "deepseek-reasoner",
        "contextWindow": 128000, "maxTokens": 64000,
        "cost": {"input": 0.55, "output": 2.19, "cacheRead": 0.14, "cacheWrite": 0},
    }
    return [flash, reasoner]


def default_pi_models() -> dict:
    return {
        "defaultProvider": _env_pi_provider(),
        "defaultModel": _env_pi_model(),
        "providers": {
            "deepseek": {
                "baseUrl": "https://api.deepseek.com",
                "api": "openai-completions",
                "apiKey": "$DEEPSEEK_API_KEY",
                "models": _default_deepseek_models(),
            }
        },
    }


def load_pi_models() -> dict:
    path = pi_models_file()
    data = None
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8") or "{}")
        except Exception:
            loaded = None
        if isinstance(loaded, dict) and isinstance(loaded.get("providers"), dict):
            data = loaded
    if data is None:
        data = default_pi_models()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        except Exception:
            pass
    # 旧 pi-models.json 只有 flash；stall 升到 reasoner 前必须补齐定义，
    # 否则 chain 配置非空但 Pi 启动时找不到 provider/model。
    providers = data.get("providers") if isinstance(data.get("providers"), dict) else {}
    deepseek = providers.get("deepseek") if isinstance(providers.get("deepseek"), dict) else None
    if deepseek is not None:
        models = deepseek.get("models")
        if not isinstance(models, list):
            models = []
            deepseek["models"] = models
        present = {str(item.get("id") or "") for item in models if isinstance(item, dict)}
        for definition in _default_deepseek_models():
            if definition["id"] not in present:
                models.append(definition)
    # 旧 map 迁移：已有 pi-models.json（含设置页写出的模型）自动升级为官方三档口径。
    # 只改 thinkingLevelMap / compat.reasoningEffortMap，不覆盖用户其它字段。
    migrated = False
    for provider in providers.values():
        if not isinstance(provider, dict):
            continue
        models = provider.get("models")
        if not isinstance(models, list):
            continue
        openai_api = str(provider.get("api") or "").strip().lower() == _OPENAI_API
        for model in models:
            if _migrate_model_maps(model, openai_api=openai_api):
                migrated = True
    if migrated:
        try:
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        except Exception:
            pass
    data.setdefault("defaultProvider", _env_pi_provider())
    data.setdefault("defaultModel", _env_pi_model())
    return data


def pi_models_text() -> str:
    return json.dumps(load_pi_models(), ensure_ascii=False, indent=2) + "\n"


def save_pi_models_text(text: str) -> dict:
    try:
        data = json.loads(text or "")
    except Exception as e:
        raise ValueError(f"JSON 不合法：{e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("providers"), dict) or not data["providers"]:
        raise ValueError("需要包含非空 providers 对象")
    provider = str(data.get("defaultProvider") or "").strip()
    model = str(data.get("defaultModel") or "").strip()
    if not provider or not model:
        raise ValueError("需要 defaultProvider 和 defaultModel")
    if provider not in data["providers"]:
        raise ValueError("defaultProvider 不在 providers 里")
    path = pi_models_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    ensure_pi_agent_dir()
    return data


_OPENAI_API = "openai-completions"
_ANTHROPIC_API = "anthropic-messages"


def _profile_format(api: str, provider: str) -> str:
    blob = f"{api} {provider}".lower()
    return "anthropic" if "anthropic" in blob else "openai"


def _expand_api_key(raw: str | None) -> str:
    text = str(raw or "").strip().strip('"').strip("'")
    if text.startswith("$"):
        name = text[1:].strip()
        if name.startswith("{") and name.endswith("}"):
            name = name[1:-1].strip()
        if not name:
            return ""
        return str(os.environ.get(name) or "")
    return text


def _key_hint(raw: str | None) -> tuple[bool, str]:
    usable = _usable_api_key(_expand_api_key(raw))
    if not usable:
        return False, ""
    tail = usable[-4:] if len(usable) >= 4 else usable
    return True, f"…{tail}"


def llm_profile() -> dict:
    """设置页表单。只暴露格式、模型、地址和密钥是否已填，不回传密钥。"""
    data = load_pi_models()
    providers = data.get("providers") if isinstance(data.get("providers"), dict) else {}
    name = str(data.get("defaultProvider") or "").strip()
    prov = providers.get(name) if isinstance(providers.get(name), dict) else {}
    fmt = _profile_format(str(prov.get("api") or ""), name)
    base = str(prov.get("baseUrl") or "").strip()
    if not base:
        base = "https://api.anthropic.com" if fmt == "anthropic" else "https://api.openai.com/v1"
    set_, hint = _key_hint(prov.get("apiKey"))
    return {
        "format": fmt,
        "model": str(data.get("defaultModel") or "").strip(),
        "base_url": base,
        "api_key_set": set_,
        "api_key_hint": hint,
    }


def save_llm_profile(*, fmt: str, model: str, base_url: str, api_key: str) -> dict:
    """把通用表单写成 Pi 能读的 models.json。密钥留空则保留已保存的值。"""
    kind = (fmt or "").strip().lower()
    if kind not in {"openai", "anthropic"}:
        raise ValueError("格式只能是 openai 或 anthropic")
    model_id = (model or "").strip()
    if not model_id or len(model_id) > 200:
        raise ValueError("需要填写模型")
    base = (base_url or "").strip().rstrip("/")
    if not base.lower().startswith(("http://", "https://")) or " " in base:
        raise ValueError("Base URL 需要以 http:// 或 https:// 开头")
    existing = load_pi_models()
    providers = existing.get("providers") if isinstance(existing.get("providers"), dict) else {}
    current_name = str(existing.get("defaultProvider") or "").strip()
    current = providers.get(current_name) if isinstance(providers.get(current_name), dict) else {}
    key = (api_key or "").strip()
    if not key:
        key = str(current.get("apiKey") or "").strip()
    ctx, mx = 200_000, 16_384
    prev_models = current.get("models") if isinstance(current.get("models"), list) else []
    for item in prev_models:
        if not isinstance(item, dict) or str(item.get("id") or "") != model_id:
            continue
        try:
            ctx = int(item.get("contextWindow") or ctx)
            mx = int(item.get("maxTokens") or mx)
        except (TypeError, ValueError):
            pass
        break
    provider = "anthropic" if kind == "anthropic" else "openai"
    data = {
        "defaultProvider": provider,
        "defaultModel": model_id,
        "providers": {
            provider: {
                "baseUrl": base,
                "api": _ANTHROPIC_API if kind == "anthropic" else _OPENAI_API,
                "apiKey": key,
                "models": [{
                    "id": model_id,
                    "name": model_id,
                    "contextWindow": ctx,
                    "maxTokens": mx,
                    "input": ["text", "image"],
                }],
            }
        },
    }
    save_pi_models_text(json.dumps(data, ensure_ascii=False))
    return llm_profile()


def llm_probe_url(fmt: str, base_url: str) -> str:
    base = (base_url or "").strip().rstrip("/")
    if (fmt or "").strip().lower() == "anthropic":
        if base.endswith("/messages"):
            return base
        if base.endswith("/v1"):
            return base + "/messages"
        return base + "/v1/messages"
    if base.endswith("/chat/completions"):
        return base
    return base + "/chat/completions"


def _probe_reply(fmt: str, body: Any) -> str:
    if not isinstance(body, dict):
        return ""
    if fmt == "anthropic":
        content = body.get("content")
        if isinstance(content, list):
            parts = [
                str(item.get("text") or "").strip()
                for item in content
                if isinstance(item, dict)
            ]
            return " ".join(part for part in parts if part)[:200]
        return ""
    choices = body.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        message = choices[0].get("message")
        if isinstance(message, dict):
            return str(message.get("content") or "").strip()[:200]
    return ""


def _probe_error(body: Any, text: str) -> str:
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict):
            msg = str(err.get("message") or err.get("type") or "").strip()
            if msg:
                return msg[:400]
        if isinstance(err, str) and err.strip():
            return err.strip()[:400]
    return (text or "").strip()[:400]


def _redact(text: str, key: str) -> str:
    if key and key in text:
        return text.replace(key, "***")
    return text


async def probe_llm(*, fmt: str, model: str, base_url: str, api_key: str) -> dict:
    """发一条最短对话，确认地址、密钥和模型能连通。失败只返回错误文本。"""
    kind = (fmt or "").strip().lower()
    if kind not in {"openai", "anthropic"}:
        return {"ok": False, "error": "格式只能是 openai 或 anthropic"}
    model_id = (model or "").strip()
    base = (base_url or "").strip()
    if not model_id:
        return {"ok": False, "error": "需要填写模型"}
    if not base.lower().startswith(("http://", "https://")):
        return {"ok": False, "error": "Base URL 需要以 http:// 或 https:// 开头"}
    existing = load_pi_models()
    providers = existing.get("providers") if isinstance(existing.get("providers"), dict) else {}
    current_name = str(existing.get("defaultProvider") or "").strip()
    current = providers.get(current_name) if isinstance(providers.get(current_name), dict) else {}
    explicit = (api_key or "").strip()
    key = _usable_api_key(_expand_api_key(explicit or str(current.get("apiKey") or "")))
    if not key:
        return {"ok": False, "error": "未配置 API Key"}
    url = llm_probe_url(kind, base)
    import httpx

    payload: dict[str, Any] = {
        "model": model_id,
        "messages": [{"role": "user", "content": "Reply with the single word OK."}],
    }
    if kind == "anthropic":
        payload["max_tokens"] = 16
        headers = {
            "x-api-key": key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
    else:
        payload["max_tokens"] = 16
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=10.0), follow_redirects=True, trust_env=False) as client:
            resp = await client.post(url, headers=headers, json=payload)
            if (
                kind == "openai"
                and resp.status_code == 400
                and "max_tokens" in (resp.text or "")
                and "max_completion_tokens" not in payload
            ):
                payload.pop("max_tokens", None)
                payload["max_completion_tokens"] = 16
                resp = await client.post(url, headers=headers, json=payload)
    except Exception as e:
        return {"ok": False, "error": _redact(str(e), key)[:400] or "连接失败"}
    latency = int((time.perf_counter() - started) * 1000)
    try:
        body = resp.json()
    except Exception:
        body = None
    if resp.status_code >= 400:
        detail = _redact(_probe_error(body, resp.text), key)
        if not detail:
            detail = f"HTTP {resp.status_code}"
        return {"ok": False, "latency_ms": latency, "error": detail}
    reply = _probe_reply(kind, body)
    return {"ok": True, "latency_ms": latency, "model": model_id, "reply": reply}


def pi_model() -> str:
    try:
        model = str(load_pi_models().get("defaultModel") or "").strip()
        if model:
            return model
    except Exception:
        pass
    return _env_pi_model()


def pi_provider() -> str:
    try:
        provider = str(load_pi_models().get("defaultProvider") or "").strip()
        if provider:
            return provider
    except Exception:
        pass
    return _env_pi_provider()


def console_route() -> tuple[str, str]:
    """读取同一个控制台 profile 的 (provider, model)，避免跨次读取错配。"""
    try:
        data = load_pi_models()
    except Exception:
        data = {}
    provider = str(data.get("defaultProvider") or "").strip() or _env_pi_provider()
    model = str(data.get("defaultModel") or "").strip() or _env_pi_model()
    return provider, model


def console_default_provider() -> str:
    """只读控制台 pi-models.json 的 defaultProvider；缺失/损坏返回空串。

    不能调 load_pi_models()：那个函数在文件缺失时会落盘默认文件、迁移旧 map，
    而升级链的纯逻辑判定不应该有写盘副作用。文件不存在时返回空串，由调用方
    决定「未知 → 沿用旧默认」还是「未知 → 禁止」。
    """
    try:
        path = pi_models_file()
        if not path.is_file():
            return ""
        data = json.loads(path.read_text(encoding="utf-8") or "{}")
    except Exception:
        return ""
    if not isinstance(data, dict):
        return ""
    return str(data.get("defaultProvider") or "").strip()


def _legacy_model_name(name: str) -> bool:
    n = (name or "").strip().lower()
    return (not n) or n in {"sonnet", "haiku", "opus"} or n.startswith("claude")


def console_model() -> str:
    """控制台「设置 → Pi 模型」里的 defaultModel。"""
    return pi_model()


def project_model(explicit: str | None) -> str:
    """项目单独指定的模型优先；没写或仍是旧 Claude 别名时用控制台模型。"""
    raw = (explicit or "").strip()
    if raw and not _legacy_model_name(raw):
        return raw
    return console_model()


def role_model(*candidates: str | None) -> str:
    """御主 / 导出 / 蒸馏。内置 deepseek-flash 不能盖过控制台里保存的模型。"""
    chosen = console_model()
    for item in candidates:
        raw = (item or "").strip()
        if _legacy_model_name(raw):
            continue
        if raw == _BUILTIN_MODEL and chosen and chosen != _BUILTIN_MODEL:
            continue
        return raw
    return chosen


def role_route(role: str) -> tuple[str, str]:
    """按角色返回 (provider, model)；未配置返回 ("", "")。"""
    raw = str(getattr(settings, "pi_role_models", "") or "").strip()
    if not raw:
        return "", ""
    try:
        data = json.loads(raw)
    except Exception:
        return "", ""
    item = data.get(str(role or "").strip().lower()) if isinstance(data, dict) else None
    if isinstance(item, dict):
        return str(item.get("provider") or "").strip(), str(item.get("model") or "").strip()
    return "", ""


def _explicit_env_route(console_provider: str, console_model: str) -> tuple[str, str]:
    """只从真实环境读覆盖；Settings 字段默认值不是显式覆盖。

    Docker entrypoint 会写入 deepseek/deepseek-flash 作为种子。它们在控制台已有
    自定义 profile 时仍是种子，不能把控制台选择盖掉。非默认模型是非 bootstrap
    信号，此时一同注入的 deepseek provider 也按显式环境 pair 保留。
    """
    raw_model = str(
        os.environ.get("CTF_AGENT_PI_MODEL")
        or os.environ.get("CTF_AGENT_CLAUDE_MODEL")
        or ""
    ).strip()
    raw_provider = str(os.environ.get("CTF_AGENT_PI_PROVIDER") or "").strip()
    model = raw_model
    provider = raw_provider
    if model == _BUILTIN_MODEL:
        model = ""
    if provider == "deepseek" and not (raw_model and raw_model != _BUILTIN_MODEL):
        provider = ""
    if not model and not provider:
        return "", ""
    # provider-only 环境覆盖与控制台 model 组成一对；不能借用 role/project model。
    return provider or console_provider, model or console_model


def resolve_pi_route(
    role: str, current_model: str = "", current_provider: str = "",
) -> tuple[str, str]:
    """原子解析猎面路由：显式 env > 角色 > 项目/model_chain > 控制台。

    角色只给 model 时继承控制台 provider；角色只给 provider 不构成完整角色路由，
    直接落到下一层，避免把不同优先级的 provider/model 拼成不可用的一对。
    """
    console_provider, console_model = console_route()
    env_provider, env_model = _explicit_env_route(console_provider, console_model)
    if env_provider or env_model:
        return env_provider, env_model
    role_provider, role_model = role_route(role)
    if role_model:
        return role_provider or console_provider, role_model
    selected = str(current_model or "").strip()
    if selected:
        return str(current_provider or "").strip() or console_provider, selected
    return console_provider, console_model


def _gateway_on() -> bool:
    """是否启用网关改写。

    CTF_AGENT_LLM_GATEWAY=0 显式关闭 → 保持官方 https://api.deepseek.com。
    托管模式（CTF_AGENT_HOSTED=1）默认开，但 entrypoint 会先探测可达性再决定。
    """
    import os as _os
    from ..llm_gateway import hosted_enabled

    v = str(_os.environ.get("CTF_AGENT_LLM_GATEWAY") or "").strip().lower()
    if v in ("0", "false", "off", "no"):
        return False
    if v in ("1", "true", "yes", "on"):
        return True
    return hosted_enabled()


def ensure_pi_agent_dir(*, hosted: bool | None = None) -> Path:
    """保证 ~/.pi/agent 有 models.json / settings.json。托管时改写网关 baseUrl。"""
    from ..llm_gateway import (
        HOSTED_DEEPSEEK_URL, hosted_enabled, validate_hosted_gateway_url,
    )

    home = Path(os.environ.get("HOME") or "/root")
    agent = home / ".pi" / "agent"
    agent.mkdir(parents=True, exist_ok=True)
    settings_path = agent / "settings.json"
    if not settings_path.is_file():
        settings_path.write_text(
            json.dumps(
                {
                    "enableInstallTelemetry": False,
                    "defaultProjectTrust": "always",
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    else:
        try:
            data = json.loads(settings_path.read_text(encoding="utf-8") or "{}")
        except Exception:
            data = {}
        if not isinstance(data, dict):
            data = {}
        data.setdefault("enableInstallTelemetry", False)
        data["defaultProjectTrust"] = "always"
        settings_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    use_gw = hosted if hosted is not None else hosted_enabled()
    models = json.loads(json.dumps(load_pi_models()))
    # 比赛/自建网关：显式 CTF_AGENT_PI_BASE_URL 优先于托管改写
    override = ""
    try:
        from ..config import settings as _st
        override = str(getattr(_st, "pi_base_url", "") or "").strip()
    except Exception:
        override = ""
    if override:
        # 只有真正的托管环境限制为平台白名单；本地显式测试/自建网关不受影响。
        if hosted_enabled():
            override = validate_hosted_gateway_url(override)
        providers = models.get("providers") if isinstance(models.get("providers"), dict) else {}
        deepseek = providers.get("deepseek") if isinstance(providers.get("deepseek"), dict) else None
        if deepseek is not None:
            deepseek["baseUrl"] = override
    elif use_gw and _gateway_on():
        # 托管默认固定到平台指定的 /v1 网关，不探测或回退公网直连。
        base = HOSTED_DEEPSEEK_URL
        providers = models.get("providers") if isinstance(models.get("providers"), dict) else {}
        deepseek = providers.get("deepseek") if isinstance(providers.get("deepseek"), dict) else None
        if deepseek is not None:
            deepseek["baseUrl"] = base
    models_path = agent / "models.json"
    models_path.write_text(json.dumps(models, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return agent


def _child_env(*, project_id: str | None, tools: bool, role: str = "") -> dict[str, str]:
    env = dict(os.environ)
    key = llm_api_key()
    if key:
        env["DEEPSEEK_API_KEY"] = key
        env.setdefault("ANTHROPIC_AUTH_TOKEN", key)
    env["PI_TELEMETRY"] = "0"
    env["PI_SKIP_VERSION_CHECK"] = "1"
    env["PI_OFFLINE"] = "1"
    env.setdefault("PI_CODING_AGENT_DIR", str(Path(env.get("HOME") or "/root") / ".pi" / "agent"))
    if project_id:
        env["CTF_AGENT_PROJECT_ID"] = project_id
        env["CTF_AGENT_TOOLS_BASE"] = tools_base_url()
        env["CTF_AGENT_API"] = tools_base_url()
    if role:
        env["CTF_AGENT_PI_ROLE"] = str(role)
    token = (getattr(settings, "api_token", None) or "").strip()
    if token:
        env["CTF_AGENT_API_TOKEN"] = token
    for k in (
        "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
        "ALL_PROXY", "all_proxy",
    ):
        env.pop(k, None)
    return env


def _assistant_text_from_message(msg: dict | None) -> str:
    """Pi RPC 无流式时，完整助手消息在 message.content[].text。"""
    if not isinstance(msg, dict):
        return ""
    if str(msg.get("role") or "") != "assistant":
        return ""
    content = msg.get("content")
    parts: list[str] = []
    if isinstance(content, str):
        parts.append(content)
    elif isinstance(content, list):
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and str(item.get("type") or "") in ("", "text"):
                parts.append(str(item.get("text") or ""))
    return "".join(parts).strip()


# 角色/阶段的统一 reasoning 口径。保留 camelCase 名称，和 models.json 的
# reasoningEffortMap 对应；实际模型兼容映射仍由 Pi/provider 自己处理。
# 分档 reasoning（2026-12-09 按平台实测成本重排）。
#
# 实测：全 max 时 web-exploit + flag-hunt 占 85% 成本（$2.39 / 793 次调用），
# 但这两个是**执行角色**——"跑命令→看输出→再跑"，长思考不产生新证据，
# 反而把每回合拖慢（pace-24 从十几分钟变成 46 分钟）。
# 真正需要长推理的是 lead（规划决策）与 reverse/protocol-model（还原状态机），
# 它们调用次数少、占总成本只有 5%，保留 max 不影响性价比。
#
# 官方三档：minimal/low→low，medium/high→high，xhigh/max→max。
# 这里的 medium/high 在 provider 侧实际发 **high**，比 max 低一档。
reasoningEffortMap = {
    # 执行角色：够用即可，别用 max 换不来证据
    "recon": "medium",
    "flag-hunt": "medium",
    "rce-hunt": "medium",
    "lateral": "medium",
    "privesc": "medium",
    "src-hunt": "medium",
    "bypass": "medium",
    "web": "medium",
    "web-exploit": "medium",
    # 一次性/报告类：检索归纳为主
    "evolve": "medium",
    "report": "low",
    "report-export": "low",
    "finding-page": "low",
    "research": "medium",
    # 决策与深度逆向：保留 max
    "lead": "max",
    "reverse": "max",
    "protocol-model": "max",
    "supervisor": "max",
}
REASONING_EFFORT_MAP = reasoningEffortMap
_ESCALATED_STAGES = frozenset({"escalated", "escalation", "stall", "stalled", "upgrade", "upgraded"})


def reasoning_effort_for(role: str, *, stage: str = "", model: str = "") -> str:
    """返回角色在当前阶段的 thinking 档位。

    卡题升级/Reasoner 一律 max；普通角色按 reasoningEffortMap 分档
    （执行角色 medium、决策与深度逆向 max）。
    """
    r = str(role or "").strip().lower()
    s = str(stage or "").strip().lower()
    if s in _ESCALATED_STAGES or (not s and str(model or "").strip() == "deepseek-reasoner"):
        return "max"
    if r.startswith("report-"):
        return "low"
    return reasoningEffortMap.get(r, "medium")


# Pi CLI --thinking 只接受这些值；内部档 max/ultra 不在其中。
PI_THINKING_LEVELS = frozenset({"off", "minimal", "low", "medium", "high", "xhigh"})


def pi_thinking_level(value: Any, *, supports_max: bool | None = None) -> str:
    """内部 reasoning 档位 -> Pi CLI --thinking 参数。

    Pi 0.74 只认到 xhigh；Pi 1.6+ 已支持 max（帮助文本含 max）。
    因此内部 max 在旧 Pi 上翻成 xhigh，在新 Pi 上保留 max。
    PiSession.reasoning_effort 仍保留 max 原文，供日志和直连 provider 使用。
    """
    level = str(value or "").strip().lower()
    if level in ("max", "ultra"):
        if supports_max is None:
            supports_max = pi_cli_supports_max()
        return "max" if supports_max else "xhigh"
    return level


def _find_model_definition(data: dict, provider: str, model: str) -> dict:
    """在 pi-models.json 里按 provider/model 找模型定义；provider 不符再全局找。"""
    providers = (
        data.get("providers")
        if isinstance(data, dict) and isinstance(data.get("providers"), dict)
        else {}
    )
    wanted = str(model or "").strip()
    if not wanted:
        return {}
    owner = providers.get(str(provider or "").strip())
    buckets: list[dict] = []
    if isinstance(owner, dict):
        buckets.append(owner)
    for item in providers.values():
        if item is not owner and isinstance(item, dict):
            buckets.append(item)
    for bucket in buckets:
        models = bucket.get("models")
        if not isinstance(models, list):
            continue
        for definition in models:
            if (
                isinstance(definition, dict)
                and str(definition.get("id") or "").strip() == wanted
            ):
                return definition
    return {}


def model_cost_for(provider: str, model: str) -> dict:
    """按 pi-models.json 里该模型的 cost 单价取价；没配置返回空。"""
    try:
        data = load_pi_models()
    except Exception:
        return {}
    definition = _find_model_definition(data, provider, model)
    cost = definition.get("cost")
    return cost if isinstance(cost, dict) else {}


def _unit_price(cost: dict, *keys: str) -> float:
    """单价按「每百万 token」记账，换算成每 token。"""
    for key in keys:
        try:
            value = float(cost.get(key) or 0)
        except (TypeError, ValueError):
            continue
        if value:
            return value / 1_000_000.0
    return 0.0


def _usage_cost_usd(
    provider: str, model: str, *,
    inp: int = 0, out: int = 0, cache_read: int = 0, cache_write: int = 0,
    cache_miss: int | None = None,
) -> float:
    """按 pi-models 单价算本次调用成本；没有价格配置时返回 0。

    命中缓存的输入按 cacheRead 计价，未命中部分才按 input 计价。DeepSeek 的
    prompt_tokens 含缓存命中量，另有 prompt_cache_miss_tokens 可直接用。
    """
    cost = model_cost_for(provider, model)
    if not cost:
        return 0.0
    inp = max(0, int(inp or 0))
    out = max(0, int(out or 0))
    cache_read = max(0, int(cache_read or 0))
    if inp:
        cache_read = min(cache_read, inp)
    cache_write = max(0, int(cache_write or 0))
    billable_input = (
        max(0, int(cache_miss or 0)) if cache_miss is not None
        else max(0, inp - cache_read)
    )
    amount = (
        billable_input * _unit_price(cost, "input", "input_usd")
        + cache_read * _unit_price(cost, "cacheRead", "cache_read")
        + out * _unit_price(cost, "output", "output_usd")
        + cache_write * _unit_price(cost, "cacheWrite", "cache_write")
    )
    return round(amount, 9)


def _mapped_reasoning_effort(profile: dict, effort: Any) -> str | None:
    """把内部档位映射成 provider 能收的值；xhigh 绝不原样透传。

    已知 map 按表的 low/high/max 三档走；没有 map 时官方收敛：
    max/ultra（以及旧内部档 xhigh）一律发 max。
    """
    raw = str(effort or "").strip().lower()
    if not raw:
        return None
    for key in ("reasoning_effort_map", "thinking_level_map"):
        mapping = profile.get(key)
        if isinstance(mapping, dict) and raw in mapping:
            value = mapping.get(raw)
            if value is None:
                return None
            text = str(value).strip().lower()
            if not text:
                return None
            # provider 不认 xhigh；自定义 map 里写成 xhigh 也下沉到 max。
            return "max" if text == "xhigh" else text
    if raw in ("xhigh", "max", "ultra"):
        return "max"
    return raw


_REASONING_REJECT_RE = re.compile(r"reasoning[_\s-]*effort|thinking", re.IGNORECASE)
# OpenAI 兼容网关对不支持的 reasoning_effort/thinking 字段，有 400 也有 422；
# 只有这两类状态且报错指向该字段时才允许降级重试。
_REASONING_REJECT_STATUSES = frozenset({400, 422})


def _looks_like_reasoning_rejection(detail: str) -> bool:
    """HTTP 400/422 的报错是否指向 reasoning_effort / thinking 字段。"""
    return bool(_REASONING_REJECT_RE.search(str(detail or "")))


def _reasoning_attempts(profile: dict) -> list[str | None]:
    """按内部 thinking 档位给出降级序列。

    - 内部 xhigh/max/ultra：映射值（官方 max）→ high → 去掉字段；
    - low/medium/high 及其它档：映射值 → 去掉字段，**绝不**把低档静默升到 high
      （那等于替用户做了一次未经请求的思考档升级）。
    """
    effort = _mapped_reasoning_effort(profile, profile.get("reasoning_effort"))
    if effort is None:
        return [None]
    raw = str(profile.get("reasoning_effort") or "").strip().lower()
    attempts: list[str | None] = [effort]
    if raw in ("xhigh", "max", "ultra"):
        for candidate in ("high", None):
            if candidate not in attempts:
                attempts.append(candidate)
    else:
        attempts.append(None)
    return attempts


class PiSession:
    """一条 Pi RPC 进程。不续接旧对话；猎面角色可保活进程、每轮只换 instruction。"""

    def __init__(
        self,
        *,
        cwd: str,
        system_prompt: str,
        project_id: str = "",
        role: str = "lead",
        tools: bool = True,
        emit: EmitFn | None = None,
        run_id: str | None = None,
        on_activity: Callable[[], None] | None = None,
        model: str = "",
        provider: str = "",
        skill_paths: list[str] | None = None,
        stage: str = "",
        reasoning_effort: str = "",
    ) -> None:
        self.cwd = cwd
        self.system_prompt = system_prompt or ""
        self.project_id = project_id
        self.role = role
        self.tools = tools
        self.model = (model or "").strip()
        self.provider = (provider or "").strip()
        if not self.model or not self.provider:
            console_provider, console_model = console_route()
            self.model = self.model or console_model
            self.provider = self.provider or console_provider
        self.stage = str(stage or "").strip().lower()
        self.reasoning_effort = str(reasoning_effort or "").strip().lower() or reasoning_effort_for(
            self.role, stage=self.stage, model=self.model,
        )
        self.skill_paths = [
            str(Path(p).expanduser())
            for p in (skill_paths or [])
            if str(p).strip()
        ]
        self._emit = emit
        self.run_id = run_id
        self.on_activity = on_activity
        self.proc: asyncio.subprocess.Process | None = None
        self._req = 0
        self._closed = False
        self.texts: list[str] = []
        self.tool_uses = 0
        self._reader_task: asyncio.Task | None = None
        # stderr 排空任务必须留引用：裸 create_task 的返回值可能被 GC 回收，
        # 任务被静默取消，stderr 堵满管道后子进程写日志即阻塞。
        self._stderr_task: asyncio.Task | None = None
        self._settled = asyncio.Event()
        self._prompt_ok: asyncio.Future | None = None
        # 同一 RPC 进程同时只允许一个 prompt；abort/close 故意不拿这把锁。
        self._prompt_lock = asyncio.Lock()
        self._buf = b""
        self._last_text = ""
        self._last_thought = ""
        self._text_acc: list[str] = []
        self._thought_acc: list[str] = []
        # 一次性会话的 message_end 用最终消息替换对应 delta，避免重复拼接。
        self._text_delta_count = 0
        self._turn_closed = False
        self.last_prompt_at = 0.0
        # P67-F4：本会话已发出的 prompt 次数（用于主动压缩：超过 N 轮就重开会话，
        # 把结论带进新会话的 system/首条指令，而不是让上下文无限膨胀）。
        self.prompt_rounds = 0
        self.idle_turns = 0
        # usage 只来自 message_end 的 assistant 消息。totalTokens 含历史前缀，
        # 只能把最近一次值当作当前上下文水位；累加值仅用于账单，绝不能触发轮换。
        # total_tokens 保留为 cumulative_tokens 的旧别名，兼容已有调用方/测试替身。
        self.cumulative_tokens = 0
        self.total_tokens = 0
        self.last_context_tokens = 0
        self.usage_seen = False
        # 首次 token/文本/工具事件前的长思考也算活跃，不按静默 idle 误杀。
        self._thinking_active = False

    def _cmd(self) -> list[str]:
        os.makedirs(self.cwd, exist_ok=True)
        prompt_path = os.path.join(self.cwd, f".pi-system-{self.role}.txt")
        Path(prompt_path).write_text(self.system_prompt, encoding="utf-8")
        self._prompt_file = prompt_path
        cmd = [
            pi_bin(),
            "--mode", "rpc",
            "--no-session",
            "--offline",
            "--provider", self.provider or pi_provider(),
            "--model", self.model or pi_model(),
            # 内部 max/ultra -> xhigh：Pi CLI 不认 max，但日志/直连仍保留 max 语义。
            "--thinking", pi_thinking_level(self.reasoning_effort),
            "--system-prompt", "ctf-agent",
            "--append-system-prompt", prompt_path,
        ]
        if self.tools:
            ext = extension_path()
            cmd.extend([
                "--no-context-files",
                "--no-extensions", "-e", str(ext),
                "--no-skills",
                "--no-builtin-tools",
            ])
            for raw in self.skill_paths:
                p = Path(raw)
                if not p.is_absolute():
                    p = Path(self.cwd) / p
                if p.is_file() or p.is_dir():
                    cmd.extend(["--skill", str(p.resolve())])
        else:
            cmd.extend([
                "--no-tools", "--no-builtin-tools", "--no-extensions",
                "--no-skills", "--no-context-files",
            ])
        return cmd

    async def start(self, *, deadline: float | None = None) -> None:
        ensure_pi_agent_dir()
        cmd = self._cmd()
        await wait_spawn_slot(project_id=self.project_id, role=self.role, deadline=deadline)
        try:
            remain: float | None = None
            if deadline is not None:
                remain = float(deadline) - time.monotonic()
                if remain <= 0:
                    raise TimeoutError("pi subprocess spawn exceeded the shared deadline")
            spawn = asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=self.cwd,
                env=_child_env(project_id=self.project_id or None, tools=self.tools, role=self.role),
                start_new_session=True,
            )
            if remain is None:
                self.proc = await spawn
            else:
                self.proc = await asyncio.wait_for(spawn, timeout=remain)
        except BaseException:
            # 超时/取消也必须释放 wait_spawn_slot 的预约，避免永久占槽。
            note_spawn_failed(project_id=self.project_id, role=self.role)
            raise
        if self.proc and self.proc.pid:
            note_spawned(self.proc.pid, project_id=self.project_id, role=self.role)
        else:
            note_spawn_failed(project_id=self.project_id, role=self.role)
        self._closed = False
        self._reader_task = asyncio.create_task(self._read_loop())
        self._stderr_task = asyncio.create_task(self._drain_stderr())

    async def _drain_stderr(self) -> None:
        if not self.proc or not self.proc.stderr:
            return
        err_path = os.path.join(self.cwd, "logs")
        try:
            os.makedirs(err_path, exist_ok=True)
            f = open(os.path.join(err_path, f"pi-{self.role}.err.log"), "ab")
        except OSError:
            f = None
        try:
            while True:
                chunk = await self.proc.stderr.read(4096)
                if not chunk:
                    break
                if f:
                    f.write(chunk)
                    f.flush()
                text = chunk.decode("utf-8", "replace").strip()
                if (
                    "Unknown option" in text
                    or "unknown option" in text.lower()
                    or "Failed to load extension" in text
                ):
                    await self._emit_safe(
                        "log",
                        {"level": "error",
                         "message": f"Pi 启动失败：{text[:300]}"},
                    )
        finally:
            if f:
                f.close()

    async def _read_loop(self) -> None:
        assert self.proc and self.proc.stdout
        try:
            while True:
                chunk = await self.proc.stdout.read(65536)
                if not chunk:
                    break
                self._buf += chunk
                while True:
                    i = self._buf.find(b"\n")
                    if i < 0:
                        break
                    raw = self._buf[:i]
                    self._buf = self._buf[i + 1:]
                    if raw.endswith(b"\r"):
                        raw = raw[:-1]
                    if not raw.strip():
                        continue
                    try:
                        event = json.loads(raw.decode("utf-8", errors="replace"))
                    except Exception:
                        continue
                    if isinstance(event, dict):
                        await self._on_event(event)
        finally:
            self._settled.set()
            if self._prompt_ok and not self._prompt_ok.done():
                self._prompt_ok.set_result(False)

    async def _note_usage(self, msg: dict, typ: str) -> None:
        """P49-5：把 pi 返回的 usage 落库（此前全仓 0 采集，token 成本无从验收）。

        pi 的 assistant message 带 `usage: {input,output,cacheRead,cacheWrite,totalTokens,cost}`。
        只认 `message_end` 的 assistant 消息 —— `turn_end`/`agent_end` 会重复同一条消息。
        """
        if typ != "message_end" or not isinstance(msg, dict):
            return
        if str(msg.get("role") or "") != "assistant":
            return
        u = msg.get("usage")
        if not isinstance(u, dict):
            return

        def _f(v) -> float:
            try:
                return float(v or 0)
            except (TypeError, ValueError):
                return 0.0

        inp, out = _f(u.get("input")), _f(u.get("output"))
        cr, cw = _f(u.get("cacheRead")), _f(u.get("cacheWrite"))
        details = u.get("prompt_tokens_details")
        if not cr and isinstance(details, dict):
            cr = _f(details.get("cached_tokens"))
        if not cr:
            cr = _f(u.get("prompt_cache_hit_tokens")) or _f(u.get("cache_read"))
        total = _f(u.get("totalTokens")) or _f(u.get("total_tokens")) or (inp + out)
        if not (inp or out or cr or cw or total):
            return
        self.usage_seen = True
        previous = int(
            getattr(self, "cumulative_tokens", None)
            if getattr(self, "cumulative_tokens", None) is not None
            else (getattr(self, "total_tokens", 0) or 0)
        )
        self.cumulative_tokens = previous + max(0, int(total))
        self.total_tokens = self.cumulative_tokens
        # totalTokens 是这一条 assistant 消息看到的整段上下文（含历史前缀）。
        # 最近值描述当前 KV 窗口；previous + total 只是账单口径，不能拿来轮换。
        self.last_context_tokens = max(0, int(total))
        cost = u.get("cost") if isinstance(u.get("cost"), dict) else {}
        cost_usd = round(
            sum(_f(cost.get(k)) for k in ("input", "output", "cacheRead", "cacheWrite")),
            6,
        )
        if cost_usd <= 0:
            # Pi/provider 没回 cost 时按 pi-models.json 的单价补算，避免恒 0。
            cost_usd = round(_usage_cost_usd(
                str(getattr(self, "provider", "") or ""),
                str(getattr(self, "model", "") or ""),
                inp=int(inp), out=int(out), cache_read=int(cr), cache_write=int(cw),
            ), 6)
        await self._emit_safe("usage", {
            "role": self.role,
            "provider": str(getattr(self, "provider", "") or ""),
            "model": str(getattr(self, "model", "") or ""),
            "input": int(inp), "output": int(out),
            "cache_read": int(cr), "cache_write": int(cw),
            # 旧字段保持本次消息口径；新增字段显式区分累计账单和当前窗口。
            "total": int(total),
            "cumulative_tokens": self.cumulative_tokens,
            "last_context_tokens": self.last_context_tokens,
            "cost_usd": cost_usd,
        })

    def _review_beat_for(self, typ: str, event: dict) -> None:
        """复核进程把当前动作写进任务，页面才能看出是不是还活着。不含参数。"""
        jid = str(getattr(self, "review_job_id", "") or "")
        if not jid:
            return
        detail = ""
        if typ == "message_update":
            ev = event.get("assistantMessageEvent") or {}
            et = str(ev.get("type") or "")
            if et in ("text_delta", "text_end", "thinking_delta", "thinking_end"):
                detail = "模型生成中"
            elif et == "toolcall_start":
                name = str(ev.get("toolName") or "").strip()
                detail = f"正在调用 {name}" if name else "正在调用工具"
        elif typ == "tool_execution_start":
            name = str(event.get("toolName") or event.get("name") or "").strip()
            detail = f"正在调用 {name}" if name else "正在调用工具"
        elif typ == "compaction_start":
            detail = "正在压缩上下文"
        if not detail:
            return
        try:
            from ..review.jobs import note_review_beat
            note_review_beat(jid, detail)
        except Exception:
            pass

    async def _on_event(self, event: dict) -> None:
        typ = str(event.get("type") or "")
        if typ == "response":
            fut = self._prompt_ok
            if fut and not fut.done() and str(event.get("command") or "") == "prompt":
                fut.set_result(bool(event.get("success")))
            return
        if self.on_activity:
            try:
                self.on_activity()
            except Exception:
                pass
        self._review_beat_for(typ, event)
        if typ == "agent_settled":
            self._thinking_active = False
            await self._flush_streams()
            self._settled.set()
            return
        if typ in ("message_end", "turn_end"):
            msg = event.get("message") if isinstance(event.get("message"), dict) else {}
            # 用户 prompt 的 message_end 回显后才开始长推理，不能提前解除保护。
            if typ == "turn_end" or str(msg.get("role") or "") == "assistant":
                self._thinking_active = False
            await self._flush_streams()
            await self._note_usage(msg, typ)
            # 用户回显的 message_end 不能当收工，否则会 abort 掉还没生成的助手回复。
            if not self.tools and str(msg.get("role") or "") == "assistant":
                text = _assistant_text_from_message(msg)
                delta_count = self._text_delta_count
                self._text_delta_count = 0
                if text and delta_count:
                    # texts 里尾部恰好是这条助手消息的 delta；最终完整消息只留一份。
                    del self.texts[-delta_count:]
                if text and (not self.texts or self.texts[-1] != text):
                    self.texts.append(text)
                stop = str(msg.get("stopReason") or "")
                if stop != "aborted":
                    self._settled.set()
            return
        if typ == "agent_end" and not event.get("willRetry"):
            if not self.tools:
                await self._flush_streams()
                for item in event.get("messages") or []:
                    text = _assistant_text_from_message(item if isinstance(item, dict) else None)
                    if text and (not self.texts or self.texts[-1] != text):
                        self.texts.append(text)
                self._settled.set()
            return
        if typ == "message_update":
            ev = event.get("assistantMessageEvent") or {}
            et = str(ev.get("type") or "")
            if et == "text_delta":
                self._thinking_active = False
                d = str(ev.get("delta") or "")
                if d:
                    self.texts.append(d)
                    self._text_delta_count += 1
                    self._text_acc.append(d)
            elif et == "text_end":
                # 一段文本结束并不等于 assistant 终态；后续工具/下一段推理前仍可能静默。
                self._thinking_active = True
                content = str(ev.get("content") or "")
                await self._flush_text(content)
            elif et == "thinking_delta":
                self._thinking_active = True
                d = str(ev.get("delta") or "")
                if d:
                    self._thought_acc.append(d)
            elif et == "thinking_end":
                content = str(ev.get("content") or "")
                await self._flush_thought(content)
            elif et == "toolcall_start":
                self._thinking_active = False
                await self._flush_streams()
                name = str(ev.get("toolName") or "")
                if name and name.lower() not in _GRAPH_TOOLS:
                    self.tool_uses += 1
                    await self._emit_safe("tool", {"tool": name, "role": self.role})
            return
        if typ == "tool_execution_start":
            self._thinking_active = False
            name = str(event.get("toolName") or event.get("name") or "")
            if name.lower() in _GRAPH_TOOLS:
                self.tool_uses += 1
            return
        if typ == "tool_execution_end":
            # 工具结果返回模型后，下一轮内部推理也可能没有 delta。
            self._thinking_active = True
            return
        if typ == "compaction_start":
            await self._emit_safe(
                "log",
                {"level": "info", "message": "Pi 上下文接近上限，正在自动压缩。"},
            )

    async def _flush_text(self, content: str = "") -> None:
        text = (content or "".join(self._text_acc)).strip()
        self._text_acc = []
        if text and text != self._last_text:
            self._last_text = text
            await self._emit_safe("text", {"text": text[:8000], "role": self.role})
            if (
                not getattr(self, "_turn_closed", False)
                and self.role not in ONESHOT_ROLES
                and role_wrote_turn_done(text, role=self.role)
            ):
                self._turn_closed = True
                who = "从者" if self.role == "lead" else f"工人 {self.role}"
                await self._emit_safe(
                    "log",
                    {"level": "info",
                     "message": f"{who}已写本轮收尾，结束该会话以让御主开口。"},
                )
                await self.abort()

    async def _flush_thought(self, content: str = "") -> None:
        text = (content or "".join(self._thought_acc)).strip()
        self._thought_acc = []
        if text and text != self._last_thought:
            self._last_thought = text
            await self._emit_safe(
                "thought",
                {"message": text[:8000], "kind": "reasoning", "role": self.role},
            )

    async def _flush_streams(self) -> None:
        await self._flush_thought()
        await self._flush_text()

    async def _emit_safe(self, kind: str, payload: dict) -> None:
        if not self._emit or not self.project_id:
            return
        try:
            await self._emit(self.project_id, kind, payload, run_id=self.run_id)
        except TypeError:
            try:
                await self._emit(self.project_id, kind, payload)
            except Exception:
                pass
        except Exception:
            pass

    async def _send(self, obj: dict, *, deadline: float | None = None) -> None:
        if not self.proc or not self.proc.stdin or self.proc.stdin.is_closing():
            raise RuntimeError("pi rpc stdin closed")
        self.proc.stdin.write((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))
        if deadline is None:
            await self.proc.stdin.drain()
            return
        remain = float(deadline) - time.monotonic()
        if remain <= 0:
            raise TimeoutError("pi rpc stdin drain exceeded the shared deadline")
        await asyncio.wait_for(self.proc.stdin.drain(), timeout=remain)

    def alive(self) -> bool:
        if self._closed or not self.proc:
            return False
        return self.proc.returncode is None

    async def prompt(
        self, message: str, *, timeout: float = 0, deadline: float | None = None,
    ) -> str:
        # run_turn 的角色池已有串行语义；这里 fail-fast，不让第二个调用者排队后
        # 重置第一轮 texts/_settled/_prompt_ok，也不与它交叉写 prompt stdin。
        if self._prompt_lock.locked():
            raise RuntimeError("pi session busy")
        async with self._prompt_lock:
            if self._closed:
                raise RuntimeError("pi rpc session closed")
            wait = float(timeout or 0)
            prompt_deadline = (
                float(deadline) if deadline is not None
                else (time.monotonic() + wait if wait > 0 else None)
            )
            if prompt_deadline is not None and prompt_deadline <= time.monotonic():
                raise TimeoutError("pi prompt exceeded the shared deadline")
            self.texts = []
            self._text_acc = []
            self._thought_acc = []
            self._text_delta_count = 0
            self._last_text = ""
            self._last_thought = ""
            self._settled = asyncio.Event()
            self._turn_closed = False
            self.last_prompt_at = time.monotonic()
            self.idle_turns = 0
            # ACK 后可能长时间只有模型内部推理，没有任何 RPC delta。
            # 在首个文本/工具/终态事件前都视为长思考，而非 idle worker。
            self._thinking_active = True
            loop = asyncio.get_running_loop()
            self._prompt_ok = loop.create_future()
            self._req += 1
            self.prompt_rounds = int(self.prompt_rounds or 0) + 1
            await self._send(
                {"id": f"p{self._req}", "type": "prompt", "message": message},
                deadline=prompt_deadline,
            )
            ack_wait = 30.0
            if prompt_deadline is not None:
                ack_wait = min(ack_wait, prompt_deadline - time.monotonic())
                if ack_wait <= 0:
                    await self.abort()
                    raise TimeoutError("pi prompt ACK exceeded the shared deadline")
            try:
                # shield：ACK 等待超时后 abort 仍能完成原 future，唤醒其它观察者。
                ack_ok = bool(await asyncio.wait_for(
                    asyncio.shield(self._prompt_ok), timeout=ack_wait,
                ))
            except TimeoutError as e:
                await self.abort()
                raise TimeoutError("pi prompt ACK timeout") from e
            if not ack_ok:
                # ACK 拒绝是终态：tools/no-tools 都不得再无限等 agent_settled。
                raise RuntimeError("pi prompt rejected: ACK success=false")
            try:
                await self._wait_settled(wait, deadline=prompt_deadline)
            except TimeoutError:
                text = "".join(self.texts).strip()
                await self.abort()
                if text:
                    return text
                raise
            return "".join(self.texts).strip()

    def _pulse_review(self) -> None:
        jid = str(getattr(self, "review_job_id", "") or "")
        if not jid:
            return
        try:
            from ..review.jobs import pulse_review
            pulse_review(jid)
        except Exception:
            pass

    async def _wait_settled(
        self, wait: float, *, deadline: float | None = None,
    ) -> None:
        """等模型时每 8 秒报一次活。进程没了就立刻失败，不把静默当成卡死。"""
        if deadline is None and wait > 0:
            deadline = time.monotonic() + wait
        while not self._settled.is_set():
            self._pulse_review()
            if not self.alive():
                raise RuntimeError("pi process exited")
            slice_s = 8.0
            if deadline is not None:
                remain = float(deadline) - time.monotonic()
                if remain <= 0:
                    raise TimeoutError
                slice_s = min(slice_s, remain)
            try:
                await asyncio.wait_for(self._settled.wait(), timeout=slice_s)
                return
            except TimeoutError:
                if not self.alive():
                    raise RuntimeError("pi process exited")
                if deadline is not None and time.monotonic() >= deadline:
                    raise TimeoutError

    async def abort(self) -> None:
        self._thinking_active = False
        try:
            await self._send({"type": "abort"})
        except Exception:
            pass
        try:
            self._settled.set()
        except Exception:
            pass
        fut = self._prompt_ok
        if fut is not None and not fut.done():
            fut.set_result(False)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            await self._flush_streams()
        except Exception:
            pass
        proc = self.proc
        pid = proc.pid if proc else None
        try:
            await self.abort()
        except Exception:
            pass
        if proc and proc.stdin and not proc.stdin.is_closing():
            try:
                proc.stdin.close()
            except Exception:
                pass
        if pid:
            _kill_tree(pid, sig=signal.SIGTERM)
        if proc and proc.returncode is None:
            try:
                await asyncio.wait_for(proc.wait(), timeout=4)
            except Exception:
                if pid:
                    _kill_tree(pid, sig=signal.SIGKILL)
                    for extra in _scan_pi_pids(project_id=self.project_id, role=self.role):
                        _kill_tree(extra, sig=signal.SIGKILL)
                try:
                    if proc:
                        proc.kill()
                except Exception:
                    pass
                try:
                    if proc:
                        await asyncio.wait_for(proc.wait(), timeout=1)
                except Exception:
                    pass
        if self._reader_task and not self._reader_task.done():
            self._reader_task.cancel()
        if self._stderr_task and not self._stderr_task.done():
            self._stderr_task.cancel()
        if pid and _pid_alive(pid):
            _kill_tree(pid, sig=signal.SIGKILL)
            await asyncio.sleep(0.08)
        if not _untrack_dead(pid) and pid:
            # 仍活着：留在 _LIVE，计数诚实；再按环境变量扫一轮
            for extra in _scan_pi_pids(project_id=self.project_id, role=self.role):
                _kill_tree(extra, sig=signal.SIGKILL)
            await asyncio.sleep(0.05)
            _untrack_dead(pid)
        self.proc = None
        _notify_spawn()


_GRAPH_TOOLS = frozenset({
    "run_cmd", "http_request", "add_node", "add_edge", "report_finding",
    "report_shell", "report_pivot_capability", "propose_intents",
    "resolve_intent", "mark_honeypot", "note", "report_flag", "request_hint",
    "note_scan_coverage",
})


_SHARED_HTTP_CLIENT = None
# (loop, scope, client)：client 绑定创建它的事件循环。asyncio.run 结束后旧循环关闭，
# 绝不能把旧 client 复用到新循环（httpx 连接池会抛 Event loop is closed）。
_SHARED_HTTP_CLIENT_STATE: tuple[Any, str, Any] | None = None


def _running_loop() -> Any:
    try:
        return asyncio.get_running_loop()
    except RuntimeError:
        return None


def _llm_http_scope() -> str:
    """托管/平台网关走平台出口；direct 是本地直连。scope 决定 trust_env 与复用。"""
    try:
        from ..llm_gateway import hosted_enabled
        if hosted_enabled():
            return "hosted"
    except Exception:
        pass
    try:
        if _gateway_on():
            return "gateway"
    except Exception:
        pass
    return "direct"


def _llm_http_trust_env(scope: str) -> bool:
    """托管/网关恒不认环境代理；本地直连按配置尊重 HTTP(S)_PROXY。"""
    if scope != "direct":
        return False
    try:
        return bool(getattr(settings, "pi_trust_env", True))
    except Exception:
        return True


def _retire_shared_http_client(client: Any, loop: Any) -> None:
    """换循环/换 scope 时尽力关掉旧 client；关不掉也不能影响新请求。"""
    if client is None or bool(getattr(client, "is_closed", False)):
        return
    try:
        aclose = getattr(client, "aclose", None)
        if aclose is None:
            return
        if loop is not None and loop.is_running() and not loop.is_closed():
            loop.create_task(aclose())
    except Exception:
        pass


def _shared_llm_http_client():
    """进程级共享客户端，但按「当前事件循环 + 出口 scope」绑定。

    - 同一循环内复用，避免每条 oneshot 查询都新建连接池；
    - asyncio.run 换循环后重建，绝不复用已关闭循环上的 client；
    - hosted/gateway 与 direct 不能共用 client，否则 trust_env 会串（破出口 scope）。
    """
    global _SHARED_HTTP_CLIENT, _SHARED_HTTP_CLIENT_STATE
    import httpx

    loop = _running_loop()
    scope = _llm_http_scope()
    client = _SHARED_HTTP_CLIENT
    state = _SHARED_HTTP_CLIENT_STATE
    bound = state if isinstance(state, tuple) and len(state) == 3 else None
    if bound is not None and bound[2] is not client:
        bound = None
    # 测试/调用方直接替换了 _SHARED_HTTP_CLIENT：视为注入，绑定当前循环后复用。
    if bound is None and client is not None and not bool(getattr(client, "is_closed", False)):
        bound = (loop, scope, client)
        _SHARED_HTTP_CLIENT_STATE = bound
    reuse = (
        client is not None
        and bound is not None
        and not bool(getattr(client, "is_closed", False))
        and bound[0] is loop
        and bound[1] == scope
    )
    if reuse:
        return client
    _retire_shared_http_client(client, bound[0] if bound else None)
    client = httpx.AsyncClient(
        follow_redirects=True,
        trust_env=_llm_http_trust_env(scope),
        timeout=None,
    )
    _SHARED_HTTP_CLIENT = client
    _SHARED_HTTP_CLIENT_STATE = (loop, scope, client)
    return client


def _openai_query_profile(role: str, model: str | None) -> dict | None:
    """解析 OpenAI-completions 直连 profile；其它格式保留原 Pi RPC 通路。"""
    data = load_pi_models()
    requested = str(model or "").strip() or str(data.get("defaultModel") or "").strip()
    chain_provider = DEFAULT_MODEL_PROVIDER if requested in DEFAULT_MODEL_CHAIN else ""
    provider, selected = resolve_pi_route(
        role, requested, current_provider=chain_provider,
    )
    providers = data.get("providers") if isinstance(data.get("providers"), dict) else {}
    profile = providers.get(provider) if isinstance(providers.get(provider), dict) else None
    if not provider or not selected or profile is None:
        return None
    api = str(profile.get("api") or "").strip().lower()
    if api != _OPENAI_API:
        return None

    from ..llm_gateway import (
        HOSTED_DEEPSEEK_URL,
        hosted_enabled,
        rewrite_llm_url_for_gateway,
        validate_hosted_gateway_url,
    )

    base = str(profile.get("baseUrl") or "").strip().rstrip("/")
    override = str(getattr(settings, "pi_base_url", "") or "").strip()
    hosted = hosted_enabled()
    if override and provider == "deepseek":
        base = validate_hosted_gateway_url(override) if hosted else override.rstrip("/")
    elif hosted and _gateway_on():
        # 托管白名单只固定 DeepSeek；其它 provider 仍由原 Pi 配置处理。
        if provider != "deepseek":
            return None
        base = HOSTED_DEEPSEEK_URL
    elif _gateway_on():
        base = rewrite_llm_url_for_gateway(base)
    if not base.lower().startswith(("http://", "https://")) or " " in base:
        raise ValueError("OpenAI Base URL 需要以 http:// 或 https:// 开头")

    key = _usable_api_key(_expand_api_key(profile.get("apiKey")))
    if not key and provider == str(data.get("defaultProvider") or "").strip():
        key = llm_api_key()
    if not key:
        raise RuntimeError(llm_key_missing_message())
    definition = _find_model_definition(data, provider, selected)
    compat = definition.get("compat") if isinstance(definition.get("compat"), dict) else {}
    return {
        "provider": provider, "model": selected, "api_key": key,
        "url": llm_probe_url("openai", base),
        "reasoning_effort": reasoning_effort_for(role, model=selected),
        # Pi models.json 的映射已收敛到 provider 三档：minimal/low→low、
        # medium/high→high、xhigh/max/ultra→max。
        "thinking_level_map": definition.get("thinkingLevelMap"),
        "reasoning_effort_map": compat.get("reasoningEffortMap"),
    }


def _openai_content(body: dict) -> str:
    choices = body.get("choices") if isinstance(body, dict) else None
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise RuntimeError("pi rpc direct query returned no choices")
    message = choices[0].get("message")
    if not isinstance(message, dict):
        raise RuntimeError("pi rpc direct query returned no message")
    content = message.get("content")
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        return "".join(
            str(item.get("text") or "")
            for item in content
            if isinstance(item, dict) and str(item.get("type") or "text") == "text"
        ).strip()
    return ""


async def _emit_openai_usage(
    emit: EmitFn | None, project_id: str, *, role: str, provider: str, model: str,
    usage: dict,
) -> None:
    if not emit or not project_id or not isinstance(usage, dict):
        return

    def _int(value) -> int:
        try:
            return max(0, int(value or 0))
        except (TypeError, ValueError):
            return 0

    inp = _int(usage.get("prompt_tokens", usage.get("input")))
    out = _int(usage.get("completion_tokens", usage.get("output")))
    total = _int(usage.get("total_tokens", usage.get("totalTokens"))) or inp + out
    details = usage.get("prompt_tokens_details")
    cached = _int(details.get("cached_tokens")) if isinstance(details, dict) else 0
    # DeepSeek / 部分网关用 prompt_cache_hit_tokens 报缓存命中，不能只看 OpenAI details。
    cached = (
        cached
        or _int(usage.get("prompt_cache_hit_tokens"))
        or _int(usage.get("cacheRead"))
    )
    cache_miss = _int(usage.get("prompt_cache_miss_tokens"))
    if not (inp or out or total or cached):
        return
    cost_usd = _usage_cost_usd(
        provider, model, inp=inp, out=out, cache_read=cached, cache_write=0,
        cache_miss=cache_miss or None,
    )
    payload = {
        "role": role, "provider": provider, "model": model,
        "input": inp, "output": out, "cache_read": cached, "cache_write": 0,
        "total": total, "cumulative_tokens": total, "last_context_tokens": total,
        "cost_usd": round(cost_usd, 6),
    }
    try:
        await emit(project_id, "usage", payload, run_id=None)
    except TypeError:
        try:
            await emit(project_id, "usage", payload)
        except Exception:
            pass
    except Exception:
        pass


async def _query_openai(
    *, system_prompt: str, user_prompt: str, timeout: float,
    profile: dict, role: str, project_id: str, emit: EmitFn | None,
) -> str:
    import httpx

    total = max(0.0, float(timeout if timeout is not None else 90))
    deadline = time.monotonic() + total
    remain = deadline - time.monotonic()
    if remain <= 0:
        raise TimeoutError("pi prompt exceeded the shared deadline")
    base_payload = {
        "model": profile["model"],
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "stream": False,
    }
    headers = {
        "Authorization": f"Bearer {profile['api_key']}",
        "Content-Type": "application/json",
    }
    # 内部最高档 max/ultra 直连 provider 发 max；HTTP 400/422 明确指向
    # reasoning_effort/thinking 时：max 依次降级 high → 去掉字段各重试一次；
    # low/medium/high 失败则直接去掉字段（不把低档静默升到 high）。
    # 其它 400/422 立即上抛，不吞错误。
    attempts = _reasoning_attempts(profile)

    response = None
    body: Any = None
    json_ok = True
    status = 0
    for index, candidate in enumerate(attempts):
        payload = dict(base_payload)
        if candidate:
            payload["reasoning_effort"] = candidate
        remain = deadline - time.monotonic()
        if remain <= 0:
            raise TimeoutError("pi prompt exceeded the shared deadline")
        try:
            response = await asyncio.wait_for(
                _shared_llm_http_client().post(
                    profile["url"], headers=headers, json=payload, timeout=remain,
                ),
                timeout=remain,
            )
        except (TimeoutError, httpx.TimeoutException) as e:
            raise TimeoutError("pi prompt exceeded the shared deadline") from e
        except httpx.HTTPError as e:
            # 保留原 RPC 连接失败会进入上层重试的异常语义。
            raise RuntimeError(f"pi rpc direct query connection failed: {e}") from e

        status = int(getattr(response, "status_code", 0) or 0)
        try:
            body = response.json()
            json_ok = True
        except Exception:
            body = None
            json_ok = False
        if status not in _REASONING_REJECT_STATUSES or index + 1 >= len(attempts):
            break
        detail = _redact(
            _probe_error(body, getattr(response, "text", "")), profile["api_key"],
        )
        if not _looks_like_reasoning_rejection(detail):
            break

    if status >= 400:
        detail = _redact(
            _probe_error(body, getattr(response, "text", "")), profile["api_key"],
        )
        raise RuntimeError(
            f"pi rpc direct query HTTP {status}: {detail or 'request failed'}"
        )
    if not json_ok or body is None:
        raise RuntimeError("pi rpc direct query returned invalid JSON")
    if not isinstance(body, dict):
        raise RuntimeError("pi rpc direct query returned a non-object JSON response")
    # 重试链路成功后仍要记 usage（否则降级后的调用在账上不可见）。
    await _emit_openai_usage(
        emit, project_id, role=role, provider=profile["provider"],
        model=profile["model"], usage=body.get("usage") or {},
    )
    return _openai_content(body)


async def _query_text_via_pi(
    *, system_prompt: str, user_prompt: str, cwd: str | None,
    timeout: float, tools: bool, model: str | None, role: str,
    project_id: str, emit: EmitFn | None,
) -> str:
    """工具会话及非 OpenAI-completions profile 的原有 RPC 通路。"""
    total = max(0.0, float(timeout if timeout is not None else 90))
    deadline = time.monotonic() + total
    work = cwd or str(settings.data_dir)
    os.makedirs(work, exist_ok=True)
    sess = PiSession(
        cwd=work,
        system_prompt=system_prompt,
        tools=tools,
        role=(role or "oneshot").strip() or "oneshot",
        model=(model or role_route(role)[1] or "").strip(),
        provider=(role_route(role)[0] or "").strip(),
        project_id=project_id or "",
        emit=emit,
    )
    try:
        await sess.start(deadline=deadline)
        remain = max(0.0, deadline - time.monotonic())
        return await sess.prompt(user_prompt, timeout=remain, deadline=deadline)
    finally:
        await sess.close()


async def query_text(
    *,
    system_prompt: str,
    user_prompt: str,
    cwd: str | None = None,
    timeout: float = 90,
    tools: bool = False,
    model: str | None = None,
    role: str = "oneshot",
    project_id: str = "",
    emit: EmitFn | None = None,
) -> str:
    """无工具 OpenAI 查询走共享 HTTP；工具会话仍走 Pi RPC。"""
    role = (role or "oneshot").strip() or "oneshot"
    if not tools:
        profile = _openai_query_profile(role, model)
        if profile is not None:
            return await _query_openai(
                system_prompt=system_prompt, user_prompt=user_prompt,
                timeout=timeout, profile=profile, role=role,
                project_id=project_id or "", emit=emit,
            )
    return await _query_text_via_pi(
        system_prompt=system_prompt, user_prompt=user_prompt, cwd=cwd,
        timeout=timeout, tools=tools, model=model, role=role,
        project_id=project_id or "", emit=emit,
    )
