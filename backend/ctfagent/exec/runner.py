
"""在工作目录执行一条 shell 命令。"""
from __future__ import annotations

import asyncio
import os
import re
import signal
import time
from dataclasses import dataclass

from ..config import settings
from .guard import Guard, GuardDecision

_LIVE_CMDS: dict[int, str] = {}

# P51：run_cmd 子进程绝不继承的密钥。托管里这些变量在父进程 env 里
# （DEEPSEEK_API_KEY / BENCHMARK_TOKEN 由平台注入），子进程 os.environ.copy()
# 会让 agent 一条 `env` 就拿到平台 token —— 能读题单、能代替它提交。
_SECRET_ENV_KEYS = (
    "DEEPSEEK_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "BENCHMARK_TOKEN",
    "BENCHMARK_BASE_URL",
    "CTF_AGENT_ADMIN_PASSWORD",
    "CTF_AGENT_BENCHMARK_TOKEN",
)
# 带前缀的变体（CTF_AGENT_BENCHMARK_BASE_URL 等）也要一起剥掉
_SECRET_ENV_MARKERS = (
    "DEEPSEEK_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "BENCHMARK_TOKEN",
    "BENCHMARK_BASE_URL",
    "ADMIN_PASSWORD",
)


def _is_secret_env(name: str) -> bool:
    up = str(name or "").upper()
    return any(m in up for m in _SECRET_ENV_MARKERS)


def kill_cmds_for_project(project_id: str) -> int:
    """停猎时杀掉本项目仍在跑的 shell（start_new_session，取消 await 会漏）。"""
    want = (project_id or "").strip()
    if not want:
        return 0
    n = 0
    for pid, owner in list(_LIVE_CMDS.items()):
        if owner != want:
            continue
        try:
            os.killpg(pid, signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        _LIVE_CMDS.pop(pid, None)
        n += 1
    return n


_PROXY_ENV_KEYS = (
    "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
    "ALL_PROXY", "all_proxy", "no_proxy", "NO_PROXY",
)


@dataclass
class CmdResult:
    exit_code: int
    stdout: str
    stderr: str
    blocked: bool = False
    reason: str = ""
    category: str = ""
    duration: float = 0.0
    # P33 失败信号结构化：让 agent 第一轮就知道「为什么失败」，
    # 不再把 373 次 502 全烧在同一个上游挂掉的反代上（P14 数据）。
    # infra    基础设施故障（502/503/504/超时/连接拒绝）→ 别再用同法重试，先修通道/换入口
    # filtered 被 WAF/过滤器拦（403 + 拦截页特征、waf/blocked 字样）→ 换编码/通道，不是换 payload
    # auth     认证门挡住（401/403 + 登录页特征）→ 先过身份门再谈利用
    # exploit  真打到了但利用失败（有目标响应正文）→ 这才是该迭代 payload 的情形
    # ok       正常返回
    failure_class: str = ""
    partial_output: str = ""  # 超时/中断时已产出的 stdout（部分结果也可能是线索）


# 基础设施/传输层噪声：与 memory/faildistill.is_infra_failure 同源，
# 这里本地复制一份避免循环导入（exec 不该反向依赖 memory）。
_INFRA_RE = re.compile(
    r"(?i)(502|503|504|bad gateway|service unavailable|gateway time-?out|"
    r"connection refused|connection reset|connection aborted|timed? ?out|"
    r"no route to host|network is unreachable|temporary failure in name resolution|"
    r"could not resolve|name or service not known)"
)
# WAF/过滤器拦截特征：403 里的拦截页 + 显式拦截字样。
_FILTERED_RE = re.compile(
    r"(?i)(waf|web application firewall|mod_security|modsecurity|"
    r"request blocked|access denied by|forbidden by|blocked by|"
    r"not acceptable|illegal request|malicious|attack detected|"
    r"安全狗|云锁|护卫神|创宇盾|安全策略|拦截|违规)"
)
# 认证门特征：401 / 登录页 / 会话失效。
_AUTH_RE = re.compile(
    r"(?i)(401|unauthorized|authentication required|login required|"
    r"please log in|session expired|invalid session|"
    r"未登录|请先登录|登录已过期|需要认证|身份验证)"
)
# 简单 HTTP 状态码提取（curl -i / -w 输出里的标准行）。
_HTTP_STATUS_RE = re.compile(r"(?m)^HTTP/\d(?:\.\d)?\s+(\d{3})\b")


def classify_failure(exit_code: int, stdout: str, stderr: str, *,
                     blocked: bool = False, timeout: bool = False) -> str:
    """把一次命令执行结果归类成失败语义，供 agent 决定下一步。

    判据只用 stdout/stderr/exit_code，不看题名/题号（与能力索引同纪律）。
    优先级：blocked（守卫拦）> infra（通道/上游挂）> filtered（WAF 拦）
            > auth（身份门）> exploit（打到但失败）> ok。
    """
    if blocked:
        return "guard"
    if timeout:
        return "infra"
    blob = f"{stdout or ''}\n{stderr or ''}"
    status = ""
    m = _HTTP_STATUS_RE.search(blob)
    if m:
        status = m.group(1)
    # infra 优先：502/超时/连接拒绝意味着根本没打到目标，换 payload 无意义。
    if _INFRA_RE.search(blob) or status in ("502", "503", "504"):
        return "infra"
    # filtered：403 + WAF 特征。裸 403（无特征）也可能是权限门，先看 auth。
    filtered = bool(_FILTERED_RE.search(blob))
    auth = bool(_AUTH_RE.search(blob)) or status in ("401",)
    if filtered and status in ("403", "406", "501", ""):
        return "filtered"
    if filtered and not auth:
        return "filtered"
    if auth or status in ("401",):
        return "auth"
    # 裸 403（无 WAF 特征）按 auth 处理：大概率是权限/路径门。
    if status == "403" and not filtered:
        return "auth"
    if int(exit_code or 0) != 0:
        # 非零退出但没有基础设施/拦截特征 → 真打到了但失败。
        return "exploit"
    return "ok"


async def run_shell(
    command: str,
    *,
    cwd: str,
    guard: Guard,
    timeout: int | None = None,
    extra_env: dict[str, str] | None = None,
    project_id: str | None = None,
) -> CmdResult:
    decision: GuardDecision = guard.check_command(command)
    if not decision.allow:
        return CmdResult(
            exit_code=-1, stdout="", stderr="",
            blocked=True, reason=decision.reason, category=decision.category,
        )
    if timeout is None:
        limit = int(getattr(settings, "cmd_timeout", 0) or 0)
    else:
        try:
            limit = int(timeout)
        except (TypeError, ValueError):
            limit = int(getattr(settings, "cmd_timeout", 0) or 0)
    t0 = time.monotonic()
    env = None
    if extra_env or project_id:
        from ..objective import objective_allows_flag
        if extra_env and objective_allows_flag(getattr(guard, "objective", None)):
            extra_env = None
    # P51：子进程环境永远不带密钥。
    # 实测：托管里 BENCHMARK_TOKEN / DEEPSEEK_API_KEY 在父进程 env 里，
    # 而 run_cmd 是 os.environ.copy() → agent 一条 `env` 就能读到平台 token。
    if env is None:
        env = os.environ.copy()
    for _k in [k for k in list(env) if _is_secret_env(k)]:
        env.pop(_k, None)
    if extra_env:
        env.update(extra_env)
    if project_id:
        env["CTF_AGENT_PROJECT_ID"] = str(project_id)
    if extra_env:
        try:
            from ..proxy.enforce import proxy_url_from_env, wrap_proxychains
            from ..proxy.pool import pool as _proxy_pool
            chain = _proxy_pool.pick_chain(8)
            px = proxy_url_from_env(extra_env)
            if px and px not in chain:
                chain = [px, *[u for u in chain if u != px]]
            if chain:
                command = wrap_proxychains(command, chain)
                for k in _PROXY_ENV_KEYS:
                    env.pop(k, None)
        except FileNotFoundError as e:
            return CmdResult(
                exit_code=-1, stdout="", stderr=str(e),
                blocked=True,
                reason="红队/SRC 需要 proxychains4 才能强制走代理，本机未安装。",
                category="proxy",
                duration=time.monotonic() - t0,
            )
        except Exception as e:
            return CmdResult(
                exit_code=-1, stdout="", stderr=str(e),
                blocked=True,
                reason=f"无法套上出口代理：{e}",
                category="proxy",
                duration=time.monotonic() - t0,
            )
    # P35-1：curl 观测接线。把 shim 目录前置进 PATH 并指定本题 trace 文件。
    # 只作用于 run_cmd 子进程；任何异常都静默跳过，绝不影响命令本身。
    if env is not None and project_id:
        try:
            from ..config import settings as _st_trace
            _trace_on = bool(getattr(_st_trace, "http_trace_enabled", True))
        except Exception:
            _trace_on = True
        if _trace_on:
            try:
                from ..http_trace import ensure_shim, trace_path
                _shim = ensure_shim()
                if _shim:
                    env["CTF_AGENT_SHIM_DIR"] = _shim
                    _path_env = env.get("PATH") or (
                        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
                    )
                    env["PATH"] = _shim + os.pathsep + _path_env
                    env["CTF_AGENT_HTTP_TRACE"] = str(trace_path(project_id))
            except Exception:
                pass
    try:
        proc = await asyncio.create_subprocess_shell(
            command,
            cwd=cwd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            start_new_session=True,
        )
        if proc.pid and project_id:
            _LIVE_CMDS[int(proc.pid)] = str(project_id)
        # P33：用独立 reader task 持续收集 stdout/stderr 字节。
        # proc.communicate() 一旦被 wait_for 取消就拿不到已产出的部分输出，
        # 而「超时前已 echo 出的 banner / 已扫到的行」恰恰是判断
        # 「通道慢 vs 目标 hang」的关键线索，不能丢。
        _out_buf = bytearray()
        _err_buf = bytearray()

        async def _drain(stream, buf):
            try:
                while True:
                    chunk = await stream.read(65536)
                    if not chunk:
                        break
                    buf.extend(chunk)
            except Exception:
                pass

        readers = [
            asyncio.ensure_future(_drain(proc.stdout, _out_buf)),
            asyncio.ensure_future(_drain(proc.stderr, _err_buf)),
        ]
        try:
            if limit <= 0:
                await proc.wait()
            else:
                await asyncio.wait_for(proc.wait(), timeout=limit)
            await asyncio.gather(*readers, return_exceptions=True)
        except asyncio.CancelledError:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            for r in readers:
                r.cancel()
            await asyncio.gather(*readers, return_exceptions=True)
            try:
                await proc.wait()
            except Exception:
                pass
            raise
        except asyncio.TimeoutError:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            for r in readers:
                r.cancel()
            await asyncio.gather(*readers, return_exceptions=True)
            try:
                await proc.wait()
            except Exception:
                pass
            partial = bytes(_out_buf).decode("utf-8", "replace")
            return CmdResult(
                exit_code=-1, stdout=partial, stderr=f"timeout after {limit}s",
                duration=time.monotonic() - t0,
                failure_class="infra", partial_output=partial,
            )
        _out = bytes(_out_buf).decode("utf-8", "replace")
        _err = bytes(_err_buf).decode("utf-8", "replace")
        return CmdResult(
            exit_code=int(proc.returncode or 0),
            stdout=_out,
            stderr=_err,
            duration=round(time.monotonic() - t0, 2),
            failure_class=classify_failure(int(proc.returncode or 0), _out, _err),
        )
    except asyncio.CancelledError:
        raise
    except Exception as e:
        _e = str(e)
        return CmdResult(
            exit_code=-1, stdout="", stderr=_e,
            duration=time.monotonic() - t0,
            failure_class=classify_failure(-1, "", _e),
        )
    finally:
        if "proc" in locals() and getattr(proc, "pid", None):
            _LIVE_CMDS.pop(int(proc.pid), None)
