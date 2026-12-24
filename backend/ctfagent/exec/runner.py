
"""在工作目录执行一条 shell 命令。"""
from __future__ import annotations

import asyncio
import os
import re
import signal
import tempfile
import time
from dataclasses import dataclass, field

from ..config import settings
from .guard import Guard, GuardDecision

_LIVE_CMDS: dict[int, str] = {}

# P1 命令输出资源保护。配置只在本模块解析，避免把执行器耦合到全局 Settings。
# 两个上限都是「每流」：stdout 与 stderr 各自计数，互不占额度。
_DEFAULT_CMD_MAX_BUFFER_BYTES = 4 * 1024 * 1024
_DEFAULT_CMD_MAX_OUTPUT_BYTES = 64 * 1024 * 1024
_CMD_MAX_BUFFER_ENV = "CTF_AGENT_CMD_MAX_BUFFER_BYTES"
_CMD_MAX_OUTPUT_ENV = "CTF_AGENT_CMD_MAX_OUTPUT_BYTES"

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


def wrap_command_error(command: str) -> str:
    """wrap_up 的 run_cmd 本地门禁；复用 research 的保守只读命令白名单。

    延迟导入避免 ``agents.context -> runner -> agents.tools`` 的导入环。
    任何门禁加载/解析异常都 fail closed，不能在收尾阶段退化成任意 shell。
    """
    try:
        from ..agents.tools import research_command_error
        denied = research_command_error(str(command or ""))
    except Exception:
        return "wrap_up 只读收尾：命令门禁不可用，本地拒绝执行"
    if denied:
        return "wrap_up 只读收尾：仅允许单条无害本地读取/版本核对命令；未执行"
    return ""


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
    # P1：只有内存缓冲溢出/硬限触发时才有落盘路径；普通命令保持空字符串。
    # 使用绝对路径，run_cmd 调用方不需要猜测 cwd 或临时目录。
    raw_stdout_path: str = ""
    raw_stderr_path: str = ""
    # 内存截断与硬限均为结构化信息；普通完成为 {}，兼容既有调用方。
    output_limit: dict[str, object] = field(default_factory=dict)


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


def _positive_env_int(name: str, default: int) -> int:
    """读取正整数资源上限；空值、非数字和非正数都回到安全默认值。"""
    try:
        value = int(str(os.environ.get(name, "")).strip())
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


class _StreamCapture:
    """单流的有界内存预览 + 懒落盘原始字节。

    未超过内存上限时只使用原行为的 bytearray，不创建目录或文件。首次超过后，
    后续每次 read 都同步写入 O_EXCL/mode=0600 的临时文件，并只保留 head/tail。
    硬上限按已接受的原始字节计算，最后一个 chunk 也只写到上限为止。
    """

    def __init__(self, name: str, cwd: str, memory_limit: int, hard_limit: int) -> None:
        self.name = name
        self.cwd = cwd
        self.memory_limit = memory_limit
        self.hard_limit = hard_limit
        self.raw_path = ""
        self.total_bytes = 0
        self.hard_limited = False
        self.write_error = ""
        self._raw_fd: int | None = None
        self._buf = bytearray()
        self._head = b""
        self._tail = bytearray()
        # head/tail 平分内存预算；limit=1 时全部留给 tail。
        self._head_limit = memory_limit // 2
        self._tail_limit = memory_limit - self._head_limit

    @property
    def preview_bytes(self) -> int:
        return len(self._buf) + len(self._head) + len(self._tail)

    def _open_raw(self) -> None:
        """优先放项目 raw/，失败时退回系统安全临时目录。"""
        last_error: OSError | None = None
        for directory in (os.path.join(self.cwd, "raw"), None):
            try:
                if directory is not None:
                    os.makedirs(directory, mode=0o700, exist_ok=True)
                fd, path = tempfile.mkstemp(
                    prefix=f"ctfagent-{self.name}-", suffix=".log", dir=directory,
                )
                self._raw_fd = fd
                self.raw_path = path
                return
            except OSError as exc:
                last_error = exc
        raise OSError(f"cannot create raw {self.name} capture: {last_error}")

    def _write_raw(self, data) -> None:
        """无用户态缓冲地完整写入，reader 返回前即可供外部读取。"""
        if self._raw_fd is None:
            raise OSError(f"raw {self.name} capture is not open")
        view = memoryview(data)
        try:
            while view:
                try:
                    written = os.write(self._raw_fd, view)
                except InterruptedError:
                    continue
                if written <= 0:
                    raise OSError(f"short write to raw {self.name} capture")
                view = view[written:]
        finally:
            view.release()

    def _spill(self) -> None:
        if self.raw_path:
            return
        self._open_raw()
        try:
            self._write_raw(self._buf)
        except Exception:
            self.close()
            raise
        self._head = bytes(self._buf[:self._head_limit])
        if self._tail_limit:
            # hard_limit 可以小于 memory_limit；短 buffer 的头尾不能重复计数。
            tail_start = max(len(self._head), len(self._buf) - self._tail_limit)
            self._tail = bytearray(self._buf[tail_start:])
        else:
            self._tail = bytearray()
        # 重新赋值而不是 clear()，明确释放原大 buffer 的容量。
        self._buf = bytearray()

    def _append_preview(self, data: bytes) -> None:
        # 首个 read 就可能超过内存上限，当前 chunk 也必须参与 head 初始化。
        missing = self._head_limit - len(self._head)
        if missing > 0:
            self._head += bytes(data[:missing])
            data = data[missing:]
        self._append_tail(data)

    def _append_tail(self, data: bytes) -> None:
        if not self._tail_limit:
            return
        self._tail.extend(data)
        excess = len(self._tail) - self._tail_limit
        if excess > 0:
            del self._tail[:excess]

    def feed(self, chunk: bytes) -> bool:
        """消费一块输出；返回 False 表示必须终止进程组。"""
        if not chunk:
            return True
        if self.hard_limited or self.write_error:
            return False
        remaining = max(0, self.hard_limit - self.total_bytes)
        data = chunk[:remaining]
        try:
            if not self.raw_path and len(self._buf) + len(data) > self.memory_limit:
                self._spill()
            if self.raw_path:
                self._write_raw(data)
                self._append_preview(data)
            else:
                self._buf.extend(data)
        except OSError as exc:
            # 无法继续保存证据比继续无界输出更危险，按资源硬停处理并显式报错。
            self.write_error = str(exc)
            self.close()
            return False
        self.total_bytes += len(data)
        if len(data) < len(chunk) or self.total_bytes >= self.hard_limit:
            self.hard_limited = True
            # 即使 hard_limit < memory_limit，硬限事件也必须留下文件证据。
            if not self.raw_path:
                try:
                    self._spill()
                except OSError as exc:
                    self.write_error = str(exc)
                    self.close()
            return False
        return True

    def close(self) -> None:
        fd, self._raw_fd = self._raw_fd, None
        if fd is None:
            return
        try:
            os.close(fd)
        except OSError as exc:
            if not self.write_error:
                self.write_error = str(exc)

    def text(self) -> str:
        if not self.raw_path:
            return bytes(self._buf).decode("utf-8", "replace")
        head = bytes(self._head)
        tail = bytes(self._tail)
        omitted = max(0, self.total_bytes - len(head) - len(tail))
        if self.hard_limited:
            state = (
                f"HARD LIMIT {self.hard_limit} bytes reached; process group killed; "
                f"raw file truncated at {self.total_bytes} bytes"
            )
        elif self.write_error:
            state = f"raw capture error: {self.write_error}"
        else:
            state = "raw file complete"
        marker = (
            f"\n...[ctf-agent {self.name}: bounded head/tail preview; "
            f"{omitted} captured bytes omitted from preview; raw={self.raw_path}; {state}]...\n"
        )
        return head.decode("utf-8", "replace") + marker + tail.decode("utf-8", "replace")


def _output_limit_info(
    captures: tuple[_StreamCapture, _StreamCapture],
    memory_limit: int,
    hard_limit: int,
) -> dict[str, object]:
    """生成可直接 JSON 序列化的限制元数据；无溢出不增加任何信息。"""
    if not any(c.raw_path or c.hard_limited or c.write_error for c in captures):
        return {}
    hard = next((c for c in captures if c.hard_limited), None)
    failed = next((c for c in captures if c.write_error), None)
    trigger = hard or failed
    kind = "hard" if hard is not None else ("error" if failed is not None else "memory")
    streams: dict[str, object] = {}
    raw_files: dict[str, str] = {}
    for capture in captures:
        if capture.raw_path:
            raw_files[capture.name] = capture.raw_path
        streams[capture.name] = {
            "captured_bytes": capture.total_bytes,
            "preview_bytes": capture.preview_bytes,
            "memory_truncated": bool(capture.raw_path),
            "hard_truncated": capture.hard_limited,
            "omitted_from_preview_bytes": max(0, capture.total_bytes - capture.preview_bytes),
            "raw_path": capture.raw_path,
            "raw_complete": (
                bool(capture.raw_path and not capture.hard_limited and not capture.write_error)
                if capture.raw_path else None
            ),
            "write_error": capture.write_error,
        }
    info: dict[str, object] = {
        "kind": kind,
        "stream": trigger.name if trigger is not None else "",
        "terminated": trigger is not None,
        "memory_limit_bytes": memory_limit,
        "hard_limit_bytes": hard_limit,
        "raw_files": raw_files,
        "streams": streams,
    }
    if hard is not None:
        info["message"] = (
            f"output_limit: {hard.name} reached the {hard.hard_limit}-byte per-stream "
            f"hard limit; process group killed; partial output retained; raw file "
            f"truncated at {hard.total_bytes} bytes: {hard.raw_path or 'unavailable'}"
        )
    elif failed is not None:
        info["message"] = (
            f"output_limit: cannot preserve raw {failed.name}; process group killed: "
            f"{failed.write_error}"
        )
    return info


# 长任务识别：扫描/爆破/编译/求解类命令默认走更长预算。
# 只匹配命令名，不读取脚本内容，避免把普通 solve.py 当长任务。
_LONG_TASK_RE = re.compile(
    r"(?i)(?:(?<![a-z0-9])(?:z3|angr|fscan|nmap|masscan|rustscan|naabu|subfinder|amass|"
    r"sqlmap|ffuf|gobuster|dirsearch|feroxbuster|nuclei|nikto|wpscan|dirb|wfuzz|"
    r"hydra|medusa|hashcat|john|enum4linux|crackmapexec|smbmap|"
    r"ropgadget|ropper|ropchain|cmake|ninja|make|gcc|clang|cargo|rustc|"
    r"javac|mvn|gradle)(?![a-z0-9])|"
    r"(?<![a-z0-9])(?:g\+\+|clang\+\+)(?![a-z0-9])|"
    r"\b(?:import\s+(?:z3|angr)|from\s+angr\s+import|ROP\s*\(|"
    r"(?:cargo|go|npm|pnpm|yarn)\s+(?:build|compile)|"
    r"python\d*\s+setup\.py\s+build)\b)"
)


def is_long_command(command: str) -> bool:
    """保守识别已知长计算/扫描/爆破/编译；不读脚本内容，不把普通 solve.py 当长任务。"""
    return bool(_LONG_TASK_RE.search(str(command or "")))


def _setting_seconds(name: str, default: float) -> float:
    """读取秒级预算；缺失/非法回默认值，负值按 0（等于关闭）。"""
    raw = getattr(settings, name, default)
    if raw is None:
        return float(default)
    try:
        value = float(raw)
    except (TypeError, ValueError, OverflowError):
        return float(default)
    return max(0.0, value)


def _class_soft_timeout(command: str) -> float:
    """命令类默认的「无活动」秒数：普通 cmd_timeout=90s，长任务 1800s。0=关闭。"""
    if is_long_command(command):
        return _setting_seconds("cmd_long_timeout", 1800.0)
    return _setting_seconds("cmd_timeout", 90.0)


def _class_wall_timeout(command: str) -> float:
    """命令类默认的总墙钟秒数：普通 cmd_wall_timeout=600s，长任务 1800s。0=关闭。

    与无活动软超时彻底分开：stdout/stderr 或进程组 CPU 心跳只能续期软超时，
    绝不能把总墙钟往后推——心跳永远受这个 class wall 约束。
    """
    if is_long_command(command):
        return _setting_seconds("cmd_long_wall_timeout", 1800.0)
    return _setting_seconds("cmd_wall_timeout", 600.0)


def _explicit_timeout(timeout: int | float | None) -> float | None:
    """解析调用方显式 timeout；None/非法返回 None，负值归 0（不限）。"""
    if timeout is None:
        return None
    try:
        return max(0.0, float(timeout))
    except (TypeError, ValueError, OverflowError):
        return None


def resolve_timeout(command: str, timeout: int | float | None = None) -> float:
    """返回无活动软超时秒数。

    未给显式 timeout 时用命令类默认（普通 90s / 长任务 1800s）；显式值
    （包括 0=不限）同时覆盖软超时与总墙钟，见 resolve_wall_timeout。
    """
    explicit = _explicit_timeout(timeout)
    if explicit is not None:
        return explicit
    return _class_soft_timeout(command)


def resolve_wall_timeout(command: str, timeout: int | float | None = None) -> float:
    """返回总墙钟硬上限秒数；0 表示不限。

    默认与命令类绑定（普通 600s / 长任务 1800s），从子进程启动起算：进程
    只要还活着，即使 stdout/进程组 CPU 一直续期软超时，到顶也必须终止整组。
    显式 timeout 是调用方给出的总预算，直接作为总上限（可收紧也可放宽）；
    显式 0 与软超时一致表示全程不限。心跳不能延长 class wall。
    """
    explicit = _explicit_timeout(timeout)
    if explicit is not None:
        return explicit
    return _class_wall_timeout(command)


def _process_group_cpu_ticks(pgid: int) -> int:
    """读取本进程组 CPU jiffies；只把真实计算活动当心跳，存活本身不续期。"""
    if os.name != "posix" or not pgid:
        return 0
    total = 0
    try:
        names = os.listdir("/proc")
    except OSError:
        return 0
    for name in names:
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as f:
                raw = f.read(4096)
            # comm 可含空格；最后一个 ')' 之后才是 state/ppid/pgrp/...。
            rest = raw[raw.rfind(b")") + 2:].split()
            if len(rest) > 12 and int(rest[2]) == int(pgid):
                total += int(rest[11]) + int(rest[12])
        except (OSError, ValueError, IndexError):
            continue
    return total


def _signal_process_group(proc, sig: int) -> None:
    """只信号 run_shell 用 start_new_session 创建的组，绝不按命令名跨项目杀。"""
    pid = int(getattr(proc, "pid", 0) or 0)
    if pid <= 0:
        return
    try:
        os.killpg(pid, sig)
        return
    except ProcessLookupError:
        return
    except OSError:
        pass
    try:
        proc.send_signal(sig)
    except (ProcessLookupError, OSError):
        pass


async def _terminate_process_group(proc, grace: float = 1.0) -> None:
    """软/墙钟到顶先 TERM 整组，随后确保整个子进程组被 KILL 并回收 leader。"""
    # leader 已退出时组内仍可能有孙进程；TERM 也必须发给整组。
    _signal_process_group(proc, signal.SIGTERM)
    if getattr(proc, "returncode", None) is None:
        try:
            await asyncio.wait_for(asyncio.shield(proc.wait()), timeout=max(0.05, grace))
        except (asyncio.TimeoutError, OSError):
            pass
    # leader 可能先退、孙进程仍握着管道；组清理不能以 leader 状态为准。
    _signal_process_group(proc, signal.SIGKILL)
    try:
        await asyncio.wait_for(asyncio.shield(proc.wait()), timeout=2.0)
    except (asyncio.TimeoutError, OSError):
        pass


class _WallClockTimeout(Exception):
    """总墙钟到顶：与「无活动」软超时区分，输出不同的错误。"""


async def run_shell(
    command: str,
    *,
    cwd: str,
    guard: Guard,
    timeout: int | float | None = None,
    extra_env: dict[str, str] | None = None,
    project_id: str | None = None,
    activity_callback=None,
) -> CmdResult:
    decision: GuardDecision = guard.check_command(command)
    if not decision.allow:
        return CmdResult(
            exit_code=-1, stdout="", stderr="",
            blocked=True, reason=decision.reason, category=decision.category,
        )
    if bool(getattr(guard, "wrap_read_only", False)):
        denied = wrap_command_error(command)
        if denied:
            return CmdResult(
                exit_code=-1, stdout="", stderr=denied,
                blocked=True, reason=denied, category="wrap_read_only",
                failure_class="guard",
            )
    limit = resolve_timeout(command, timeout)
    hard_limit = resolve_wall_timeout(command, timeout)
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
        from ..process_reaper import mark_env
        env = mark_env(project_id, env)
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
        # P1：reader 本身承担资源闸门，不能等进程结束后才交给 outsum 截断。
        _memory_limit = _positive_env_int(
            _CMD_MAX_BUFFER_ENV, _DEFAULT_CMD_MAX_BUFFER_BYTES,
        )
        _hard_limit = _positive_env_int(
            _CMD_MAX_OUTPUT_ENV, _DEFAULT_CMD_MAX_OUTPUT_BYTES,
        )
        _out_cap = _StreamCapture("stdout", cwd, _memory_limit, _hard_limit)
        _err_cap = _StreamCapture("stderr", cwd, _memory_limit, _hard_limit)
        _output_stop = False
        _last_activity = time.monotonic()

        def _beat() -> None:
            nonlocal _last_activity
            _last_activity = time.monotonic()
            if callable(activity_callback):
                try:
                    activity_callback()
                except Exception:
                    pass

        def _kill_for_output_limit() -> None:
            nonlocal _output_stop
            if _output_stop:
                return
            _output_stop = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass

        async def _drain(stream, capture: _StreamCapture):
            try:
                while True:
                    chunk = await stream.read(65536)
                    if not chunk:
                        break
                    _beat()
                    if not capture.feed(chunk):
                        _kill_for_output_limit()
                        break
            except Exception:
                pass
            finally:
                capture.close()

        readers = [
            asyncio.ensure_future(_drain(proc.stdout, _out_cap)),
            asyncio.ensure_future(_drain(proc.stderr, _err_cap)),
        ]
        proc_wait = asyncio.ensure_future(proc.wait())
        _last_cpu = _process_group_cpu_ticks(int(proc.pid or 0))
        _poll_base = limit if limit > 0 else hard_limit
        _poll = min(1.0, max(0.05, _poll_base / 4.0)) if _poll_base > 0 else 1.0
        try:
            while True:
                now_mono = time.monotonic()
                # 总墙钟先判：即使 stdout/CPU 一直续期软超时，也不能超过类上限。
                if hard_limit > 0 and (now_mono - t0) >= hard_limit:
                    raise _WallClockTimeout
                remaining = None
                if limit > 0:
                    remaining = limit - (now_mono - _last_activity)
                    if remaining <= 0:
                        raise asyncio.TimeoutError
                if limit <= 0 and hard_limit <= 0:
                    await proc_wait
                    break
                waiting = {r for r in readers if not r.done()}
                if not proc_wait.done():
                    waiting.add(proc_wait)
                if not waiting:
                    break
                slice_wait = _poll
                if remaining is not None:
                    slice_wait = min(slice_wait, remaining)
                if hard_limit > 0:
                    slice_wait = min(
                        slice_wait, max(0.0, hard_limit - (now_mono - t0)),
                    )
                await asyncio.wait(waiting, timeout=slice_wait)
                if proc_wait.done() and all(r.done() for r in readers):
                    break
                # shell leader 已退出但后台孙进程仍握着管道时，继续受同一无活动
                # 超时约束；不能在 gather(readers) 上无限挂住。
                # 静默求解器/编译器没有 stdout 也可能在高速计算。CPU jiffies
                # 变化才是活动心跳；sleep/死锁/挂死连接不会借此无限续期。
                cpu = await asyncio.to_thread(
                    _process_group_cpu_ticks, int(proc.pid or 0),
                )
                # 只有 jiffies 增长才算活动：进程组内孙进程退出会让组总 ticks
                # 变小，这种下降必须当成噪声，否则「烧 CPU → 退出」能无限续期。
                if cpu > _last_cpu:
                    _last_cpu = cpu
                    _beat()
                elif cpu < _last_cpu:
                    # 只重设基线、不心跳：后续真实计算仍按增量续期。
                    _last_cpu = cpu
            await asyncio.gather(*readers, return_exceptions=True)
        except asyncio.CancelledError:
            _signal_process_group(proc, signal.SIGKILL)
            for r in readers:
                r.cancel()
            await asyncio.gather(*readers, return_exceptions=True)
            try:
                await proc.wait()
            except Exception:
                pass
            raise
        except (asyncio.TimeoutError, _WallClockTimeout) as exc:
            try:
                grace = float(getattr(settings, "cmd_kill_grace_sec", 1.0) or 0)
            except (TypeError, ValueError):
                grace = 1.0
            # 两条路都先 TERM 整组、再 KILL 整组；输出在 kill 前已由 reader 收进
            # 有界 capture，kill 后还要再等 reader 排空最多 2s，不能丢部分证据。
            await _terminate_process_group(proc, grace)
            try:
                await asyncio.wait_for(
                    asyncio.gather(*readers, return_exceptions=True), timeout=2.0,
                )
            except Exception:
                for r in readers:
                    r.cancel()
                await asyncio.gather(*readers, return_exceptions=True)
            partial = _out_cap.text()
            partial_err = _err_cap.text()
            if isinstance(exc, _WallClockTimeout):
                # 保留 "timeout after Ns" 前缀：既有 hop_auth/失败归因都按它识别
                # 传输超时；括号里再区分「总墙钟到顶」而不是无活动。
                detail = (
                    f"timeout after {hard_limit:g}s "
                    f"(wall-clock hard limit: activity cannot extend it; "
                    f"process group killed)"
                )
            else:
                detail = f"timeout after {limit:g}s"
            stderr = f"{partial_err}\n{detail}" if partial_err else detail
            return CmdResult(
                exit_code=-1, stdout=partial, stderr=stderr,
                duration=time.monotonic() - t0,
                failure_class="infra", partial_output=partial,
                raw_stdout_path=_out_cap.raw_path,
                raw_stderr_path=_err_cap.raw_path,
                output_limit=_output_limit_info(
                    (_out_cap, _err_cap), _memory_limit, _hard_limit,
                ),
            )
        finally:
            if not proc_wait.done():
                proc_wait.cancel()
                await asyncio.gather(proc_wait, return_exceptions=True)
        _out = _out_cap.text()
        _err = _err_cap.text()
        _limit_info = _output_limit_info(
            (_out_cap, _err_cap), _memory_limit, _hard_limit,
        )
        if _limit_info.get("kind") in ("hard", "error"):
            message = str(_limit_info.get("message") or "output_limit")
            _limit_info["process_group_id"] = int(proc.pid or 0)
            _limit_info["process_returncode"] = int(proc.returncode or 0)
            if _err:
                _err += "\n" + message
            else:
                _err = message
            return CmdResult(
                exit_code=-1,
                stdout=_out,
                stderr=_err,
                reason=message,
                category="output_limit",
                duration=round(time.monotonic() - t0, 2),
                failure_class="output_limit",
                partial_output=_out,
                raw_stdout_path=_out_cap.raw_path,
                raw_stderr_path=_err_cap.raw_path,
                output_limit=_limit_info,
            )
        return CmdResult(
            exit_code=int(proc.returncode or 0),
            stdout=_out,
            stderr=_err,
            duration=round(time.monotonic() - t0, 2),
            failure_class=classify_failure(int(proc.returncode or 0), _out, _err),
            raw_stdout_path=_out_cap.raw_path,
            raw_stderr_path=_err_cap.raw_path,
            output_limit=_limit_info,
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
