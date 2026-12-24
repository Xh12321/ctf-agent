"""受控、一次性 HTTP OOB 回调会话。

只记录一个带正确随机 token 的 HTTP 请求，然后退出；不转发流量、不是开放代理。
监听只允许回环或本机/显式授权的私网地址，拒绝通配与公网监听。父进程负责
30 秒默认超时和进程组清理，子进程把有界原始回调写入工作区证据目录。
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
import re
import secrets
import signal
import socket
import socketserver
import sys
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

DEFAULT_TIMEOUT = 30.0
MIN_TIMEOUT = 0.1
MAX_TIMEOUT = 300.0
MAX_BODY_BYTES = 16_384
MAX_EVIDENCE_BODY = 8_192
MAX_EVIDENCE_BYTES = 64_000
MAX_HEADERS = 20
MAX_RESULT_CHARS = 14_000
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_ACTIVE = {"starting", "listening"}


class OOBError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _clip(value: Any, limit: int) -> str:
    text = str(value or "")
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 80)] + f"\n...[OOB 输出有界：原 {len(text)} 字符，已截断]"


def _token(value: Any, *, generate: bool = False) -> str:
    if generate and value in (None, ""):
        return secrets.token_urlsafe(24)
    token = str(value or "")
    if not _TOKEN_RE.fullmatch(token):
        raise OOBError("bad_token", "token 必须为 16-128 位字母/数字/_/-；start 留空可安全随机生成")
    return token


def _timeout(value: Any) -> float:
    if value in (None, ""):
        return DEFAULT_TIMEOUT
    if isinstance(value, bool):
        raise OOBError("bad_timeout", "timeout 必须是有限秒数")
    try:
        seconds = float(value)
    except (TypeError, ValueError, OverflowError):
        raise OOBError("bad_timeout", "timeout 必须是有限秒数") from None
    if not (MIN_TIMEOUT <= seconds <= MAX_TIMEOUT):
        raise OOBError("bad_timeout", f"timeout 必须在 {MIN_TIMEOUT:g}-{MAX_TIMEOUT:g} 秒之间")
    return seconds


def _port(value: Any) -> int:
    if value in (None, ""):
        return 0
    if isinstance(value, bool):
        raise OOBError("bad_port", "port 必须是 0-65535 的整数（0=自动分配）")
    try:
        port = int(value)
    except (TypeError, ValueError, OverflowError):
        raise OOBError("bad_port", "port 必须是 0-65535 的整数（0=自动分配）") from None
    if str(value).strip() not in (str(port), "") and not isinstance(value, int):
        raise OOBError("bad_port", "port 必须是整数，不接受小数或混合字符")
    if not 0 <= port <= 65535:
        raise OOBError("bad_port", "port 必须在 0-65535；0 表示由系统分配空闲端口")
    return port


def _explicit_bind_hosts(ctx: Any) -> set[str]:
    project = getattr(ctx, "project", None) or {}
    cfg = project.get("config") if isinstance(project, dict) else {}
    if not isinstance(cfg, dict):
        return set()
    raw = cfg.get("oob_bind_hosts") or cfg.get("oob_listen_hosts") or []
    if isinstance(raw, str):
        raw = re.split(r"[,\s]+", raw)
    return {str(x).strip().lower().strip("[]") for x in raw if str(x).strip()}


def validate_listen(ctx: Any, host: Any = "127.0.0.1", port: Any = 0) -> tuple[str, int]:
    """验证具体监听地址；不做主机名 DNS 解析，不开放公网/通配监听。"""
    raw = str(host or "127.0.0.1").strip().lower()
    if raw == "localhost":
        raw = "127.0.0.1"
    raw = raw.strip("[]")
    if not raw or len(raw) > 128 or re.search(r"[\s/\x00]", raw):
        raise OOBError("bad_listen", "listen host 非法")
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        raise OOBError(
            "bad_listen", "监听地址必须是 localhost 或具体 IP；不解析域名，避免授权歧义",
        ) from None
    if ip.is_unspecified:
        raise OOBError("wildcard_listen", "拒绝 0.0.0.0/:: 通配监听；只能绑定一个本机具体地址")
    if ip.is_multicast or ip.is_reserved or not (ip.is_loopback or ip.is_private or ip.is_link_local):
        raise OOBError("public_listen", "拒绝公网或非单播私网监听；OOB 不支持跨公网开放服务")
    if not ip.is_loopback:
        try:
            from .scope import local_self_hosts
        except ImportError:  # 子进程按文件路径启动时没有包上下文
            def local_self_hosts() -> set[str]:
                out: set[str] = set()
                with contextlib.suppress(Exception):
                    for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                        value = info[4][0]
                        if value and not ipaddress.ip_address(value).is_loopback:
                            out.add(value)
                with contextlib.suppress(Exception):
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        sock.connect(("8.8.8.8", 80))
                        value = sock.getsockname()[0]
                        if value and not ipaddress.ip_address(value).is_loopback:
                            out.add(value)
                    finally:
                        sock.close()
                return out

        local = {str(x).strip().lower().strip("[]") for x in local_self_hosts()}
        # start_session 已在本进程完整校验的单个地址，显式交给子进程复核；
        # 通配/公网仍在上面拒绝，操作系统也会拒绝非本机 bind。
        local |= {
            str(x).strip().lower().strip("[]")
            for x in re.split(r"[,\s]+", os.environ.get("CTFAGENT_OOB_AUTHORIZED_HOST") or "")
            if str(x).strip()
        }
        local |= {
            str(x).strip().lower().strip("[]")
            for x in (getattr(ctx, "own_addrs", None) or set()) if str(x).strip()
        }
        guard_hosts = getattr(getattr(ctx, "guard", None), "self_hosts", None) or set()
        local |= {str(x).strip().lower().strip("[]") for x in guard_hosts if str(x).strip()}
        if raw not in local and raw not in _explicit_bind_hosts(ctx):
            raise OOBError(
                "unauthorized_listen",
                f"{raw} 不是已识别本机地址，也未列入 project.config.oob_bind_hosts；拒绝绑定",
            )
    return str(ip), _port(port)


@dataclass
class _Session:
    project_id: str
    name: str
    session_id: str
    token: str
    host: str
    requested_port: int
    timeout: float
    workspace: Path
    evidence_path: Path
    hit_path: Path
    created_at: float
    deadline: float
    port: int = 0
    process_group_id: int = 0
    status: str = "starting"
    error: str = ""
    stop_reason: str = ""
    proc: Any = None
    watcher: Any = None
    expiry: Any = None
    event: asyncio.Event = field(default_factory=asyncio.Event)
    cleanup_done: bool = False
    hit: dict | None = None

    @property
    def token_sha256(self) -> str:
        return hashlib.sha256(self.token.encode("utf-8")).hexdigest()


_SESSIONS: dict[tuple[str, str], _Session] = {}


def _key(project_id: str, name: str) -> tuple[str, str]:
    return str(project_id or ""), str(name or "")


def _lookup(ctx: Any, session_id: str = "", name: str = "") -> _Session:
    wanted_id = str(session_id or "").strip()
    wanted_name = str(name or "").strip() or "oob"
    if wanted_id:
        matches = [
            s for (pid, _n), s in _SESSIONS.items()
            if pid == str(getattr(ctx, "project_id", "") or "") and s.session_id == wanted_id
        ]
    else:
        found = _SESSIONS.get(_key(getattr(ctx, "project_id", ""), wanted_name))
        matches = [found] if found else []
    if len(matches) != 1:
        raise OOBError("session_not_found", "找不到当前项目中的 OOB 会话")
    return matches[0]


def _authorize_control(session: _Session, token: Any) -> None:
    supplied = str(token or "")
    if not supplied or not hmac.compare_digest(supplied, session.token):
        raise OOBError("bad_token", "read/stop 必须携带 start 返回的正确 token")


def _load_hit(session: _Session) -> dict | None:
    if session.hit:
        return session.hit
    try:
        raw = session.hit_path.read_bytes()
        if len(raw) > MAX_EVIDENCE_BYTES:
            return None
        value = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, TypeError, UnicodeError):
        return None
    if not isinstance(value, dict):
        return None
    if (
        value.get("valid_token") is not True
        or value.get("session_id") != session.session_id
        or not hmac.compare_digest(str(value.get("token_sha256") or ""), session.token_sha256)
    ):
        return None
    headers = value.get("headers") if isinstance(value.get("headers"), dict) else {}
    bounded_headers = {
        str(k)[:128]: _clip(v, 256)
        for k, v in list(headers.items())[:MAX_HEADERS]
    }
    try:
        body_length = max(0, int(value.get("body_length") or 0))
    except (TypeError, ValueError, OverflowError):
        body_length = 0
    session.hit = {
        "observed_at": float(value.get("observed_at") or 0),
        "remote_addr": _clip(value.get("remote_addr"), 128),
        "method": _clip(value.get("method"), 16),
        "path": _clip(value.get("path"), 4096),
        "headers": bounded_headers,
        "body": _clip(value.get("body"), MAX_EVIDENCE_BODY),
        "body_length": body_length,
        "body_truncated": bool(value.get("body_truncated")) or body_length > MAX_EVIDENCE_BODY,
        "token_verified": True,
    }
    return session.hit


def _proof(session: _Session) -> dict:
    if _load_hit(session):
        hit = session.hit or {}
        return {
            "state": "oob_callback", "proven": True,
            "summary": (
                "收到与本次随机会话匹配的唯一 token 回调；"
                f"source={hit.get('remote_addr') or '?'} method={hit.get('method') or '?'}"
            ),
        }
    if session.status == "timeout":
        summary = "监听已超时且未收到有效 token；执行未证明"
    elif session.status == "stopped":
        summary = "监听已停止且未收到有效 token；执行未证明"
    elif session.status in _ACTIVE:
        summary = "监听中，尚无有效 token 回调；任何目标 HTTP 200 都不会自动标记成功"
    else:
        summary = "没有可核对的有效 token 回调；执行未证明"
    return {"state": "not_proven", "proven": False, "summary": summary}


def _persist(session: _Session) -> None:
    proof = _proof(session)
    data = {
        "schema": "ctfagent.oob.v1", "session_id": session.session_id,
        "project_id": session.project_id, "name": session.name,
        "status": session.status, "stop_reason": session.stop_reason,
        "host": session.host, "port": session.port,
        "created_at": session.created_at, "deadline": session.deadline,
        "timeout": session.timeout, "one_shot": True,
        "process_group_id": session.process_group_id,
        "token_sha256": session.token_sha256,
        "proof": proof, "hit": session.hit, "error": _clip(session.error, 1000),
    }
    raw = json.dumps(data, ensure_ascii=False, indent=2)
    if len(raw.encode("utf-8", "replace")) > MAX_EVIDENCE_BYTES:
        data["hit"] = None
        data["error"] = "证据超过上限，命中正文仅在工具有界预览中保留"
        raw = json.dumps(data, ensure_ascii=False, indent=2)
    try:
        session.evidence_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = session.evidence_path.with_suffix(".tmp")
        tmp.write_text(raw, encoding="utf-8", errors="replace")
        tmp.replace(session.evidence_path)
    except OSError as exc:
        session.error = _clip(f"证据写入失败：{type(exc).__name__}: {exc}", 1000)


def _group_live_members(pgid: int) -> list[int]:
    """pgid 组内仍**存活**的进程（排除僵尸 Z/X）。Linux /proc；其它平台返回 []。

    2026-12-16 审计：僵尸进程也占着进程组，`os.killpg(pgid, 0)` 不会报
    ProcessLookupError —— 轮询等"组消失"永远等不到。判断真实意图是
    「组里没有活进程了」，僵尸不算。
    """
    live: list[int] = []
    try:
        import glob as _glob
        for path in _glob.glob("/proc/[0-9]*/stat"):
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    data = fh.read()
                rest = data.rsplit(")", 1)[1].split()
                if int(rest[2]) == int(pgid) and rest[0] not in ("Z", "X"):
                    live.append(int(path.split("/")[2]))
            except Exception:
                continue
    except Exception:
        return []
    return live


async def _kill_group(session: _Session) -> None:
    if session.cleanup_done:
        return
    session.cleanup_done = True
    proc = session.proc
    pgid = int(session.process_group_id or 0)
    try:
        if pgid > 0 and os.name == "posix":
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(pgid, signal.SIGTERM)
        if proc is not None and proc.returncode is None:
            try:
                await asyncio.wait_for(proc.wait(), timeout=0.4)
            except TimeoutError:
                pass
    finally:
        # wrap 的绝对 deadline 可能取消等待；取消也不能把监听进程组留下。
        if pgid > 0 and os.name == "posix":
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(pgid, signal.SIGKILL)
    if proc is not None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(proc.wait(), timeout=1.0)
    # 2026-12-16 审计：SIGKILL 之后进程组不会立刻消失（内核要一小段时间回收），
    # `test_relay_oob` 在 kill 之后立刻 `os.killpg(pgid, 0)` 偶发还能成功 → 测试偶发失败。
    # 这里**有界轮询**等进程组真正消失（最多 1s），消除清理竞态。
    if pgid > 0 and os.name == "posix":
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            # 先把组内任何本进程的子进程 reap 掉（防僵尸）。
            with contextlib.suppress(ChildProcessError, OSError):
                os.waitpid(-pgid, os.WNOHANG)
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                break
            except (PermissionError, OSError):
                break
            # 只剩僵尸时 killpg(0) 仍成功；判「没有活进程」才是真实意图。
            if not _group_live_members(pgid):
                break
            await asyncio.sleep(0.02)


def _cancel_task(task: Any) -> None:
    if task is not None and task is not asyncio.current_task() and not task.done():
        task.cancel()


async def _finish(session: _Session, reason: str) -> None:
    if session.cleanup_done:
        return
    session.stop_reason = reason
    hit = _load_hit(session)
    session.status = "hit" if hit else reason
    await _kill_group(session)
    _cancel_task(session.watcher)
    _cancel_task(session.expiry)
    session.event.set()
    _persist(session)


async def _watch(session: _Session) -> None:
    proc = session.proc
    if proc is None:
        return
    try:
        rc = await proc.wait()
        if session.cleanup_done:
            return
        hit = _load_hit(session)
        session.status = "hit" if hit else ("timeout" if rc == 2 else "exited")
        if not hit:
            if rc == 2:
                session.stop_reason = "timeout"
            session.error = _clip(f"监听进程退出 returncode={rc}，无有效回调", 1000)
        await _kill_group(session)
        _cancel_task(session.expiry)
        session.event.set()
        _persist(session)
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001
        if not session.cleanup_done:
            session.error = _clip(f"监听监视失败：{type(exc).__name__}: {exc}", 1000)
            await _finish(session, "error")


async def _expire(session: _Session) -> None:
    try:
        await asyncio.sleep(max(0.0, session.deadline - time.monotonic()))
        if not session.cleanup_done:
            await _finish(session, "timeout")
    except asyncio.CancelledError:
        raise


def _view(ctx: Any, session: _Session, *, include_token: bool = False) -> dict:
    hit = _load_hit(session)
    if hit and session.status not in ("timeout", "stopped"):
        session.status = "hit"
    try:
        evidence = str(session.evidence_path.relative_to(session.workspace))
    except ValueError:
        evidence = str(session.evidence_path)
    result = {
        "ok": True, "session_id": session.session_id, "name": session.name,
        "status": session.status, "one_shot": True,
        "consumed": bool(hit), "host": session.host, "port": session.port,
        "timeout": session.timeout, "remaining": max(0.0, session.deadline - time.monotonic()),
        "process_group_id": session.process_group_id,
        "evidence": evidence, "proof": _proof(session), "hit": hit,
        "error": session.error, "stop_reason": session.stop_reason,
    }
    if include_token:
        display_host = f"[{session.host}]" if ":" in session.host else session.host
        result["token"] = session.token
        result["callback_url"] = (
            f"http://{display_host}:{session.port}/callback?token={session.token}"
        )
    _persist(session)
    return result


async def start_session(
    ctx: Any, *, name: str = "oob", host: Any = "127.0.0.1", port: Any = 0,
    timeout: Any = DEFAULT_TIMEOUT, token: Any = "",
) -> dict:
    if bool(getattr(ctx, "wrap_read_only", False)):
        raise OOBError("wrap_read_only", "wrap_up 只读收尾：禁止新建 OOB 监听；只允许 read/stop")
    name = str(name or "oob").strip()
    if not _NAME_RE.fullmatch(name):
        raise OOBError("bad_name", "name 仅允许 1-64 位字母/数字/._-")
    host, port = validate_listen(ctx, host, port)
    seconds = _timeout(timeout)
    secret = _token(token, generate=True)
    project_id = str(getattr(ctx, "project_id", "") or "")
    if not project_id:
        raise OOBError("project_required", "OOB 需要项目上下文")
    key = _key(project_id, name)
    if key in _SESSIONS:
        raise OOBError("session_exists", "同名会话已存在；一次性会话请换新 name，避免复用 token")
    workspace_raw = str(getattr(ctx, "workspace_dir", "") or "")
    if not workspace_raw:
        raise OOBError("workspace_required", "OOB 证据需要项目 workspace")
    workspace = Path(workspace_raw).resolve()
    session_id = "oob_" + secrets.token_hex(10)
    evidence = workspace / "evidence" / "oob" / f"{session_id}.json"
    hit_path = workspace / "evidence" / "oob" / f"{session_id}.hit.json"
    created = time.time()
    session = _Session(
        project_id=project_id, name=name, session_id=session_id, token=secret,
        host=host, requested_port=port, timeout=seconds, workspace=workspace,
        evidence_path=evidence, hit_path=hit_path, created_at=created,
        deadline=time.monotonic() + seconds,
    )
    _SESSIONS[key] = session
    try:
        evidence.parent.mkdir(parents=True, exist_ok=True)
        _persist(session)
        env = dict(os.environ)
        env["CTFAGENT_OOB_TOKEN"] = secret
        env["CTFAGENT_OOB_AUTHORIZED_HOST"] = host
        kwargs: dict[str, Any] = {}
        if os.name == "posix":
            kwargs["start_new_session"] = True
        elif os.name == "nt":  # pragma: no cover - 远程运行环境为 Linux
            kwargs["creationflags"] = getattr(__import__("subprocess"), "CREATE_NEW_PROCESS_GROUP", 0)
        proc = await asyncio.create_subprocess_exec(
            sys.executable, str(Path(__file__).resolve()), "--serve",
            "--host", host, "--port", str(port), "--timeout", str(seconds),
            "--session-id", session_id, "--hit-file", str(hit_path),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            env=env, **kwargs,
        )
        session.proc = proc
        session.process_group_id = int(proc.pid or 0)
        # 并发跑测试/镜像构建时子进程握手可能超过 5 秒；仍保持有界，不无限等待。
        ready_timeout = max(10.0, min(15.0, seconds + 8.0))
        ready_raw = await asyncio.wait_for(proc.stdout.readline(), timeout=ready_timeout)
        if len(ready_raw) > 4096:
            raise OOBError("start_failed", "监听握手输出异常")
        try:
            ready = json.loads(ready_raw.decode("utf-8"))
        except (ValueError, UnicodeError):
            ready = {}
        if not isinstance(ready, dict) or ready.get("status") != "ready":
            detail = ""
            if proc.stderr is not None:
                detail = (await asyncio.wait_for(proc.stderr.read(2000), timeout=0.2)).decode(
                    "utf-8", "replace",
                )
            raise OOBError("start_failed", f"监听器未确认就绪：{_clip(ready.get('error') or detail, 500)}")
        if ready.get("session_id") != session_id or ready.get("pid") != proc.pid:
            raise OOBError("start_failed", "监听器握手身份不匹配")
        actual_port = _port(ready.get("port"))
        if actual_port <= 0:
            raise OOBError("start_failed", "监听器未返回有效端口")
        session.port = actual_port
        session.status = "listening"
        session.watcher = asyncio.create_task(_watch(session))
        session.expiry = asyncio.create_task(_expire(session))
        return _view(ctx, session, include_token=True)
    except BaseException:
        # 包括工具调用被取消：不能留下监听进程组到会话生命周期之外。
        await _finish(session, "error")
        raise


async def read_session(
    ctx: Any, *, session_id: str = "", name: str = "", token: str,
    wait_ms: Any = 0,
) -> dict:
    session = _lookup(ctx, session_id, name)
    _authorize_control(session, token)
    try:
        wait = max(0, min(5000, int(wait_ms or 0))) / 1000.0
    except (TypeError, ValueError, OverflowError):
        raise OOBError("bad_wait", "wait_ms 必须是 0-5000 的整数") from None
    if session.status in _ACTIVE and not session.cleanup_done:
        remaining = max(0.0, session.deadline - time.monotonic())
        if remaining <= 0:
            await _finish(session, "timeout")
        elif wait:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(session.event.wait(), timeout=min(wait, remaining))
    if session.status in _ACTIVE and time.monotonic() >= session.deadline:
        await _finish(session, "timeout")
    return _view(ctx, session)


async def stop_session(
    ctx: Any, *, session_id: str = "", name: str = "", token: str,
) -> dict:
    session = _lookup(ctx, session_id, name)
    _authorize_control(session, token)
    if not session.cleanup_done:
        await _finish(session, "stopped")
    return _view(ctx, session)


async def cleanup_project_sessions(project_id: str, *, reason: str = "wrap_up") -> dict:
    """清理且只清理本项目的全部 OOB 会话及其 watcher/expiry 任务。

    会话和证据保留供只读查询；重复调用不会再次 kill 已完成的进程组。
    单个会话失败不阻断其它会话，返回有界统计供 wrap_up 收尾记录。
    """
    want = str(project_id or "").strip()
    if not want:
        return {"sessions": 0, "cleaned": 0, "background_tasks": 0, "errors": 0}
    sessions = [
        session for (pid, _name), session in list(_SESSIONS.items()) if pid == want
    ]
    pending = [session for session in sessions if not session.cleanup_done]
    results = await asyncio.gather(
        *(_finish(session, str(reason or "wrap_up")[:80]) for session in pending),
        return_exceptions=True,
    )
    errors = sum(isinstance(result, BaseException) for result in results)
    tasks = {
        task
        for session in sessions
        for task in (session.watcher, session.expiry)
        if task is not None and task is not asyncio.current_task()
    }
    for task in tasks:
        _cancel_task(task)
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    # 即使上一调用在 kill 后被取消，也要保证证据和 event 最终一致。
    for session in sessions:
        session.event.set()
        _persist(session)
    return {
        "sessions": len(sessions), "cleaned": len(pending),
        "background_tasks": len(tasks), "errors": int(errors),
    }


async def handle(ctx: Any, args: dict) -> dict:
    values = args if isinstance(args, dict) else {}
    action = str(values.get("action") or "").strip().lower()
    if bool(getattr(ctx, "wrap_read_only", False)) and action not in {"read", "stop"}:
        return {
            "ok": False, "status": "rejected", "code": "wrap_read_only",
            "error": "wrap_up 只读收尾：OOB 仅允许 read/stop",
            "one_shot": True, "consumed": False,
            "proof": {
                "state": "not_proven", "proven": False,
                "summary": "wrap_up 本地拒绝，未创建或修改监听",
            },
        }
    try:
        if action == "start":
            return await start_session(
                ctx, name=str(values.get("name") or "oob"),
                host=values.get("host") or "127.0.0.1", port=values.get("port", 0),
                timeout=values.get("timeout", DEFAULT_TIMEOUT), token=values.get("token") or "",
            )
        if action == "read":
            return await read_session(
                ctx, session_id=str(values.get("session_id") or ""),
                name=str(values.get("name") or ""), token=str(values.get("token") or ""),
                wait_ms=values.get("wait_ms", 0),
            )
        if action == "stop":
            return await stop_session(
                ctx, session_id=str(values.get("session_id") or ""),
                name=str(values.get("name") or ""), token=str(values.get("token") or ""),
            )
        raise OOBError("bad_action", "action 必须是 start|read|stop")
    except OOBError as exc:
        return {
            "ok": False, "status": "rejected", "code": exc.code, "error": exc.message,
            "one_shot": True, "consumed": False,
            "proof": {"state": "not_proven", "proven": False, "summary": exc.message},
        }
    except Exception as exc:  # noqa: BLE001 - 最外层 fail-closed
        return {
            "ok": False, "status": "error", "code": "oob_error",
            "error": _clip(f"OOB fail-closed：{type(exc).__name__}: {exc}", 1200),
            "one_shot": True, "consumed": False,
            "proof": {"state": "not_proven", "proven": False, "summary": "OOB 内部错误，执行未证明"},
        }


def format_result(result: dict, action: str = "") -> str:
    proof = result.get("proof") or {}
    lines = [
        f"[oob_session] action={action or '?'} status={result.get('status') or 'unknown'} one_shot=true",
        f"执行证明: {proof.get('state') or 'not_proven'} — {proof.get('summary') or ''}",
    ]
    if not result.get("ok"):
        lines.append(f"拒绝/失败[{result.get('code') or 'oob_error'}]: {result.get('error') or ''}")
        return _clip("\n".join(lines), 3000)
    for key in ("session_id", "name", "host", "port", "process_group_id", "evidence"):
        lines.append(f"{key}={result.get(key) if result.get(key) is not None else ''}")
    if result.get("token"):
        lines.append(f"token={result['token']}")
        lines.append(f"callback_url={result['callback_url']}")
    lines.append(f"timeout={result.get('timeout')}s remaining={float(result.get('remaining') or 0):.3f}s")
    lines.append(f"consumed={str(bool(result.get('consumed'))).lower()}")
    if result.get("stop_reason"):
        lines.append(f"stop_reason={result['stop_reason']}")
    hit = result.get("hit")
    if isinstance(hit, dict):
        lines.append(
            f"callback: {hit.get('remote_addr')} {hit.get('method')} {hit.get('path')}\n"
            f"body_length={hit.get('body_length')} body_truncated={str(bool(hit.get('body_truncated'))).lower()}"
        )
        if hit.get("headers"):
            lines.append("----- HEADERS -----")
            lines.extend(f"{k}: {v}" for k, v in list(hit["headers"].items())[:MAX_HEADERS])
        lines += ["----- BODY -----", _clip(hit.get("body"), MAX_EVIDENCE_BODY)]
    else:
        lines.append("尚无有效回调；目标侧 HTTP 200/500 均不替代此 token 证据。")
    return _clip("\n".join(lines), MAX_RESULT_CHARS)


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def server_bind(self):
        """跳过 HTTPServer 默认的 socket.getfqdn() 反向 DNS 查询。

        2026-12-16 实测：`getfqdn('172.17.0.1')` 在这台机器上偶尔要 5~20 秒（DNS 超时），
        而 OOB 启动握手只等 10 秒 → `start_session` 偶发 `TimeoutError`，
        `test_relay_oob` 大约 1/3 概率失败。`server_name` 只用于日志/默认头，
        没有反向解析也能正常工作（直接用地址）。
        """
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = port


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "CTFAgentControlledOOB/1"
    sys_version = ""

    def log_message(self, *_args):  # 不用 stderr 逐请求刷日志
        return

    def _reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    def _record(self) -> None:
        if len(self.path) > 4096:
            self._reply(414, b"uri too long\n")
            return
        if self.headers.get("Transfer-Encoding"):
            self._reply(400, b"chunked unsupported\n")
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._reply(400, b"bad content length\n")
            return
        if length < 0 or length > MAX_BODY_BYTES:
            self._reply(413, b"body too large\n")
            return
        body = self.rfile.read(length) if length else b""
        query = parse_qs(urlsplit(self.path).query, keep_blank_values=True, max_num_fields=16)
        query_tokens = query.get("token") or []
        header_token = self.headers.get("X-CTFAgent-OOB-Token") or ""
        expected = self.server.expected_token  # type: ignore[attr-defined]
        supplied = query_tokens[0] if len(query_tokens) == 1 else header_token
        if not supplied or len(query_tokens) > 1 or not hmac.compare_digest(supplied, expected):
            self._reply(403, b"invalid token\n")
            return
        safe_headers = {}
        for key, value in list(self.headers.items())[:MAX_HEADERS]:
            safe_headers[str(key)[:128]] = (
                "<redacted>" if key.lower() in ("authorization", "proxy-authorization", "cookie")
                else _clip(value, 256)
            )
        hit = {
            "valid_token": True,
            "token_sha256": hashlib.sha256(expected.encode("utf-8")).hexdigest(),
            "session_id": self.server.session_id,  # type: ignore[attr-defined]
            "observed_at": time.time(),
            "remote_addr": _clip(self.client_address[0], 128),
            "method": self.command[:16], "path": _clip(self.path, 4096),
            "headers": safe_headers,
            "body": body[:MAX_EVIDENCE_BODY].decode("utf-8", "replace"),
            "body_length": len(body), "body_truncated": len(body) > MAX_EVIDENCE_BODY,
        }
        hit_file = self.server.hit_file  # type: ignore[attr-defined]
        try:
            with open(hit_file, "x", encoding="utf-8") as fh:
                json.dump(hit, fh, ensure_ascii=False)
                fh.flush()
                os.fsync(fh.fileno())
        except OSError:
            self._reply(500, b"evidence error\n")
            return
        self.server.received = True  # type: ignore[attr-defined]
        self._reply(200, b"recorded\n")

    do_GET = _record
    do_POST = _record
    do_PUT = _record
    do_HEAD = _record


def _serve(args: argparse.Namespace) -> int:
    server = None
    try:
        token = _token(os.environ.get("CTFAGENT_OOB_TOKEN") or "")
        host, port = validate_listen(None, args.host, args.port)
        seconds = _timeout(args.timeout)
        if ":" in host:
            class _Server6(_Server):
                address_family = socket.AF_INET6
            server_type = _Server6
        else:
            server_type = _Server
        server = server_type((host, port), _Handler)
        server.expected_token = token
        server.session_id = str(args.session_id)
        server.hit_file = str(Path(args.hit_file).resolve())
        server.received = False
        actual_port = int(server.server_address[1])
        print(json.dumps({
            "status": "ready", "session_id": server.session_id,
            "pid": os.getpid(), "host": host, "port": actual_port,
        }), flush=True)
        server.timeout = 0.2
        deadline = time.monotonic() + seconds
        while not server.received and time.monotonic() < deadline:
            server.handle_request()
        return 0 if server.received else 2
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"status": "error", "error": _clip(f"{type(exc).__name__}: {exc}", 500)}), flush=True)
        return 1
    finally:
        if server is not None:
            server.server_close()


def _main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", required=True)
    parser.add_argument("--timeout", required=True)
    parser.add_argument("--session-id", required=True)
    parser.add_argument("--hit-file", required=True)
    args = parser.parse_args()
    if not args.serve:
        return 2
    return _serve(args)


if __name__ == "__main__":
    raise SystemExit(_main())


__all__ = [
    "DEFAULT_TIMEOUT", "MAX_BODY_BYTES", "MAX_EVIDENCE_BODY", "MAX_RESULT_CHARS",
    "OOBError", "cleanup_project_sessions", "format_result", "handle",
    "read_session", "start_session", "stop_session", "validate_listen",
]
