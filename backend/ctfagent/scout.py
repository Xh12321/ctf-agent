"""scout（P90）：对 scope 内服务做有硬上限的 SSH / Redis 弱口令小探针。

候选只来自通用小字典、当前题面和当前证据；不再内置旧题专用凭据。
这些产品样本来自 ``tools/wordlists/ctf_creds.txt`` 的通用字典，不能在代码里
为任何历史题目保留固定预算。

纪律：
* SSH 每目标最多 6 组，Redis 每目标最多 4 次 AUTH；题内明确凭据和相关产品样本优先；
* 三态判定：成功 / 明确拒绝 / unavailable。超时、拒连、协议错误都不是口令死路；
* 每主机整场一次，只在 Scope 明确给出的主机和端口上运行；
* Redis 先 PING，要求认证时才做少量 AUTH。本层绝不 INFO/GET，命中后的只读动作由上层决定；
* Redis 入口独立于现有 SSH ``probe_and_record``，留给主 agent 后续接线，不改自动触发。
"""
from __future__ import annotations

import asyncio
import json
import re
import shutil
from pathlib import Path
from typing import Any, Iterable

QUICK_CREDS: list[tuple[str, str]] = [
    ("root", "root"), ("root", "toor"),
    ("admin", "admin"), ("admin", "password"),
    ("ubuntu", "ubuntu"), ("test", "test"),
]

MAX_CREDS = 6
REDIS_MAX_AUTH = 4
# 兼容旧调用方保留该名称；不再包含任何历史题专用凭据。
DOCUMENTED_SSH_CREDS: tuple[tuple[str, str], ...] = ()
WORDLIST_PATH = Path(__file__).resolve().parents[2] / "tools" / "wordlists" / "ctf_creds.txt"
_WORDLIST_MAX_BYTES = 256 * 1024
_WORDLIST_MAX_LINES = 512

SSH_OPTS = (
    "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
    "-o ConnectTimeout=6 -o NumberOfPasswordPrompts=1 "
    "-o PreferredAuthentications=password -o PubkeyAuthentication=no "
    "-o LogLevel=ERROR"
)


def node_key(host: str, port: int, kind: str) -> str:
    return f"scout:{kind}:{host}:{port}"


async def _already_tried(project_id: str, host: str, port: int) -> bool:
    """图上是否有"试过了"或"登录成功"的节点（每主机整场一次）。"""
    try:
        from .db import db

        rows = await db.fetchall(
            "SELECT key FROM nodes WHERE project_id=? AND key LIKE ?",
            (project_id, f"scout:%:{host}:{port}"),
        )
        return bool(rows)
    except Exception:
        return False


async def _record(project_id: str, host: str, port: int, *, kind: str, title: str,
                  detail: str, tags: list[str]) -> None:
    try:
        from .db import db

        await db.execute(
            "INSERT OR IGNORE INTO nodes(id, project_id, key, type, title, detail, severity,"
            " tags, status, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (f"n_{node_key(host, port, kind)}", project_id, node_key(host, port, kind),
             "credential" if kind == "cred" else "info", title, detail, "info",
             json.dumps(tags), "open", 0.0, 0.0),
        )
    except Exception:
        pass


def _cred_entry(raw: str) -> tuple[tuple[str, str], str] | None:
    """解析一行 user:pass，保留 Pr0d#... 这类口令，仅把空白后的 # 当注释。"""
    line = str(raw or "").strip()
    if not line or line.startswith("#"):
        return None
    comment = re.search(r"\s+#", line)
    body = line[:comment.start()].strip() if comment else line
    note = line[comment.start():].strip() if comment else ""
    user, sep, password = body.partition(":")
    user = user.strip()
    password = password.strip()
    if not sep or not user or len(user) > 128 or len(password) > 256:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in user + password):
        return None
    return (user, password), note


def parse_credential_line(raw: str) -> tuple[str, str] | None:
    """公开的安全单行解析器；无冒号、注释行和含控制字符的行都忽略。"""
    entry = _cred_entry(raw)
    return entry[0] if entry else None


def _read_cred_entries(path: str | Path | None = None) -> list[tuple[tuple[str, str], str]]:
    """有字节/行数双上限地读本地小字典，文件故障只让候选退回内置表。"""
    source = Path(path) if path is not None else WORDLIST_PATH
    try:
        with source.open("rb") as fh:
            raw = fh.read(_WORDLIST_MAX_BYTES + 1)[:_WORDLIST_MAX_BYTES]
        text = raw.decode("utf-8", "replace")
    except (OSError, ValueError):
        return []
    out: list[tuple[tuple[str, str], str]] = []
    for line in text.splitlines()[:_WORDLIST_MAX_LINES]:
        entry = _cred_entry(line)
        if entry is not None:
            out.append(entry)
    return out


def load_credentials(path: str | Path | None = None) -> list[tuple[str, str]]:
    """读取并去重 user:pass；不会在 SSH/Redis 探针里无界使用整个返回值。"""
    out: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for cred, _ in _read_cred_entries(path):
        if cred not in seen:
            seen.add(cred)
            out.append(cred)
    return out


def _clean_cred(value: Any) -> tuple[str, str] | None:
    if isinstance(value, str):
        return parse_credential_line(value)
    if isinstance(value, dict):
        user = value.get("user", value.get("username"))
        password = value.get("password", value.get("pass"))
        if user is None or password is None:
            return None
        value = (user, password)
    if isinstance(value, (tuple, list)) and len(value) == 2:
        user, password = str(value[0]).strip(), str(value[1]).strip()
        if not user or len(user) > 128 or len(password) > 256:
            return None
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in user + password):
            return None
        return user, password
    return None


def _extra_items(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (str, dict)):
        return [value]
    if isinstance(value, tuple) and len(value) == 2 and all(
        isinstance(x, (str, int, float)) for x in value
    ):
        return [value]
    try:
        return list(value)
    except TypeError:
        return []


def _project_extras(project: dict | None) -> list[Any]:
    if not isinstance(project, dict):
        return []
    out: list[Any] = []
    cfg = project.get("config") if isinstance(project.get("config"), dict) else {}
    for owner in (project, cfg):
        for key in ("credentials", "creds"):
            out.extend(_extra_items(owner.get(key)))
    return out


def _bounded_creds(values: Iterable[Any], cap: int) -> list[tuple[str, str]]:
    if cap <= 0:
        return []
    out: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for value in values:
        cred = _clean_cred(value)
        # 空口令是 MySQL 样本；SSH/Redis 小探针不浪费一次锁定预算试它。
        if cred is None or not cred[1] or cred in seen:
            continue
        seen.add(cred)
        out.append(cred)
        if len(out) >= cap:
            break
    return out


def _project_context(project: dict | None) -> str:
    if not isinstance(project, dict):
        return ""
    try:
        return json.dumps(project, ensure_ascii=False, default=str)[:20000].casefold()
    except Exception:
        return str(project)[:20000].casefold()


def credential_candidates(
    project: dict | None = None, *, service: str = "ssh",
    extra_creds: Iterable[Any] | None = None, cap: int = MAX_CREDS,
    wordlist_path: str | Path | None = None,
) -> list[tuple[str, str]]:
    """生成严格封顶的有序候选；显式题内凭据优先，不为历史题保留槽位。

    ``cap`` 即使被调用方传得很大也不会超过 ``MAX_CREDS``。Redis 调用方还应再按
    ``REDIS_MAX_AUTH`` 截断。评分只用于排序，不会扩大预算。
    """
    try:
        limit = max(0, min(int(cap), MAX_CREDS))
    except (TypeError, ValueError):
        limit = MAX_CREDS
    if limit <= 0:
        return []
    service = str(service or "ssh").strip().lower()
    context = _project_context(project)
    entries = _read_cred_entries(wordlist_path)

    def score(cred: tuple[str, str], note: str = "") -> int:
        user, password = cred
        u = user.casefold()
        p = password.casefold()
        n = note.casefold()
        value = 0
        if service and service in n:
            value += 30
        if service == "redis" and u in {"redis", "default"}:
            value += 35
        if service == "ssh" and "ssh" in n:
            value += 20
        if len(u) >= 3 and u in context:
            value += 10
        if p and p in context:
            value += 24
        return value

    extras = _bounded_creds(
        [*_extra_items(extra_creds), *_project_extras(project)], limit,
    )
    extra_set = set(extras)
    documented: list[tuple[str, str]] = []
    if service == "ssh":
        documented = sorted(DOCUMENTED_SSH_CREDS, key=lambda c: score(c), reverse=True)
    reserved = set(documented)
    related: list[tuple[int, int, tuple[str, str]]] = []
    unrelated: list[tuple[str, str]] = []
    for index, (cred, note) in enumerate(entries):
        if cred in extra_set or cred in reserved or not cred[1]:
            continue
        rank = score(cred, note)
        if rank > 0:
            related.append((-rank, index, cred))
        else:
            unrelated.append(cred)
    related.sort(key=lambda row: (row[0], row[1]))
    quick = [c for c in QUICK_CREDS if c not in extra_set and c not in reserved]
    tail = [c for _, _, c in related] + quick + unrelated

    if documented and limit < len(documented):
        ordered: list[Any] = documented
    elif documented:
        # 题内显式凭据在前；通用字典只按当前证据排序，不预留历史样本槽位。
        ordered = extras[:max(0, limit - len(documented))] + documented + tail
    else:
        ordered = extras + tail
    return _bounded_creds(ordered, limit)


def shlex_quote(s: str) -> str:
    import shlex

    return shlex.quote(str(s or ""))


async def ssh_quick(
    host: str, port: int, *, timeout: float = 12.0,
    budget_sec: float | None = 40.0,
    creds: Iterable[Any] | None = None, project: dict | None = None,
) -> dict:
    """按去重、封顶后的候选逐组试；整次调用共享一个真实总 deadline。

    ``timeout`` 是单次进程操作上限，``budget_sec`` 是包括全部候选在内的总预算。
    进程创建和 communicate 都只用剩余时间；预算耗尽是 unavailable，不能记成口令拒绝。
    """
    if not shutil.which("sshpass"):
        return {"status": "unavailable", "reason": "没有 sshpass", "attempts": 0}
    candidates = (
        credential_candidates(project, service="ssh")
        if creds is None else _bounded_creds(creds, MAX_CREDS)
    )
    if not candidates:
        return {"status": "unavailable", "reason": "没有可用 SSH 凭据候选", "attempts": 0}
    try:
        per_op = max(0.01, float(timeout))
    except (TypeError, ValueError):
        per_op = 12.0
    try:
        budget = per_op if budget_sec is None else float(budget_sec)
    except (TypeError, ValueError):
        budget = 40.0
    if budget <= 0:
        return {"status": "unavailable", "reason": "没有剩余 SSH 探测预算", "attempts": 0}
    loop = asyncio.get_running_loop()
    deadline = loop.time() + budget
    last = ""
    attempts = 0
    for user, pw in candidates:
        left = deadline - loop.time()
        if left <= 0:
            return {"status": "unavailable", "reason": "SSH 总预算耗尽",
                    "evidence": last[:200], "attempts": attempts}
        cmd = (
            f"sshpass -p {shlex_quote(pw)} ssh {SSH_OPTS} -p {int(port)} "
            f"{shlex_quote(user)}@{shlex_quote(host)} id"
        )
        proc: asyncio.subprocess.Process | None = None
        attempts += 1
        try:
            proc = await asyncio.wait_for(
                asyncio.create_subprocess_shell(
                    cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT),
                timeout=min(per_op, left),
            )
            left = deadline - loop.time()
            if left <= 0:
                raise asyncio.TimeoutError
            out, _ = await asyncio.wait_for(
                proc.communicate(), timeout=min(per_op, left),
            )
            text = (out or b"").decode("utf-8", "replace")
        except asyncio.TimeoutError:
            try:
                if proc is not None:
                    proc.kill()
            except Exception:
                pass
            return {"status": "unavailable", "reason": "超时", "evidence": last[:200],
                    "attempts": attempts}
        except Exception as e:  # noqa: BLE001
            return {"status": "unavailable", "reason": str(e)[:80], "attempts": attempts}
        if proc.returncode == 0 and "uid=" in text:
            return {"status": "ok", "user": user, "password": pw, "evidence": text[:400],
                    "attempts": attempts}
        low = text.lower()
        if "permission denied" in low or "incorrect password" in low or "authentication failed" in low:
            last = text[:160]
            continue
        # 连不上/算法协商失败/被 CPU 限速：不是口令错，别记死路。
        return {"status": "unavailable", "reason": text.strip()[:120] or "连不上",
                "attempts": attempts}
    return {"status": "refused", "evidence": last, "attempts": attempts}


def _redis_request(*parts: str) -> bytes:
    """RESP bulk-string 编码；口令不按行拼接，CRLF/空格也不会变成第二条命令。"""
    encoded = [str(p).encode("utf-8") for p in parts]
    out = [f"*{len(encoded)}\r\n".encode("ascii")]
    for part in encoded:
        out.extend((f"${len(part)}\r\n".encode("ascii"), part, b"\r\n"))
    return b"".join(out)


def _redis_needs_auth(reply: str) -> bool:
    low = reply.lower()
    return "noauth" in low or "authentication required" in low or "requires authentication" in low


def _redis_refused(reply: str) -> bool:
    low = reply.lower()
    return any(marker in low for marker in (
        "wrongpass", "invalid password", "invalid username-password",
        "authentication failed", "auth failed",
    ))


async def redis_quick(
    host: str, port: int = 6379, *, timeout: float = 3.0,
    budget_sec: float = 12.0, creds: Iterable[Any] | None = None,
    project: dict | None = None, max_attempts: int = REDIS_MAX_AUTH,
    opener: Any = None,
) -> dict:
    """PING 后按需做少量 AUTH；三态为 ok / refused / unavailable。

    无密码 PING 成功也返回 ok（``auth_required=False``）。任何网络、超时或非预期协议
    响应都返回 unavailable，绝不把此前几次拒绝放大成"整组口令已排除"。
    """
    loop = asyncio.get_running_loop()
    try:
        budget = float(budget_sec)
    except (TypeError, ValueError):
        budget = 12.0
    if budget <= 0:
        return {"status": "unavailable", "reason": "没有剩余 Redis 探测预算", "attempts": 0}
    try:
        per_op = max(0.01, float(timeout))
    except (TypeError, ValueError):
        per_op = 3.0
    try:
        attempt_cap = max(0, min(int(max_attempts), REDIS_MAX_AUTH))
    except (TypeError, ValueError):
        attempt_cap = REDIS_MAX_AUTH
    candidates = (
        credential_candidates(project, service="redis", cap=attempt_cap)
        if creds is None else _bounded_creds(creds, attempt_cap)
    )
    deadline = loop.time() + budget
    reader = writer = None
    attempts = 0
    last = ""

    async def command(*parts: str) -> str:
        left = deadline - loop.time()
        if left <= 0:
            raise asyncio.TimeoutError
        writer.write(_redis_request(*parts))
        await asyncio.wait_for(writer.drain(), timeout=min(per_op, left))
        left = deadline - loop.time()
        if left <= 0:
            raise asyncio.TimeoutError
        line = await asyncio.wait_for(reader.readline(), timeout=min(per_op, left))
        if not line:
            raise ConnectionError("Redis 连接已关闭")
        return bytes(line).decode("utf-8", "replace").strip()

    try:
        open_fn = opener or asyncio.open_connection
        reader, writer = await asyncio.wait_for(
            open_fn(host, int(port)), timeout=min(per_op, max(0.001, deadline - loop.time())),
        )
        reply = await command("PING")
        if reply.upper() == "+PONG":
            return {"status": "ok", "auth_required": False, "evidence": reply[:200],
                    "attempts": 0}
        if not _redis_needs_auth(reply):
            return {"status": "unavailable", "reason": "非预期 Redis PING 响应",
                    "evidence": reply[:200], "attempts": 0}
        if not candidates or attempt_cap <= 0:
            return {"status": "unavailable", "reason": "没有可用 Redis AUTH 候选",
                    "attempts": 0}
        for user, password in candidates[:attempt_cap]:
            # 题库样本标的是 Redis default 用户；AUTH <password> 同时覆盖 Redis 5/6 默认用户。
            reply = await command("AUTH", password)
            attempts += 1
            if reply.upper() == "+OK":
                return {"status": "ok", "auth_required": True, "user": "default",
                        "candidate_user": user, "password": password,
                        "evidence": reply[:200], "attempts": attempts}
            if _redis_refused(reply):
                last = reply[:200]
                continue
            return {"status": "unavailable", "reason": "非预期 Redis AUTH 响应",
                    "evidence": reply[:200], "attempts": attempts}
        return {"status": "refused", "auth_required": True, "evidence": last,
                "attempts": attempts}
    except asyncio.TimeoutError:
        return {"status": "unavailable", "reason": "超时", "evidence": last,
                "attempts": attempts}
    except Exception as e:  # noqa: BLE001
        reason = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
        return {"status": "unavailable", "reason": reason[:160], "evidence": last,
                "attempts": attempts}
    finally:
        try:
            if writer is not None:
                writer.close()
        except Exception:
            pass


def _scoped_endpoints(project: dict, ports: Iterable[int]) -> list[tuple[str, int]]:
    """只展开 Scope.targets，不根据题面或扫描文本自行增加主机。"""
    try:
        from .scope import Scope

        scope = Scope.from_dict((project or {}).get("scope") or {})
        targets = list(scope.targets or [])
        scope_ports = set(int(p) for p in scope.ports) if scope.ports is not None else None
    except Exception:
        return []
    allowed: list[int] = []
    for value in ports:
        try:
            port = int(value)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535 and port not in allowed:
            allowed.append(port)
    out: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for target in targets:
        raw = str(target or "").strip()
        if not raw:
            continue
        host, port_text = raw, ""
        bracket = re.fullmatch(r"\[([^]]+)](?::(\d+))?", raw)
        if bracket:
            host, port_text = bracket.group(1), bracket.group(2) or ""
        elif raw.count(":") == 1:
            maybe_host, maybe_port = raw.rsplit(":", 1)
            if maybe_port.isdigit():
                host, port_text = maybe_host, maybe_port
        candidates = [int(port_text)] if port_text.isdigit() else allowed
        for port in candidates:
            if port not in allowed or (scope_ports is not None and port not in scope_ports):
                continue
            key = (host, port)
            if host and key not in seen:
                seen.add(key)
                out.append(key)
    return out


async def probe_and_record(project: dict, *, ssh_ports: list[int] | None = None,
                           budget_sec: float = 40.0) -> list[dict]:
    """现有 SSH 自动入口：候选顺序已修复，但调用时机和函数签名不变。"""
    pid = str((project or {}).get("id") or "")
    if not pid:
        return []
    hosts = _scoped_endpoints(project, ssh_ports or [22, 2222])
    out: list[dict] = []
    loop = asyncio.get_running_loop()
    try:
        budget = max(0.0, float(budget_sec))
    except (TypeError, ValueError):
        budget = 40.0
    deadline = loop.time() + budget
    logged_in: tuple[str, int] | None = None
    candidates = credential_candidates(project, service="ssh")
    for host, port in hosts[:6]:
        left = deadline - loop.time()
        if left <= 0 or logged_in is not None:
            break
        if await _already_tried(pid, host, port):
            continue
        res = await ssh_quick(host, port, timeout=min(12.0, left), budget_sec=left,
                              creds=candidates, project=project)
        out.append({"host": host, "port": port, **res})
        try:
            from .events import emit

            if res.get("status") == "ok":
                await _record(pid, host, port, kind="cred",
                              title=f"SSH 可登录：{res['user']}@{host}:{port}",
                              detail=f"sshpass -p '<口令>' ssh -p {port} {res['user']}@{host}\n"
                                     f"{(res.get('evidence') or '')[:200]}",
                              tags=["scout", "ssh", "cred", f"port:{port}", f"host:{host}"])
                await emit(pid, "log", {
                    "level": "info",
                    "message": f"scout：SSH 常见口令命中 {res['user']}@{host}:{port}（已记入攻击图）",
                })
                logged_in = (host, port)
            elif res.get("status") == "refused":
                await _record(pid, host, port, kind="negative",
                              title=f"{host}:{port} 的常见口令速试都不行",
                              detail=f"试过 {len(candidates)} 组去重候选，均被明确拒绝（整场不再试）",
                              tags=["scout", "ssh", "negative", f"port:{port}"])
                await emit(pid, "log", {
                    "level": "info",
                    "message": f"scout：{host}:{port} {len(candidates)} 组小字典候选都不行（整场不再试）",
                })
            else:
                await emit(pid, "log", {
                    "level": "warn",
                    "message": f"scout：{host}:{port} 没试成（{res.get('reason') or '连不上'}），下轮再试",
                })
        except Exception:
            pass
    return out


async def redis_probe_and_record(project: dict, *, redis_ports: list[int] | None = None,
                                 budget_sec: float = 20.0, opener: Any = None) -> list[dict]:
    """供主 agent 接线的 Redis 独立入口；scope、主机数、AUTH 数和总预算均封顶。"""
    pid = str((project or {}).get("id") or "")
    if not pid:
        return []
    hosts = _scoped_endpoints(project, redis_ports or [6379])
    loop = asyncio.get_running_loop()
    try:
        budget = max(0.0, float(budget_sec))
    except (TypeError, ValueError):
        budget = 20.0
    deadline = loop.time() + budget
    out: list[dict] = []
    for host, port in hosts[:6]:
        left = deadline - loop.time()
        if left <= 0:
            break
        if await _already_tried(pid, host, port):
            continue
        res = await redis_quick(host, port, timeout=min(3.0, left), budget_sec=left,
                                project=project, opener=opener)
        out.append({"host": host, "port": port, "service": "redis", **res})
        try:
            from .events import emit

            if res.get("status") == "ok":
                if res.get("auth_required"):
                    await _record(
                        pid, host, port, kind="cred", title=f"Redis AUTH 可登录：{host}:{port}",
                        detail=f"redis-cli -h {host} -p {port} -a '<口令>' --no-auth-warning\n"
                               "仅验证 AUTH；INFO/GET 等后续只读动作由主 agent 决定。",
                        tags=["scout", "redis", "cred", f"port:{port}", f"host:{host}"],
                    )
                else:
                    await _record(
                        pid, host, port, kind="open", title=f"Redis 无需认证：{host}:{port}",
                        detail="PING 返回 +PONG；本层未执行 INFO/GET。",
                        tags=["scout", "redis", "noauth", f"port:{port}", f"host:{host}"],
                    )
                await emit(pid, "log", {
                    "level": "info", "message": f"scout：Redis 探测命中 {host}:{port}（已记入攻击图）",
                })
                break
            if res.get("status") == "refused":
                await _record(
                    pid, host, port, kind="negative", title=f"{host}:{port} 的 Redis 小字典均被拒绝",
                    detail=f"PING 要求认证；{int(res.get('attempts') or 0)} 次 AUTH 均明确拒绝。",
                    tags=["scout", "redis", "negative", f"port:{port}"],
                )
            else:
                await emit(pid, "log", {
                    "level": "warn",
                    "message": f"scout：Redis {host}:{port} 没试成（{res.get('reason') or '网络错误'}），不记口令死路",
                })
        except Exception:
            pass
    return out


def render_hits(ssh_results: Iterable[dict] | None = None,
                redis_results: Iterable[dict] | None = None) -> str:
    """把 scout 的正面命中渲染成可注入首轮指令的短摘要。

    阴性/网络不可用结果已经在日志和图中表达，这里只提升需要执行层立刻消费的
    新能力；口令本身不重复写进提示词。
    """
    lines: list[str] = []
    for rec in ssh_results or []:
        if not isinstance(rec, dict) or rec.get("status") != "ok":
            continue
        host, port = str(rec.get("host") or ""), rec.get("port") or 22
        user = str(rec.get("user") or "未知用户")
        if host:
            lines.append(f"· SSH 可登录：{user}@{host}:{port}；优先消费该凭证，不要重复速试。")
    for rec in redis_results or []:
        if not isinstance(rec, dict) or rec.get("status") != "ok":
            continue
        host, port = str(rec.get("host") or ""), rec.get("port") or 6379
        if not host:
            continue
        if rec.get("auth_required"):
            lines.append(f"· Redis AUTH 可登录：{host}:{port}；口令见攻击图凭证节点。")
        else:
            lines.append(f"· Redis 无需认证：{host}:{port}；PING 已确认 +PONG。")
    if not lines:
        return ""
    return "【scout 命中（代码确认的新事实）】\n" + "\n".join(lines)
