"""保守且轻量的本地只读命令缓存。

只有明确的本地读取命令可以进入缓存。Python/脚本解释器、curl/wget、扫描与
漏洞利用工具一律不视为只读。目录列举、递归 find/grep 也不缓存，避免为了
构造 freshness 键而遍历目录、反过来拖慢每次 run_cmd。

``cache_key`` 对 cat/head/tail/read_file 的显式普通文件参数只做 O(参数个数)
次 lstat/stat。目录、glob、缺失文件或元数据错误都会得到一次性键，宁可真实
重跑，也不回放无法轻量证明仍有效的结果。
"""
from __future__ import annotations

import hashlib
import os
import re
import shlex
import stat
import time

_FILE_COMMANDS = frozenset({"cat", "head", "tail", "read_file"})
_STATE_COMMANDS = frozenset({"pwd", "whoami", "id"})
_READONLY_COMMANDS = _FILE_COMMANDS | _STATE_COMMANDS
_SHELL_META = frozenset("<>|&;`\r\n")


def _norm_cmd(cmd: str) -> str:
    return " ".join(str(cmd or "").split()).strip()


def _split(cmd: str) -> list[str]:
    try:
        return shlex.split(str(cmd or ""), posix=True)
    except (TypeError, ValueError):
        return []


def _has_short_option(tokens: list[str], option: str) -> bool:
    return any(
        token.startswith("-") and not token.startswith("--") and option in token[1:]
        for token in tokens
    )


def _file_operands(tokens: list[str]) -> list[str] | None:
    """提取简单文件参数；不理解或依赖 stdin/glob 的形式返回 None。"""
    if not tokens or tokens[0] not in _FILE_COMMANDS:
        return None
    exe = tokens[0]
    args = tokens[1:]
    operands: list[str] = []
    i = 0
    options_with_values = {"-n", "-c", "--lines", "--bytes"} if exe in {"head", "tail"} else set()
    while i < len(args):
        token = args[i]
        if token == "--":
            operands.extend(args[i + 1:])
            break
        if token in options_with_values:
            i += 2
            continue
        if token.startswith("-"):
            i += 1
            continue
        operands.append(token)
        i += 1
    if not operands or any(
        not item or item == "-" or any(ch in item for ch in "*?[")
        for item in operands
    ):
        return None
    return operands


def is_readonly(cmd: str) -> bool:
    """只接受无需目录扫描即可构造轻量 freshness 键的简单本地读取。"""
    raw = str(cmd or "").strip()
    if not raw or any(ch in raw for ch in _SHELL_META) or "$" in raw:
        # 多命令、管道、重定向、替换和变量展开都保守放弃。
        return False
    tokens = _split(raw)
    if not tokens or tokens[0] not in _READONLY_COMMANDS:
        return False
    exe = tokens[0]
    if exe == "tail" and (
        _has_short_option(tokens[1:], "f")
        or _has_short_option(tokens[1:], "F")
        or any(token.startswith("--follow") for token in tokens[1:])
    ):
        return False
    if exe in _FILE_COMMANDS:
        return _file_operands(tokens) is not None
    return True


_HTTP_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)
# 只认文本里能证明的远端 HTTP 写：URL 由 is_http_state_change 统一要求存在。
# curl 覆盖 -d/--data*/--data-urlencode、-F/--form/--form-string、--json、
# -T/--upload-file、-X/--request 写方法与 cookie-jar；probe.py 系列脚本用
# 同一组写旗标判断（裸 GET 探测不清缓存）。
_HTTP_WRITE_RE = re.compile(
    r"(?i)(?:\bcurl\b[^;&\n]*(?:"
    r"\s-d(?:\s|=)|\s--data(?:-raw|-binary|-ascii|-urlencode)?\b|"
    r"\s-T\b|\s--upload-file\b|\s--post-data\b|\s--post-file\b|"
    r"\s-F(?:\s|=|\S)|\s--form(?:-string)?(?:\s|=)|\s--json(?:\s|=)|"
    r"\s-X\s*(?:POST|PUT|PATCH|DELETE)\b|"
    r"\s--request(?:=|\s+)(?:POST|PUT|PATCH|DELETE)\b|"
    r"\s(?:-c|--cookie-jar)(?:\s|=))|"
    r"\b(?:probe|cmdprobe|oracleprobe|include_probe|cloudprobe)\.py\b[^;&\n]*(?:"
    r"\s-X\s*(?:POST|PUT|PATCH|DELETE)\b|"
    r"\s--request(?:=|\s+)(?:POST|PUT|PATCH|DELETE)\b|"
    r"\s--method(?:=|\s+)(?:POST|PUT|PATCH|DELETE)\b|"
    r"\s--json(?:\s|=)|\s(?:-F|--form(?:-string)?)(?:\s|=)|"
    r"\s--data(?:-raw|-binary|-ascii|-urlencode)?(?:\s|=)|\s-d(?:\s|=))|"
    r"\bwget\b[^;&\n]*(?:--post-(?:data|file)|--body-(?:data|file)|"
    r"--method(?:=|\s+)(?:POST|PUT|PATCH|DELETE))|"
    r"\b(?:requests|httpx|session|s)\.(?:post|put|patch|delete)\s*\(|"
    r"\bmethod\s*=\s*['\"](?:POST|PUT|PATCH|DELETE)['\"]|"
    r"\bhttp\s+(?:POST|PUT|PATCH|DELETE)\s+)"
)


def is_http_state_change(cmd: str) -> bool:
    """只识别命令文本中真实可见的远端 HTTP 写/认证跳转。

    普通 python/solve、本地编译、文件处理即使复杂也不清 HTTP 缓存。无法证明
    有 HTTP URL 时不猜测副作用；Guard/Scope 仍负责实际命令准入。
    """
    raw = str(cmd or "")
    urls = _HTTP_URL_RE.findall(raw)
    if not urls:
        return False
    if _HTTP_WRITE_RE.search(raw):
        return True
    try:
        from ..http_cache import is_auth_transition
        return any(is_auth_transition(url.rstrip("),;")) for url in urls)
    except Exception:
        return False


def _file_metadata_fingerprint(cmd: str, cwd: str) -> str:
    tokens = _split(cmd)
    operands = _file_operands(tokens)
    if operands is None:
        raise ValueError("no explicit regular-file operands")
    rows = []
    for operand in operands:
        path = operand if os.path.isabs(operand) else os.path.join(cwd, operand)
        path = os.path.normpath(path)
        link = os.lstat(path)
        target = os.stat(path)
        if not stat.S_ISREG(target.st_mode):
            raise ValueError(f"not a regular file: {operand}")
        rows.append((
            path,
            (link.st_dev, link.st_ino, link.st_mode, link.st_size,
             link.st_mtime_ns, link.st_ctime_ns),
            (target.st_dev, target.st_ino, target.st_mode, target.st_size,
             target.st_mtime_ns, target.st_ctime_ns),
        ))
    return hashlib.sha256(repr(rows).encode("utf-8", "surrogateescape")).hexdigest()


class CmdCache:
    """命令级去重缓存；调用方仍须先用 ``is_readonly`` 做准入。"""

    def __init__(self) -> None:
        self._items: dict[str, tuple[float, dict]] = {}

    def get(self, key: str, *, ttl: float = 60.0) -> dict | None:
        row = self._items.get(key)
        if not row:
            return None
        ts, val = row
        if time.monotonic() - ts > ttl:
            return None
        return val

    def get_stale(self, key: str) -> dict | None:
        """忽略 TTL 取最后一次结果；文件 freshness 由 metadata key 保证。"""
        row = self._items.get(key)
        return row[1] if row else None

    def put(self, key: str, val: dict) -> None:
        self._items[key] = (time.monotonic(), val)
        if len(self._items) > 200:
            oldest = min(self._items.items(), key=lambda kv: kv[1][0])[0]
            self._items.pop(oldest, None)


def cache_for(ctx) -> CmdCache:
    c = getattr(ctx, "_cmd_cache", None)
    if c is None:
        c = CmdCache()
        setattr(ctx, "_cmd_cache", c)
    return c


def cache_key(cmd: str, cwd: str = "") -> str:
    """返回含 cwd 与少量文件元数据的键；无法轻量验证时禁止后续命中。"""
    raw = str(cmd or "").strip()
    normalized_cwd = os.path.abspath(cwd or ".")
    if not is_readonly(raw):
        return f"{normalized_cwd}::{_norm_cmd(raw)}"
    canonical = tuple(_split(raw))
    fingerprint = "state"
    if canonical and canonical[0] in _FILE_COMMANDS:
        try:
            fingerprint = _file_metadata_fingerprint(raw, normalized_cwd)
        except Exception:
            # 一次性键安全降级；不能共享同一个“未知”键。
            fingerprint = f"uncacheable:{time.monotonic_ns()}"
    return f"{normalized_cwd}::{canonical!r}::{fingerprint}"
