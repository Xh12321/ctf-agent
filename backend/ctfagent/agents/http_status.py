"""从 curl/wget/httpie 输出里提取 HTTP 状态码（2026-12-16，D-10）。

## 为什么单独放这里

D-9 时只在 tools.py 里做了一份只认 `HTTP/x NNN` 行、且不绑命令的解析；
D-10 审计指出两处漏判（`-w '%{http_code}'` 裸三位码、100 Continue 取错）
和一处误判（`grep -r "HTTP/1.1 200"` 也拿到 status=200）。

现在统一在这里：
- **必须绑定命令是 HTTP 客户端**（curl/wget/http/https/httpie/xh），
  日志里出现的状态行不算；
- 多条状态行取**最后一条**（跳转链 / 100-continue 以最终响应为准）；
- 命令是 HTTP 客户端且 stdout 整体就是裸三位码时接受（`-w '%{http_code}'`）。
"""
from __future__ import annotations

import os
import re
import shlex

_HTTP_STATUS_LINE_RE = re.compile(r"(?m)^\s*HTTP/\d(?:\.\d)?\s+([1-5]\d\d)\b")
_BARE_STATUS_RE = re.compile(r"^\s*([1-5]\d\d)\s*$")

# 2026-12-16 D-14：不再对整条命令做字符串判断，改成**分段 + 首个非包装 token**。
# D-11 只修了客户端一侧（token 判据），reader 仍是整串开头匹配 —— 于是
# `sudo grep -r curl` 假成功、`cat urls | xargs curl` 假失败。两边都要按段判。
_CLIENTS = frozenset({"curl", "wget", "http", "https", "httpie", "xh"})
_READERS = frozenset({
    "grep", "egrep", "fgrep", "zgrep", "cat", "less", "more", "head", "tail",
    "awk", "sed", "strings", "journalctl", "zcat", "bzcat", "xzcat", "rg", "ack",
})
_WRAPPERS = frozenset({
    "sudo", "env", "timeout", "nice", "nohup", "exec", "command", "stdbuf",
    "watch", "xargs", "bash", "sh", "zsh", "docker", "busybox", "ssh",
    "podman", "nerdctl", "crictl", "kubectl", "su", "doas",
})
# 容器类：子命令 + 容器/pod 名是位置参数（D-15）
_CONTAINER_WRAPPERS = frozenset({"docker", "podman", "nerdctl", "crictl", "kubectl"})
_REMOTE_WRAPPERS = frozenset({"ssh", "su", "doas"})
# 这些包装器的某些开关会吃一个值（否则会把值当命令名）。
_VALUE_FLAGS = {
    "sudo": {"-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "--chdir"},
    "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "nice": {"-n", "--adjustment"},
    "watch": {"-n", "--interval"},
    "xargs": {"-n", "--max-args", "-P", "--max-procs", "-I", "--replace",
              "-L", "--max-lines", "-d", "--delimiter", "-E", "-s", "-a"},
    "stdbuf": {"-i", "-o", "-e"},
    "ssh": {"-i", "-p", "-l", "-o", "-F", "-L", "-R", "-D"},
    "doas": {"-u", "-C"},
    "docker": {"-H", "--host", "--context", "-c", "--config", "--log-level",
               "-p", "--publish", "--name", "-v", "--volume", "-e", "--env",
               "--network", "--workdir", "-u", "--user", "--entrypoint",
               "--add-host", "--label", "-l", "--memory", "--cpus",
               "-f", "--file", "--project-name"},
    "podman": {"-H", "--host", "--context", "-c", "--config", "--log-level",
               "-p", "--publish", "--name", "-v", "--volume", "-e", "--env",
               "--network", "--workdir", "-u", "--user", "--entrypoint",
               "--add-host", "--label", "-l", "--memory", "--cpus",
               "-f", "--file", "--project-name"},
    "nerdctl": {"-H", "--host", "--namespace", "-n", "--name", "-p", "--publish",
                "-v", "--volume", "-e", "--env", "--network", "--workdir"},
    "crictl": {"-r", "--runtime-endpoint", "-i", "--image-endpoint", "-c", "--config",
               "-t", "--timeout"},
    "kubectl": {"-n", "--namespace", "--context", "--kubeconfig", "-s", "--server",
                "--user", "--cluster", "--token", "-o", "--output"},
}
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SEGMENT_RE = re.compile(r"[;&|\n]+")


def _drop_env_prefix(toks: list[str]) -> list[str]:
    """只去掉**前缀**的 VAR= 赋值；别处（如 `ssh -o KEY=VAL` 的值）不能删。"""
    out = list(toks)
    while out and _ENV_ASSIGN_RE.match(out[0]):
        out = out[1:]
    return out


def _classify_segment(segment: str, depth: int = 0) -> str:
    """一个管道段（或子命令）归为 client / reader / other（看首个非包装 token）。"""
    if depth > 4:
        return "other"
    try:
        toks = shlex.split(segment)
    except ValueError:
        toks = segment.split()
    toks = _drop_env_prefix(toks)
    if not toks:
        return "other"
    while toks:
        head = os.path.basename(toks[0])
        if head in _CLIENTS:
            return "client"
        if head in _READERS:
            return "reader"
        if head not in _WRAPPERS:
            return "other"
        rest = toks[1:]
        base = head
        depth += 1
        if depth > 4:
            return "other"
        i = 0
        nested = None
        while i < len(rest):
            tok = rest[i]
            if tok in ("-c", "--command") and base in ("bash", "sh", "zsh", "su"):
                if i + 1 < len(rest):
                    nested = rest[i + 1]
                i = len(rest)
                break
            if tok.startswith("-"):
                i += 1
                if tok == "--":
                    break
                if tok in _VALUE_FLAGS.get(base, frozenset()):
                    i += 1
                continue
            break
        if nested is not None:
            return _classify_segment(nested, depth)
        if base in _CONTAINER_WRAPPERS:
            # 子命令（exec/run…）；compose/container 等还有更深一层子命令
            if i < len(rest) and not rest[i].startswith("-"):
                sub = rest[i]
                i += 1
                if sub in ("compose", "container", "image", "network", "secret",
                           "config", "system", "volume"):
                    # compose 的选项（如 -f x.yml）夹在两级子命令之间
                    while i < len(rest) and rest[i].startswith("-"):
                        tok = rest[i]
                        i += 1
                        if tok == "--":
                            break
                        if tok in _VALUE_FLAGS.get(base, frozenset()):
                            i += 1
                    if i < len(rest) and not rest[i].startswith("-"):
                        i += 1   # 更深一层子命令（compose exec …）
            # 子命令之后的选项
            while i < len(rest) and rest[i].startswith("-"):
                tok = rest[i]
                i += 1
                if tok == "--":
                    break
                if tok in _VALUE_FLAGS.get(base, frozenset()):
                    i += 1
            # 容器/pod 名（位置参数）
            if i < len(rest):
                i += 1
            if i < len(rest) and rest[i] == "--":
                i += 1
            tail = _drop_env_prefix(rest[i:])
            if len(tail) == 1 and any(ch in tail[0] for ch in " \t"):
                return _classify_segment(tail[0], depth)
            toks = tail
            if not toks:
                return "other"
            continue
        if base == "ssh":
            if i < len(rest):
                i += 1   # host
            tail = _drop_env_prefix(rest[i:])
            if len(tail) == 1 and any(ch in tail[0] for ch in " \t"):
                return _classify_segment(tail[0], depth)
            toks = tail
            if not toks:
                return "other"
            continue
        if base == "su":
            # su [option] [-] [user] [-c cmd]
            if i < len(rest) and rest[i] == "-":
                i += 1
            if i < len(rest) and not rest[i].startswith("-"):
                i += 1   # user
            while i < len(rest) and rest[i].startswith("-"):
                tok = rest[i]
                if tok in ("-c", "--command") and i + 1 < len(rest):
                    return _classify_segment(rest[i + 1], depth)
                i += 1
                if tok == "--":
                    break
                if tok in _VALUE_FLAGS.get(base, frozenset()):
                    i += 1
            tail = _drop_env_prefix(rest[i:])
            if len(tail) == 1 and any(ch in tail[0] for ch in " \t"):
                return _classify_segment(tail[0], depth)
            toks = tail
            if not toks:
                return "other"
            continue
        if base == "doas":
            toks = _drop_env_prefix(rest[i:])
            if not toks:
                return "other"
            continue
        if base == "timeout":
            if i < len(rest):
                i += 1   # 跳过 duration
        rest_tail = _drop_env_prefix(rest[i:])
        if base == "xargs" and rest_tail and rest_tail[0] == "--":
            rest_tail = rest_tail[1:]
        if base in ("bash", "sh", "zsh") and len(rest_tail) == 1 and any(
            ch in rest_tail[0] for ch in " \t"
        ):
            return _classify_segment(rest_tail[0], depth)
        toks = rest_tail
        if not toks:
            return "other"
    return "other"


def _segment_kinds(command: str) -> list[str]:
    return [_classify_segment(s) for s in _SEGMENT_RE.split(str(command or ""))]


def looks_like_http_cmd(command: str) -> bool:
    """命令会不会发 HTTP 请求（状态码解析的闸，D-11 + D-14 分段判据）。"""
    return any(k == "client" for k in _segment_kinds(command))


def _bare_status(text: str) -> int | None:
    m = _BARE_STATUS_RE.match(text)
    return int(m.group(1)) if m else None


def http_status_from_stdout(stdout: str, command: str = "") -> int | None:
    """从 stdout 取最终 HTTP 状态码；认不出或不是 HTTP 命令就返回 None。

    三层（D-10 / D-11 / D-14）：
    1. 命令（任一分段）是 HTTP 客户端 → 取**最后一条** `HTTP/x NNN` 状态行；
    2. 命令是 HTTP 客户端且 stdout 整体是裸三位码（`curl -w '%{http_code}'`）→ 该码；
    3. stdout 是裸三位码且命令里有 `://`，且**没有任何 reader 分段**（非 curl
       客户端：python requests / nc / openssl s_client）→ 该码。
    """
    cmd = str(command or "")
    text = str(stdout or "")
    kinds = _segment_kinds(cmd)
    if "client" in kinds:
        hits = _HTTP_STATUS_LINE_RE.findall(text)
        if hits:
            try:
                return int(hits[-1])
            except ValueError:
                return None
        return _bare_status(text)
    if "reader" not in kinds and "://" in cmd:
        return _bare_status(text)
    return None
