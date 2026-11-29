"""curl 观测：shim 安装 + trace 文件读写（P35-1，2026-11-25）。

## 背景

三大试题集实测：`run_cmd` 10718 次里 **2740 次（26%）含 curl**，而走
`http_request` 的只有 3013 次 —— 约一半 HTTP 流量是裸 curl，不进
`http_exchanges`、不触发 `http_graph_land`。图因此稀疏、信号为空，
lesson 注入落空（42 道题注入 0 条手法）。

现有 `parse_curl_http` 只能从 stdout 的 `HTTP/1.1 200` 反推状态，而
**只有 19% 的 curl 命令带 `-i`**，且 43% 的命令一条打多个 URL 只解析第一个。

## 本模块

- `ensure_shim()`：把 `scripts/curl-trace.sh` 装到
  `<workspaces>/_shim/bin/curl`（幂等），返回该目录；
- `trace_path(pid)`：每题一份 `http_trace.jsonl`；
- `mark()` / `read_new()`：命令执行前后按字节偏移读增量，天然支持并发。

runner 负责把 shim 目录前置进 PATH 并注入 `CTF_AGENT_HTTP_TRACE`；
`agents/tools.py::run_cmd` 负责消费增量并落图 + 记库。
"""
from __future__ import annotations

import json
import os
from pathlib import Path

_SHIM_NAME = "curl"
_SHIM_SRC = Path("scripts") / "curl-trace.sh"


def shim_dir() -> Path:
    """shim 放 data_dir 下，不放 workspaces —— 后者是题库工作区，不该混进工具。"""
    from .config import settings

    return Path(str(settings.data_dir)) / "_shims" / "bin"


def ensure_shim() -> str | None:
    """安装/刷新 curl shim，返回要前置进 PATH 的目录；失败返回 None。"""
    try:
        from .config import REPO_ROOT

        src = Path(str(REPO_ROOT)) / _SHIM_SRC
        if not src.is_file():
            return None
        dst_dir = shim_dir()
        dst_dir.mkdir(parents=True, exist_ok=True)
        dst = dst_dir / _SHIM_NAME
        want = src.read_bytes()
        try:
            same = dst.is_file() and dst.read_bytes() == want
        except OSError:
            same = False
        if not same:
            tmp = dst.with_suffix(".tmp")
            tmp.write_bytes(want)
            os.chmod(tmp, 0o755)
            os.replace(tmp, dst)
        else:
            try:
                os.chmod(dst, 0o755)
            except OSError:
                pass
        return str(dst_dir)
    except Exception:
        return None


def trace_path(project_id: str) -> Path:
    from .config import settings

    return Path(str(settings.workspaces_dir)) / str(project_id or "") / ".http_trace.jsonl"


def mark(path: Path | str | None) -> int:
    """命令执行前的文件大小，作为增量读取的起点。"""
    if not path:
        return 0
    try:
        return Path(path).stat().st_size
    except OSError:
        return 0


def read_new(path: Path | str | None, offset: int, *, limit: int = 128) -> list[dict]:
    """读 offset 之后新增的 trace 行（坏行/半行一律跳过）。"""
    if not path:
        return []
    out: list[dict] = []
    try:
        with open(path, "rb") as f:
            try:
                f.seek(max(0, int(offset)))
            except OSError:
                return []
            for raw in f:
                if len(out) >= limit:
                    break
                line = raw.decode("utf-8", "replace").strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                url = str(rec.get("url") or "").strip()
                if not url:
                    continue
                try:
                    status = int(rec.get("status") or 0)
                except (TypeError, ValueError):
                    status = 0
                out.append({
                    "method": str(rec.get("method") or "GET").upper(),
                    "url": url,
                    "status": status,
                    "exit": rec.get("exit"),
                })
    except OSError:
        return out
    return out
