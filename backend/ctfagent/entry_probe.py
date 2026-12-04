"""开局探测：靶场一起来，**代码**先把入口认一遍，再让模型开工。

## 为什么（P77，抄 rui-ctf-agent 的 opening_probe）

我们的首轮有好几个回合是花在"摸入口"上的：先 `http_request /`、再 `curl -I`、
再 `nc` 看端口——这些是**确定性**的事，模型做只是慢且容易漏。
rui 的做法是靶场就绪即由代码探测（端口/nmap/HTTP 标题/SSH 认证方式/几组常见口令），
结果作为"经工具确认的事实"进图，模型一开局就有事实可用。依据：
PrivEscalate 2609.09087（给通用执行者加确定性枚举，不改模型就超过基线）、
KaliBench 2610.02206（没有工具提示时开源模型的命令完全正确率不超过 42%）。

## 我们做哪一部分

只做**入口**（平台给的那几个 host:port），不做全网段扫描：
- TCP 连得上吗；
- 服务先说话的（SSH/FTP/SMTP…）读它的 banner；
- 像 HTTP 的发一个 `GET /`，取状态码、`Server` 头、`<title>`、`Content-Type`。
不确定的东西（目录、参数、指纹深挖）仍交给模型——那才需要判断。

作用域安全：只探 `scope` 里已有的 host/port（平台下发的容器地址），
不自己扩大范围。
"""
from __future__ import annotations

import asyncio
import json
import re
from typing import Any

from .config import settings
from .graph import store as gstore
from .graph.model import NodeIn

_BANNER_RE = re.compile(r"^(SSH|FTP|SMTP|POP3|IMAP|MySQL|PostgreSQL|Redis|RFB|220)", re.I)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_STATUS_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})")


def _norm_host(h: Any) -> str:
    s = str(h or "").strip().lower()
    s = s.split("://", 1)[-1].split("/", 1)[0]
    return s


def entries_from_project(project: dict | None, *, max_entries: int = 6) -> list[tuple[str, int]]:
    """从项目 scope 里取入口 (host, port) 列表（不扩范围）。"""
    if not project:
        return []
    try:
        from .scope import Scope

        raw_scope = project.get("scope")
        if isinstance(raw_scope, str):
            try:
                raw_scope = json.loads(raw_scope or "{}")
            except Exception:
                raw_scope = {}
        scope = Scope.from_dict(raw_scope if isinstance(raw_scope, dict) else None)
    except Exception:
        return []
    hosts: list[str] = []
    for t in list(scope.targets or []):
        raw = str(t or "").strip()
        if not raw:
            continue
        hosts.append(_norm_host(raw))
    if not hosts:
        # 兜底：有些项目只在 target 上写了 "host:port"
        tgt = str(project.get("target") or "").strip()
        if tgt:
            hosts.append(_norm_host(tgt))
    ports = [int(p) for p in (scope.ports or []) if isinstance(p, int) or str(p).isdigit()]
    out: list[tuple[str, int]] = []
    for h in hosts:
        hp, _, hport = h.rpartition(":")
        host, port = (hp, hport) if hp and hport.isdigit() else (h, "")
        cand = [int(port)] if port else (ports or [80])
        for p in cand:
            key = (host, int(p))
            if host and key not in out:
                out.append(key)
            if len(out) >= max_entries:
                return out
    return out


async def probe_entry(host: str, port: int, *, timeout: float = 2.0) -> dict:
    """探一个入口：TCP → banner / HTTP 状态 + Server + title。"""
    rec: dict[str, Any] = {
        "host": host, "port": int(port), "state": "closed", "banner": "",
        "status": 0, "server": "", "title": "", "ctype": "", "error": "",
    }
    reader = writer = None
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, int(port)), timeout)
    except Exception as e:
        rec["error"] = type(e).__name__
        return rec
    rec["state"] = "open"
    try:
        # 服务自己先说话的那种：给 0.35s 读 banner，读不到就当 HTTP 打。
        first = b""
        try:
            first = await asyncio.wait_for(reader.read(256), 0.35) or b""
        except asyncio.TimeoutError:
            first = b""
        if first and _BANNER_RE.match(first.decode("latin-1", "replace").strip()):
            rec["banner"] = first.decode("latin-1", "replace").strip()[:160]
            return rec
        req = (f"GET / HTTP/1.0\r\nHost: {host}\r\n"
               "User-Agent: ctfagent-probe/1.0\r\nAccept: */*\r\n\r\n")
        try:
            writer.write(req.encode("latin-1", "replace"))
            await writer.drain()
            data = first + (await asyncio.wait_for(reader.read(4096), timeout))
        except Exception:
            data = first
        if not data:
            return rec
        # 中文标题很常见：先按 utf-8 解，解不开（二进制/其它编码）再退回 latin-1。
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("latin-1", "replace")
        head, _, body = text.partition("\r\n\r\n")
        m = _STATUS_RE.match(head.strip())
        if m:
            rec["status"] = int(m.group(1))
        for line in head.splitlines():
            low = line.lower()
            if low.startswith("server:"):
                rec["server"] = line.split(":", 1)[1].strip()[:80]
            elif low.startswith("content-type:"):
                rec["ctype"] = line.split(":", 1)[1].strip()[:60]
        tm = _TITLE_RE.search(body) or _TITLE_RE.search(text)
        if tm:
            rec["title"] = " ".join(tm.group(1).split())[:120]
        if not rec["status"] and not rec["server"]:
            # 不是 HTTP：把首行当 banner 记下来
            rec["banner"] = head.splitlines()[0][:160] if head else ""
        return rec
    finally:
        try:
            if writer is not None:
                writer.close()
        except Exception:
            pass


async def probe_project(project: dict | None, *, timeout: float = 2.0,
                       total_timeout: float | None = None) -> list[dict]:
    """并发探完所有入口（总时长有上限，绝不拖住开局）。"""
    entries = entries_from_project(project)
    if not entries:
        return []
    total = float(total_timeout or getattr(settings, "entry_probe_timeout_sec", 8) or 8)
    try:
        return list(await asyncio.wait_for(
            asyncio.gather(*[probe_entry(h, p, timeout=timeout) for h, p in entries],
                           return_exceptions=False),
            total,
        ))
    except asyncio.TimeoutError:
        return []


def _line(rec: dict) -> str:
    addr = f"{rec['host']}:{rec['port']}"
    if rec.get("state") != "open":
        return f"· {addr}  连不上（{rec.get('error') or 'closed'}）"
    bits = []
    if rec.get("status"):
        bits.append(f"HTTP {rec['status']}")
    if rec.get("server"):
        bits.append(f"Server: {rec['server']}")
    if rec.get("title"):
        bits.append(f"title: {rec['title']}")
    if rec.get("banner"):
        bits.append(f"banner: {rec['banner'][:80]}")
    if not bits:
        bits.append("TCP 通，但没认出协议")
    return f"· {addr}  " + "，".join(bits)


def render(records: list[dict], *, limit: int = 6) -> str:
    if not records:
        return ""
    lines = ["【开局探测（代码做的，以下是已确认事实）】"]
    lines.extend(_line(r) for r in records[:limit])
    lines.append("从这里往下想；已经认过的服务不要再重复摸（再打一次也不会多出信息）。")
    return "\n".join(lines)


async def record(project: dict | None, project_id: str, run_id: str | None,
                 records: list[dict]) -> None:
    """把探测结果写进攻击图（service 节点）+ 落日志。"""
    for r in records or []:
        if r.get("state") != "open":
            continue
        host, port = r["host"], int(r["port"])
        desc = "，".join(x for x in (
            f"HTTP {r['status']}" if r.get("status") else "",
            f"Server {r['server']}" if r.get("server") else "",
            f"title {r['title']}" if r.get("title") else "",
            f"banner {r['banner'][:80]}" if r.get("banner") else "",
        ) if x) or "TCP 通"
        try:
            await gstore.upsert_node(
                project_id,
                NodeIn(key=f"service:{host}:{port}", type="service",
                       title=f"{host}:{port} {r.get('server') or ''}".strip()[:80],
                       detail=f"开局探测（代码）：{desc}",
                       severity="info",
                       tags=["probe", f"host:{host}", f"port:{port}"]),
                run_id=run_id,
            )
        except Exception:
            continue
    try:
        from .events import emit

        await emit(project_id, "log", {
            "level": "info",
            "message": "开局探测完成：" + "；".join(
                f"{r['host']}:{r['port']}={('open' if r.get('state') == 'open' else 'closed')}"
                for r in (records or [])[:6]),
        }, run_id=run_id)
    except Exception:
        pass


def signature(project: dict | None) -> str:
    """入口指纹：入口变了才重探（同一入口每轮重摸是白烧往返）。"""
    try:
        return json.dumps(entries_from_project(project), ensure_ascii=False)
    except Exception:
        return ""


_INFLIGHT: set[str] = set()
# 已探过的（项目, 入口指纹）。放进程内存而不是只靠 config：config 在多个写入方
# 之间是 read-modify-write，实测会被 hunt 状态等覆盖掉（probe_sig 落库后变 None），
# 于是同一入口被反复探。
_DONE: set[str] = set()


async def probe_and_record(project: dict | None, project_id: str,
                           run_id: str | None) -> str:
    """探测 + 进图 + 记配置（幂等）。返回注入用的文本（无入口/失败时为空）。

    同一回合里 lead 指令与 worker 指令会各调一次，而配置里的指纹要等探测完才落库，
    所以这里用**进程内在飞标记**挡住第二次，避免同一入口被连探两遍。
    """
    if not project_id:
        return ""
    sig = signature(project)
    if not sig or sig == "[]":
        return ""
    key = f"{project_id}|{sig}"
    if key in _DONE or key in _INFLIGHT:
        return ""
    _INFLIGHT.add(key)
    try:
        text = await _probe_once(project, project_id, run_id, sig)
    finally:
        _INFLIGHT.discard(key)
    if text:
        _DONE.add(key)
        if len(_DONE) > 4000:
            _DONE.clear()
            _DONE.add(key)
        # 同一回合里 worker 指令还会再调一次，直接让它在内存里就看到"已探过"
        try:
            if isinstance(project, dict):
                cfg = project.setdefault("config", {})
                if isinstance(cfg, dict):
                    cfg["entry_probe_sig"] = sig
        except Exception:
            pass
    return text


async def _probe_once(project: dict | None, project_id: str, run_id: str | None,
                      sig: str) -> str:
    records = await probe_project(project)
    text = render(records)
    if not records:
        return ""
    await record(project, project_id, run_id, records)
    try:
        from .projects import get_project, update_config

        proj = await get_project(project_id)
        if proj:
            cfg = dict(proj.get("config") or {})
            if cfg.get("entry_probe_sig") != sig:
                cfg["entry_probe_sig"] = sig
                await update_config(project_id, cfg)
    except Exception:
        pass
    return text
