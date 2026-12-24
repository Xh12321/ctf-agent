"""传输通道（Channel）抽象（P42-4）。

## 为什么需要它

`com-1-005 三层内网-嵌套 SSRF` 这轮零 flag：模型知道"有 SSRF"，但不会
**用 SSRF 当腿再打下一层**。图谱里只有 `PIVOTS_TO` 边（"能到哪"），
没有"这条腿能做什么"——能发哪些协议、有没有回显、能不能出网。

于是内网题退化成"本机直连"：本机到不了第二层，就永远打不动。

## 通道存在哪里

不新增节点类型（`NodeType` 是 Literal，加类型要迁移），而是把通道登记在
`foothold` / `vuln` 节点的 `detail.channel` 里：

    detail.channel = {
      "template": "http://10.0.177.1:8080/fetch?url={P}",   # {P} = urlencode(目标)
      "protocols": ["http", "gopher"],
      "echo": true,          # 有回显吗
      "egress": false,       # 能打到我的监听器吗
      "auth": "none",
      "note": "…"
    }

## 用法

    chans = channels_from_graph(graph)          # 列出候选
    ch = pick_channel(chans, "ch_abc")          # 按 id/key 取
    url = build_channel_url(ch, "http://10.0.0.9/admin")   # 拼出真实请求 URL
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

# 能当"腿"的特征词（标题/标签/证据里出现即算候选）
_CHANNEL_HINTS = re.compile(
    r"ssrf|open[\s_-]?proxy|proxy|gopher|redirect|url\s*获取|导入面|fetch|webhook|回连|外带",
    re.I,
)

_ALLOWED_PROTOCOLS = {"http", "https", "gopher", "dict", "file", "ftp", "ldap", "tcp", "raw"}


def _as_dict(x: Any) -> dict:
    return x if isinstance(x, dict) else {}


def normalize_channel(raw: dict) -> dict | None:
    """把任意来源的通道描述归一化。没有 template 的通道无法用，丢弃。"""
    tpl = str(_as_dict(raw).get("template") or "").strip()
    if not tpl:
        return None
    protos = []
    for p in _as_dict(raw).get("protocols") or ["http"]:
        p = str(p).strip().lower()
        if p in _ALLOWED_PROTOCOLS and p not in protos:
            protos.append(p)
    if not protos:
        protos = ["http"]
    return {
        "template": tpl,
        "protocols": protos,
        "echo": bool(_as_dict(raw).get("echo", True)),
        "egress": bool(_as_dict(raw).get("egress", False)),
        "auth": str(_as_dict(raw).get("auth") or "none"),
        "note": str(_as_dict(raw).get("note") or "")[:200],
    }


def _node_text(node: dict) -> str:
    detail = _as_dict(node.get("detail"))
    parts = [str(node.get("title") or ""), str(node.get("key") or ""), str(node.get("note") or "")]
    tags = node.get("tags") or []
    if isinstance(tags, list):
        parts.extend(str(t) for t in tags)
    elif isinstance(tags, str):
        parts.append(tags)
    parts.append(str(detail.get("evidence") or ""))
    return " ".join(parts)


def _guess_template(node: dict) -> str:
    """从证据里猜通道模板：抓第一个带查询参数的 URL，把参数值换成 {P}。"""
    text = _node_text(node)
    m = re.search(r"https?://[^\s'\"<>)]+\?[^\s'\"<>)]+", text)
    if not m:
        return ""
    url = m.group(0)
    head, _, query = url.partition("?")
    if "=" not in query:
        return ""
    first = query.split("&", 1)[0]
    key, _, _val = first.partition("=")
    if not key:
        return ""
    return f"{head}?{key}={{P}}"


def channels_from_graph(graph: dict | None) -> list[dict]:
    """从图里挑出可用作传输通道的节点。

    两类：
    1. 显式登记过 `detail.channel` 的（最可靠，优先）；
    2. 标题/标签/证据命中 ssrf/proxy/gopher 等特征的 `vuln`/`foothold` 节点，
       额外从证据里猜出模板（猜不到就只列出来提醒登记）。
    """
    out: list[dict] = []
    for node in (graph or {}).get("nodes") or []:
        if not isinstance(node, dict):
            continue
        tags = {str(t).lower() for t in (node.get("tags") or [])} if isinstance(node.get("tags"), list) else set()
        if str(node.get("status") or "").lower() == "stale" or tags & {"stale", "retest_required"}:
            continue  # old instance channels must be re-proved before use
        ntype = str(node.get("type") or "")
        detail = _as_dict(node.get("detail"))
        explicit = detail.get("channel")
        ch = normalize_channel(explicit) if isinstance(explicit, dict) else None
        if ch is None and ntype in ("vuln", "foothold", "service", "info"):
            if _CHANNEL_HINTS.search(_node_text(node)):
                guessed = _guess_template(node)
                if guessed:
                    ch = normalize_channel({"template": guessed,
                                            "protocols": ["http"],
                                            "echo": True,
                                            "note": "从证据里猜出的模板，用前先验一次"})
        if not ch:
            continue
        ch = dict(ch)
        ch["id"] = str(node.get("id") or node.get("key") or "")
        ch["node_key"] = str(node.get("key") or "")
        ch["title"] = str(node.get("title") or "")
        ch["type"] = ntype
        ch["registered"] = isinstance(explicit, dict)
        out.append(ch)
    out.sort(key=lambda c: (0 if c["registered"] else 1, -len(c["template"])))
    return out


def pick_channel(channels: list[dict], ref: str) -> dict | None:
    ref = str(ref or "").strip()
    if not ref:
        return None
    for c in channels:
        if ref in (c.get("id"), c.get("node_key"), c.get("title")):
            return c
    for c in channels:
        if ref and (ref in str(c.get("title") or "") or ref in str(c.get("template") or "")):
            return c
    return None


def build_channel_url(channel: dict, target: str, *, raw: bool = False) -> str:
    """把目标塞进通道模板。

    默认 `{P}` = URL 编码后的目标（绝大多数 SSRF 参数要编码）；`raw=True` 时用 `{P_RAW}`
    或直接不编码（某些 gopher/dict 场景需要原样）。
    """
    tpl = str((channel or {}).get("template") or "")
    target = str(target or "")
    if "{P" not in tpl:
        return tpl
    if raw:
        if "{P_RAW}" in tpl:
            return tpl.replace("{P_RAW}", target).replace("{P}", target)
        return tpl.replace("{P}", target)
    payload = quote(target, safe="")
    return tpl.replace("{P_RAW}", payload).replace("{P}", payload)


def channel_summary(channels: list[dict], limit: int = 6) -> str:
    """给 prompt / 工具返回用的紧凑通道清单。"""
    if not channels:
        return ""
    lines = []
    for c in channels[:limit]:
        flag = "".join([
            "回显" if c.get("echo") else "盲打",
            "/可出网" if c.get("egress") else "",
            "/" + ",".join(c.get("protocols") or []),
        ])
        lines.append(f"  · [{c.get('id')}] {c.get('title') or c.get('node_key')} "
                     f"({flag}) 模板={c.get('template')}")
    return "\n".join(lines)
