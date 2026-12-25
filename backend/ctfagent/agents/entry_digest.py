"""入口探针的解析与渲染（纯函数，不碰网络）。

## 为什么有这一层

首跑（6 题 8 旗 530 次调用）里，每道题开局都是同一套动作各打一发：
主页头 → robots.txt → sitemap.xml → 页面源码里找链接/表单。**每题 4–6 次模型调用**，
而它们之间没有任何判断 —— 模型只是在收数据。2023 秒里有相当一部分就是这么花掉的
（实测 3.8 秒/次调用）。

所以把"只取数据、不做决策"的这几发改成一个工具：一次 `entry_probe` 拿回同样的东西，
调用数从 4–6 降到 1。解析和排版放在这个模块里，是为了能脱离网络单测 —— 工具本体只负责
把 `ctx.http` 的返回灌进来。
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

# 一次探针最多回多少条链接/表单：给模型"看得到入口"，而不是把首页抄一遍。
MAX_LINKS = 12
MAX_FORMS = 6
# 最值得先看的路径（按先验排序，命中越靠前越值得打）
INTERESTING_PATHS = re.compile(
    r"(?:admin|login|sign-?in|logout|api|upload|backup|bak|install|setup|debug|"
    r"console|config|\.git|\.env|\.svn|swagger|phpmyadmin|actuator|flag|readme|"
    r"wp-(?:admin|login|json|content)|graphql|health)",
    re.I,
)
# 静态资源不进链接清单：它们几乎从不通向旗，只会占上下文
STATIC_ASSET = re.compile(
    r"\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|bmp|webp|woff2?|ttf|eot|map|mp4|webm)"
    r"(?:[?#].*)?$",
    re.I,
)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_GENERATOR_RE = re.compile(
    r"""<meta[^>]+name\s*=\s*["']generator["'][^>]*content\s*=\s*["']([^"']+)["']""", re.I
)
_HREF_RE = re.compile(
    r"""(?:href|src|action)\s*=\s*(?:"([^"]{1,300})"|'([^']{1,300})'|([^\s"'>]{1,300}))""", re.I
)
_FORM_RE = re.compile(r"<form\b([^>]*)>", re.I | re.S)
_ACTION_RE = re.compile(r"""action\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""", re.I)
_METHOD_RE = re.compile(r"""method\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""", re.I)
_ROBOTS_LINE_RE = re.compile(r"^(?:user-agent|allow|disallow|sitemap)\s*:\s*\S", re.I | re.M)

DEFAULT_PATHS = ("/robots.txt", "/sitemap.xml")
MAX_EXTRA_PATHS = 6


def headers_lower(res: dict | None) -> dict[str, str]:
    raw = (res or {}).get("headers") or {}
    if isinstance(raw, dict):
        return {str(k).lower(): str(v) for k, v in raw.items()}
    out: dict[str, str] = {}
    try:
        for item in raw:                      # [(k, v)] 也接受
            k, v = item
            out[str(k).lower()] = str(v)
    except Exception:
        return {}
    return out


def title_of(body: str) -> str:
    m = _TITLE_RE.search(body or "")
    if not m:
        return ""
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", m.group(1))).strip()[:120]


def generator_of(body: str) -> str:
    m = _GENERATOR_RE.search(body or "")
    return re.sub(r"\s+", " ", m.group(1)).strip()[:80] if m else ""


def links_of(base_url: str, body: str) -> list[str]:
    """页面里"值得再点一下"的链接：同源、非静态资源、按先验排序。"""
    seen: dict[str, None] = {}
    for m in _HREF_RE.finditer(body or ""):
        raw = (m.group(1) or m.group(2) or m.group(3) or "").strip()
        if not raw or raw.startswith(("#", "mailto:", "javascript:", "data:", "tel:")):
            continue
        try:
            absolute = urljoin(base_url, raw)
        except Exception:
            continue
        p = urlparse(absolute)
        if p.scheme not in ("http", "https"):
            continue
        if STATIC_ASSET.search(p.path or ""):
            continue
        path = (p.path or "/") + (f"?{p.query}" if p.query else "")
        key = f"{p.scheme}://{p.netloc}{path}"
        seen.setdefault(key, None)
    items = list(seen)
    base = urlparse(base_url)
    same_host = [u for u in items if urlparse(u).netloc == base.netloc]
    other = [u for u in items if urlparse(u).netloc != base.netloc]
    interesting = [u for u in same_host if INTERESTING_PATHS.search(urlparse(u).path or "")]
    rest = [u for u in same_host if u not in interesting]
    ordered = interesting + rest + other
    return ordered[:MAX_LINKS]


def forms_of(base_url: str, body: str) -> list[dict]:
    out: list[dict] = []
    for m in _FORM_RE.finditer(body or ""):
        attrs = m.group(1) or ""
        action_m = _ACTION_RE.search(attrs)
        method_m = _METHOD_RE.search(attrs)
        action = (action_m.group(1) or action_m.group(2) or action_m.group(3) or "") if action_m else ""
        method = (method_m.group(1) or method_m.group(2) or method_m.group(3) or "get") if method_m else "get"
        try:
            action_url = urljoin(base_url, action or base_url)
        except Exception:
            action_url = action or base_url
        entry = {"method": method.strip().upper(), "action": action_url}
        if entry not in out:
            out.append(entry)
        if len(out) >= MAX_FORMS:
            break
    return out


def robots_entries(body: str) -> list[str]:
    """robots.txt 里有意义的行（User-agent / Allow / Disallow / Sitemap），最多 12 条。"""
    lines = [ln.strip() for ln in (body or "").splitlines() if _ROBOTS_LINE_RE.match(ln.strip())]
    return lines[:12]


def summarize(url: str, res: dict | None) -> dict:
    """把一次 HTTP 返回压成一条结构：状态、指纹、标题、链接、表单、体积。"""
    res = res or {}
    body = str(res.get("body") or res.get("text") or "")
    headers = headers_lower(res)
    status = res.get("status")
    row = {
        "url": url,
        "path": urlparse(url).path or "/",
        "status": status,
        "engine": str(res.get("engine") or ""),
        "blocked": bool(res.get("blocked")),
        "error": str(res.get("error") or ""),
        "server": headers.get("server", ""),
        "powered_by": headers.get("x-powered-by", ""),
        "title": title_of(body),
        "generator": generator_of(body),
        "size": len(body),
        "links": [],
        "forms": [],
        "robots": [],
        "is_page": False,
    }
    ctype = headers.get("content-type", "").lower()
    if status and str(status).startswith(("2", "3")) and (
        "html" in ctype or (not ctype and "<html" in body[:2000].lower())
    ):
        row["is_page"] = True
        row["links"] = links_of(url, body)
        row["forms"] = forms_of(url, body)
    if (row["path"] or "").lower().startswith("/robots.txt"):
        row["robots"] = robots_entries(body)
    return row


def fingerprint(row: dict) -> str:
    """从响应头/页面里拼一句指纹：不猜 CVE，只把"看得出是什么"的部分摆出来。"""
    bits = [b for b in (row.get("server"), row.get("powered_by"), row.get("generator")) if b]
    return " · ".join(bits)


def render(rows: list[dict], *, entry: str = "", flags: list[str] | None = None) -> str:
    """把若干条探针结果渲染成给模型看的一段文本（尽量短、信息密）。"""
    flags = [f for f in (flags or []) if f]
    lines: list[str] = []
    head = f"入口探针 {entry}" if entry else "入口探针"
    lines.append(head + f"（{len(rows)} 发请求，1 次工具调用）")
    for i, row in enumerate(rows, 1):
        if row.get("blocked"):
            lines.append(f"{i}. {row['path']} → ⛔ 被拦：{row.get('error') or '越界/守卫'}")
            continue
        if row.get("error") and not row.get("status"):
            lines.append(f"{i}. {row['path']} → ✗ {row['error']}")
            continue
        bits = [f"HTTP {row.get('status')}"]
        if row.get("engine"):
            bits.append(str(row["engine"]))
        if row.get("size"):
            bits.append(f"{row['size']}B")
        lines.append(f"{i}. {row['path']} → " + " · ".join(bits))
        detail_bits = []
        fp = fingerprint(row)
        if fp:
            detail_bits.append(f"指纹={fp}")
        if row.get("title"):
            detail_bits.append(f"title={row['title']}")
        if detail_bits:
            lines.append("   " + "  ".join(detail_bits))
        if row.get("robots"):
            lines.append("   robots: " + " | ".join(row["robots"][:8]))
        if row.get("links"):
            lines.append("   链接: " + " ".join(row["links"]))
        if row.get("forms"):
            lines.append("   表单: " + " ".join(f"{f['method']} {f['action']}" for f in row["forms"]))
    if flags:
        lines.append("★ 这个入口里出现过 flag：" + " ".join(dict.fromkeys(flags)))
    else:
        lines.append("（没扫到 flag —— 下一步打上面「链接/表单」里最像攻击面的那一个）")
    return "\n".join(lines)


def probe_targets(entry: str, extra_paths: list[str] | None = None) -> list[str]:
    """一次探针要打哪些 URL：主页 + 两个约定路径 + 调用方给的额外路径（封顶 6 条）。"""
    targets = [entry]
    for p in DEFAULT_PATHS:
        targets.append(urljoin(entry, p))
    for raw in (extra_paths or [])[:MAX_EXTRA_PATHS]:
        p = str(raw or "").strip()
        if not p:
            continue
        targets.append(urljoin(entry, p))
    # 去重但保序
    seen: dict[str, None] = {}
    for t in targets:
        seen.setdefault(t, None)
    return list(seen)
