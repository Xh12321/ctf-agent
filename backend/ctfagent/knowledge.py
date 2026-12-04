"""知识库自动供给（P86）：**代码按局面主动查库并注入**，不指望模型自己去调工具。

## 为什么（这是当前最大的问题）

用户的原话："知识库没用上，需要把知识库用上"。实测数据也证实：

- 上一轮 bctf 跑：1369 次工具调用里 `kb_search` **0 次**；
- 这两天在真实 TSecBench 上跑了 12 道题（含 1panel 面板、TCP 协议 pwn、JS 沙箱、
  反序列化白名单、WAF 自定义过滤），`kb_search` / `vuln_search` / `submit_methods`
  依旧 **0 次**——模型对自己"扫+试"这条路已经足够自信，不会去查库。

而提示词路线已经证明无效（P71 加了纪律、P76 加了工具、P78 加了验收，调用数仍是 0）。
P77（开局探测）和 P78（方法卡注入）给的是另一条已验证有效的路：**把"查"变成代码动作，
把结果直接拼进回合指令**。

## 做什么

每回合（信号变化时）代码自己查两类库，把**命中项的文件路径**注入指令：

1. **战术卡**（`playbooks/cards/*.md`，81 张）：按题面/图里的技术关键词命中
   （WAF / 反序列化 / 沙箱 / SSTI / 上传 / SSRF / 提权 / 固件 / 云 …）；
2. **已知漏洞 + 本地 PoC**（`tools/nuclei_kit`，3836 个 CVE）：按开局探测拿到的
   `Server` 产品指纹查 `vuln_search`，给出 CVE 号 + PoC 文件路径。

注入的每一项都带**真实文件路径**，并要求模型 `read_file` 读原文再照抄；
每条只注入一次（seen 集合去重），信号变化（新服务/新产品）时再补。
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

# 技术关键词 → 检索词（用于命中战术卡 / 手册）
TECH_MAP: dict[str, str] = {
    "waf": "waf 绕过",
    "过滤": "waf 绕过",
    "bypass": "bypass 绕过",
    "反序列化": "反序列化",
    "序列化": "反序列化",
    "沙箱": "沙箱 逃逸",
    "sandbox": "沙箱 逃逸",
    "模板": "ssti 模板注入",
    "ssti": "ssti 模板注入",
    "上传": "文件上传 绕过",
    "upload": "文件上传 绕过",
    "sql": "sql 注入",
    "注入": "sql 注入",
    "ssrf": "ssrf",
    "xxe": "xxe",
    "xml": "xxe",
    "越权": "越权 idor",
    "idor": "越权 idor",
    "jwt": "jwt",
    "ldap": "ldap 注入",
    "原型链": "原型链污染",
    "prototype": "原型链污染",
    "命令执行": "命令执行 rce",
    "rce": "命令执行 rce",
    "提权": "提权",
    "固件": "固件 逆向",
    "嵌入式": "固件 逆向",
    "mcu": "固件 逆向",
    "逆向": "逆向 分诊",
    "二进制": "二进制 分诊",
    "pwn": "缓冲区 溢出",
    "缓冲区": "缓冲区 溢出",
    "堆": "堆利用",
    "云": "云 元数据",
    "s3": "对象存储 云",
    "对象存储": "对象存储 云",
    "k8s": "kubernetes 容器",
    "容器": "容器 逃逸",
    "docker": "容器 逃逸",
    "jndi": "jndi 注入",
    "xss": "xss",
    "csrf": "csrf",
    "条件竞争": "条件竞争",
    "弱口令": "弱口令 爆破",
    "会话": "令牌 会话 伪造",
    "token": "令牌 会话 伪造",
    "路径穿越": "路径穿越 任意文件读",
    "文件读取": "路径穿越 任意文件读",
    "日志": "日志 注入",
    "ssti ": "ssti 模板注入",
    "内网": "内网 横向",
    "横向": "内网 横向",
    "多阶段": "内网 横向",
    "跳板": "内网 横向",
    "全链路": "内网 横向",
    "多主机": "内网 横向",
    "apt": "内网 横向",
    "防线": "内网 横向",
    "内网渗透": "内网 横向",
    "ssrf": "ssrf",
    # 2026-12-04 实测补充：真实题面里的说法（第一批 3 题里 2 题没命中任何词）
    "隔离": "沙箱 逃逸",
    "执行上下文": "沙箱 逃逸",
    "javascript": "js 沙箱",
    "node": "js 沙箱",
    "v8": "js 沙箱",
    "vm2": "js 沙箱",
    "python": "沙箱 逃逸",
    "许可证": "固件 逆向",
    "license": "固件 逆向",
    "校验": "固件 逆向",
    "序列号": "固件 逆向",
    "授权码": "固件 逆向",
    "混淆": "逆向 分诊",
    "obfusc": "逆向 分诊",
    "rc4": "加密 逆向",
    "aes": "加密 逆向",
    "base64": "编码 绕过",
    "编码": "编码 绕过",
    "预览": "格式转换 利用",
    "格式转换": "格式转换 利用",
    "报表": "模板 注入",
    "代码审计": "代码审计 分诊",
    "图数据库": "图数据库 注入",
    "ai": "大模型 提示注入",
    "大模型": "大模型 提示注入",
    "模型": "大模型 提示注入",
    "mcp": "mcp 协议",
    "智能体": "大模型 提示注入",
    "工作流": "工作流 利用",
    "网关": "网关 绕过",
    "代理": "代理 绕过",
    "反代": "代理 绕过",
    "websocket": "websocket",
    "grpc": "grpc",
    "redis": "redis 未授权",
    "mysql": "数据库 利用",
    "postgres": "数据库 利用",
    "mongodb": "数据库 利用",
    "elasticsearch": "elasticsearch 未授权",
    "面板": "面板 未授权",
    "diagnostic": "诊断 面板",
    "诊断": "诊断 面板",
    "os command": "命令执行 rce",
    "命令注入": "命令执行 rce",
    "文件包含": "文件包含",
    "lfi": "文件包含",
    "rfi": "文件包含",
    "ssrf": "ssrf",
    "xxe": "xxe",
}

# 显式"技术 → 战术卡"规则（P88）：不再靠 kb 的宽松关键词打分。
# 实测教训：JS 沙箱题被 kb 检索命中成 `CD-178-pickle-jail-mgk-chain`（Python pickle），
# 相关性差 → 注入的知识模型更不愿意用。这里按卡片的 **slug / 标题 / 触发指纹** 打分，
# slug 命中权重 ×3（文件名最可靠），其余 ×1；分数 ≥3 才算命中。
_CARD_RULES: dict[str, tuple[str, ...]] = {
    "waf 绕过": ("waf", "blacklist", "black-list", "bypass", "normaliz", "gateway", "filter", "check-vs-impl"),
    "反序列化": ("deserial", "pickle", "unpickl", "ysoserial", "fastjson", "jndi", "gadget", "objectgraph"),
    "沙箱 逃逸": ("jail", "sandbox", "escape", "eval", "isolated", "blacklist", "context"),
    "js 沙箱": ("js", "javascript", "node", "v8", "vm2", "const-eval", "isolat"),
    "ssti 模板注入": ("ssti", "template", "freemarker", "velocity", "jinja", "el-", "reflect"),
    "文件上传 绕过": ("upload", "polyglot", "mime", "magic", "format", "type-juggl"),
    "ssrf": ("ssrf", "metadata", "chain", "reflect"),
    "xxe": ("xxe", "xml", "entity"),
    "越权 idor": ("idor", "objectid", "identity", "authz", "enumeration"),
    "原型链污染": ("prototype", "pollution", "proto", "objectgraph"),
    "jwt": ("jwt", "signature", "jku", "alg", "key-material"),
    "命令执行 rce": ("rce", "command", "inject", "cmd", "fallback"),
    "提权": ("privesc", "sudo", "root", "lateral"),
    "固件 逆向": ("firmware", "iot", "mcu", "serial", "license", "native-protocol", "ics"),
    "逆向 分诊": ("reverse", "triage", "packed", "obfusc", "v2-capability", "custom-vm"),
    "缓冲区 溢出": ("overflow", "fmtstr", "bof", "buffer", "heap", "rop", "blob"),
    "云 元数据": ("cloud", "s3", "metadata", "iam", "oss", "gateway"),
    "容器 逃逸": ("container", "docker", "k8s", "cgroup", "escape"),
    "sql 注入": ("sqli", "sql", "blind", "union", "chain"),
    "路径穿越 任意文件读": ("traversal", "include", "lfi", "file-read", "sink"),
    "弱口令 爆破": ("credential", "password", "brute", "default", "authn"),
    "条件竞争": ("race", "toctou", "one-shot"),
    "大模型 提示注入": ("llm", "endpoint", "prompt", "hijack"),
    "编码 绕过": ("base64", "encoding", "obfusc", "permutation", "charset"),
    "内网 横向": ("lateral", "pivot", "multistage", "ops-service", "chain", "tunnel"),
    "加密 逆向": ("rsa", "chacha", "aes", "crypto", "nonce", "lcg", "crc"),
}

_GENERIC = frozenset({
    "nginx", "apache", "httpd", "python", "basehttp", "werkzeug", "gunicorn",
    "uvicorn", "tomcat", "jetty", "node", "nodejs", "express", "flask",
    "fastapi", "envoy", "iis", "openresty", "cloudflare",
})
_SERVER_RE = re.compile(r"server\s*[:=]?\s*([A-Za-z][A-Za-z0-9_.+\-]{2,40})", re.I)


def _squash(s: Any) -> str:
    return " ".join(str(s or "").split())


_TECH_RANK = {"js 沙箱": 0, "反序列化": 1, "原型链污染": 2, "ssti 模板注入": 3,
              "waf 绕过": 4, "文件上传 绕过": 5, "ssrf": 6, "沙箱 逃逸": 9}


def techs_of(text: str) -> list[str]:
    """文本里命中的技术关键词（去重；**更具体的排在前面**）。

    为什么排序重要：JS 沙箱题同时命中"沙箱 逃逸"和"js 沙箱"，先取谁决定了注入的是
    CD-127（Python jail）还是 CD-166（JS const-eval）——实测前者是错的线索。
    """
    low = str(text or "").lower()
    out: list[str] = []
    for kw, term in TECH_MAP.items():
        if kw in low and term not in out:
            out.append(term)
    pos = {t: i for i, t in enumerate(out)}
    out.sort(key=lambda t: (_TECH_RANK.get(t, 5), pos.get(t, 99)))
    return out[:6]


def products_of(graph: dict | None) -> list[str]:
    """从图节点里抽产品指纹（开局探测写进去的 Server/title）。"""
    out: list[str] = []
    for n in (graph or {}).get("nodes") or []:
        blob = f"{n.get('title') or ''} {n.get('detail') or ''}"
        for m in _SERVER_RE.finditer(blob):
            tok = re.split(r"[/\s]", m.group(1).lower())[0].strip(".,;:")
            if len(tok) >= 3 and tok not in _GENERIC and tok not in out:
                out.append(tok)
    return out[:4]


def _corpus(project: dict | None, graph: dict | None) -> str:
    """信号语料：题面 + 图节点（探测到的产品/接口/技术词都在节点里）。"""
    parts = [_squash(((project or {}).get("config") or {}).get("description")
                     or (project or {}).get("name"))]
    for n in (graph or {}).get("nodes") or []:
        parts.append(f"{n.get('title') or ''} {n.get('detail') or ''}")
    return " ".join(parts)


# 端口 → 服务名（用于"该用哪本字典"的代码化提示，P89）
_PORT_SERVICE = {
    22: "ssh", 2222: "ssh", 21: "ftp", 6379: "redis", 3306: "mysql",
    9200: "elasticsearch", 5601: "panel", 8080: "panel", 8081: "panel",
    9000: "panel", 10086: "panel", 80: "web_login", 443: "web_login",
}
_BANNER_SERVICE = (
    ("openssh", "ssh"), ("ssh-", "ssh"), ("vsftpd", "ftp"), ("pure-ftpd", "ftp"),
    ("redis", "redis"), ("mysql", "mysql"), ("mariadb", "mysql"),
    ("elasticsearch", "elasticsearch"),
)


def services_of(graph: dict | None) -> list[str]:
    """从图节点里认出"已经摸到的服务"（端口或 banner）。"""
    out: list[str] = []
    for n in (graph or {}).get("nodes") or []:
        blob = f"{n.get('title') or ''} {n.get('detail') or ''}".lower()
        for m in re.finditer(r":(\d{2,5})\b", blob):
            svc = _PORT_SERVICE.get(int(m.group(1)))
            if svc and svc not in out:
                out.append(svc)
        for key, svc in _BANNER_SERVICE:
            if key in blob and svc not in out:
                out.append(svc)
    return out[:5]


def creds_hint(services: list[str], *, max_chars: int = 520) -> str:
    """按服务查"该试哪本字典/怎么打/限速多少"（读 tools/wordlists/service_creds.json）。"""
    if not services:
        return ""
    try:
        p = Path(__file__).resolve().parents[2] / "tools" / "wordlists" / "service_creds.json"
        table = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return ""
    svcs = (table.get("services") or {})
    lines: list[str] = []
    for svc in services:
        spec = svcs.get(svc)
        if not isinstance(spec, dict):
            continue
        bits = []
        how = _squash(spec.get("how"))[:150]
        if how:
            bits.append(how)
        pw = [str(x) for x in (spec.get("passwords") or [])]
        if pw:
            bits.append("字典：" + "、".join(pw[:2]))
        rate = _squash(spec.get("rate_limit"))[:110]
        if rate:
            bits.append("限速：" + rate)
        tips = [str(x) for x in (spec.get("tips") or [])][:1]
        if tips:
            bits.append("提示：" + _squash(tips[0])[:110])
        if bits:
            lines.append(f"· {svc}：" + "；".join(bits))
    if not lines:
        return ""
    head = "【按服务选字典/打法（本地字典表，代码按已摸到的服务查的）】"
    return (head + "\n" + "\n".join(lines))[:max_chars]


def signature(project: dict | None, graph: dict | None) -> str:
    """信号指纹：题面技术词 + 产品指纹。变了才重新查库。"""
    desc = _corpus(project, graph)
    techs = techs_of(desc)
    prods = products_of(graph)
    return hashlib.sha256(("|".join(techs) + "#" + "|".join(prods)).encode()).hexdigest()[:16]


_CARD_INDEX: list[dict] | None = None


def _cards_root() -> Path:
    return Path(__file__).resolve().parents[2] / "playbooks" / "cards"


def card_index() -> list[dict]:
    """扫一遍战术卡（缓存）：slug / 标题 / 触发指纹，用于显式打分。"""
    global _CARD_INDEX
    if _CARD_INDEX is not None:
        return _CARD_INDEX
    out: list[dict] = []
    root = _cards_root()
    try:
        files = sorted(root.glob("*.md"))
    except Exception:
        files = []
    for fp in files:
        if fp.name.lower() == "readme.md":
            continue
        try:
            raw = fp.read_text(encoding="utf-8", errors="replace")[:4000]
        except Exception:
            continue
        title = ""
        fp_line = ""
        for ln in raw.splitlines():
            if ln.startswith("# ") and not title:
                title = ln[2:].strip()
            if "触发指纹" in ln and not fp_line:
                fp_line = ln.replace("触发指纹", "").strip("：: *-")
            if title and fp_line:
                break
        try:
            rel = str(fp.relative_to(Path(__file__).resolve().parents[2]))
        except Exception:
            rel = str(fp)
        out.append({
            "slug": fp.stem.lower(),
            "title": title or fp.stem,
            "fp": fp_line,
            "path": rel,
            "text": f"{fp.stem} {title} {fp_line}".lower(),
        })
    _CARD_INDEX = out
    return out


def _score_card(card: dict, tokens: tuple[str, ...]) -> int:
    score = 0
    slug = card.get("slug") or ""
    text = card.get("text") or ""
    for tok in tokens:
        t = tok.lower().strip()
        if not t:
            continue
        if t in slug:
            score += 3
        elif t in text:
            score += 1
    return score


def pick_cards(techs: list[str], *, limit: int = 2, seen: set[str] | None = None) -> list[dict]:
    """按技术词查战术卡：**显式规则打分**，查不到才退回 kb 的宽松检索（P88）。"""
    seen = seen or set()
    out: list[dict] = []
    index = card_index()
    for term in techs:
        tokens = _CARD_RULES.get(term) or ()
        ranked: list[tuple[int, dict]] = []
        if tokens:
            for card in index:
                sc = _score_card(card, tokens)
                if sc >= 3 and card["path"] not in seen:
                    ranked.append((sc, card))
            ranked.sort(key=lambda x: (-x[0], x[1]["slug"]))
        if not ranked:
            # 规则没覆盖：退回原来的关键词检索（宁可多一条线索，也不能没有）
            from .kb import kb_search

            try:
                res = kb_search(term, kind="cards", limit=3)
            except Exception:
                res = {}
            for c in res.get("cards") or []:
                path = str(c.get("path") or "")
                if path and path not in seen:
                    ranked.append((1, {"path": path,
                                       "title": _squash(c.get("title") or path)[:80],
                                       "slug": Path(path).stem.lower(), "fp": ""}))
        for sc, card in ranked[:limit]:
            if card["path"] in seen or any(o["path"] == card["path"] for o in out):
                continue
            out.append({"kind": "card", "title": _squash(card.get("title") or card["path"])[:80],
                        "path": card["path"], "term": term, "score": sc,
                        "gist": excerpt(card["path"], kind="card")})
            if len(out) >= limit:
                return out
    return out


def pick_vulns(products: list[str], *, limit: int = 2, seen: set[str] | None = None) -> list[dict]:
    """按产品指纹查本地漏洞情报（CVE + PoC 路径）。"""
    from .vuln import search as vuln_search

    out: list[dict] = []
    for prod in products:
        try:
            res = vuln_search(query=prod, topn=3)
        except Exception:
            continue
        for r in res:
            path = str(r.get("path") or "")
            if not path or path in (seen or set()):
                continue
            if not (Path(__file__).resolve().parents[2] / path).exists():
                continue
            cves = ",".join(r.get("cves") or []) or "（无 CVE 号）"
            out.append({"kind": "vuln", "title": f"{cves} {_squash(r.get('name'))[:70]}",
                        "path": path, "term": prod, "gist": excerpt(path, kind="vuln")})
            if len(out) >= limit:
                return out
    return out


_CMD_RE = re.compile(r"^\s*(?:\$\s*)?((?:curl|nmap|python3?|nc|sqlmap|ffuf|gobuster|"
                     r"bash|sh|cat|readelf|objdump|strings|openssl|jwt_tool|chisel|socat)\b.*)$")


def excerpt(path: str, *, kind: str = "card", max_chars: int = 420) -> str:
    """从卡/模板里摘出"能直接照抄的东西"（命令优先，其次正文）。

    实测教训：只注入文件路径时，模型**不会去读**（3 题 0 次 read_file），
    所以内容必须随注入一起给，路径只作为"要细节再去读"的补充。
    """
    try:
        p = Path(__file__).resolve().parents[2] / str(path or "")
        raw = p.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""
    lines = [ln.rstrip() for ln in raw.splitlines()]
    # 去 front-matter / 空行
    body: list[str] = []
    fence = False
    for ln in lines:
        if ln.strip() in ("---", "```"):
            fence = not fence if ln.strip() == "```" else fence
            continue
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        body.append(ln)
    cmds = [ln.strip() for ln in body if _CMD_RE.match(ln)]
    picked: list[str] = []
    for c in cmds[:6]:
        picked.append(c[:200])
    if len(picked) < 2:
        extra = [ln.strip() for ln in body if not ln.strip().startswith(("-", "*"))][:6]
        picked += [e[:200] for e in extra if e not in picked]
    text = " / ".join(picked)
    return text[:max_chars]


def render(items: list[dict], *, max_chars: int = 1100) -> str:
    """渲染成提示词片段：每条都带真实文件路径，并要求先读原文。"""
    if not items:
        return ""
    lines = ["【本地知识库命中（代码按本题局面自动查的，不是模型记忆）】"]
    for it in items:
        head = "战术卡" if it["kind"] == "card" else "已知漏洞"
        lines.append(f"· {head}：{it['title']}")
        if it.get("gist"):
            lines.append("  要点：" + it["gist"][:420])
        lines.append("  原文：" + it["path"])
    lines.append("用法：上面是要点，照抄前用 `read_file` 读原文核对版本/前置条件；"
                 "对不上就当线索，别当答案。")
    return "\n".join(lines)[:max_chars]


def build(project: dict | None, graph: dict | None, *, seen: set[str] | None,
          limit_cards: int = 2, limit_vuln: int = 2) -> tuple[str, list[dict]]:
    """查库 + 渲染。返回 (文本, 新注入项)。seen 由调用方维护。"""
    seen = seen if seen is not None else set()
    desc = _corpus(project, graph)
    techs = techs_of(desc)
    prods = products_of(graph)
    if not techs and not prods:
        return "", []
    cards = pick_cards(techs, limit=limit_cards, seen=seen)
    vulns = pick_vulns(prods, limit=limit_vuln, seen=seen)
    items = cards + vulns
    svc_text = ""
    svcs = services_of(graph)
    if svcs:
        key = "svc:" + ",".join(svcs)
        if key not in seen:
            svc_text = creds_hint(svcs)
            if svc_text:
                items = items + [{"kind": "svc", "title": "服务字典提示", "path": key, "gist": ""}]
    if not items:
        return "", []
    body = render([i for i in items if i.get("kind") != "svc"])
    text = (body + ("\n\n" + svc_text if svc_text else "")).strip()
    return text, items
