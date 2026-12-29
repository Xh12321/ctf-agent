#!/usr/bin/env python3
"""outsum.py —— 工具输出的结构化摘要：把「原样全塞上下文」换成「提炼 + 落盘」。

## 为什么要有它（2026-11-17 性能审计）

实测 `run_cmd` 允许 **22000 字符** stdout + 4000 stderr 原样进上下文，
`http_request` 同理。配合每轮 1.2 万 token 的系统提示，一次 nmap 全端口
或 dirsearch 就能吃掉几万 token —— 上下文膨胀、模型变慢、且真正有用的
几行（开放端口、命中路径）淹在噪声里。

## 设计原则（与项目既有纪律一致）

1. **原始输出永不丢弃**：落 `work/<task>/raw/`，需要时用 grep/head 精确取；
   模型看到的是「摘要 + 原始文件路径」。
2. **提炼要有判据**：不按字符数乱切，而是按工具语义抓关键行
   （nmap 的 `open`、ffuf 的状态码行、hyra 的成功行、报错栈首尾）。
3. **不改变结论语义**：摘要必须说明「这是筛选后的视图」，避免模型
   把「摘要里没看到」误解成「不存在」。这是 `_clip` 原有的踩坑点
   （截断后模型以为结果为空）。

用法（作为库）:
    from outsum import summarize
    view, meta = summarize(stdout, stderr, command="nmap -p- ...", task_dir=...)
用法（命令行，便于自测与复用）:
    outsum.py summarize --command 'nmap -p- 1.2.3.4' --file out.txt
    outsum.py --selftest
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys

# 不同工具族的关键行判据：(名字, 命中正则, 优先级)
_RULES: tuple[tuple[str, re.Pattern, int], ...] = (
    # nmap / 端口扫描：开放的端口行是唯一要紧的
    ("nmap-open", re.compile(r"(?im)^\d+/tcp\s+open|^\d+/udp\s+open|"
                             r"\bopen\b.*\b(tcp|udp)\b|Host is up|"
                             r"Nmap scan report for"), 10),
    # ffuf / dirsearch / gobuster：状态码 + 路径
    # ffuf / dirsearch / gobuster / feroxbuster：各家的状态码排版都收
    #   ffuf:        /path  [Status: 200, Size: 1234, Words: 10, Lines: 2]
    #   dirsearch:   [12:00:00] 200 - 1234B - /path
    #   gobuster:    /path   (Status: 200) [Size: 1234]
    #   feroxbuster: 200      GET   1234l   5678w  90123c http://h/path
    ("http-hits", re.compile(
        r"(?im)(?:\[Status:\s*\d{3})"                       # ffuf/gobuster
        r"|(?:\]\s*\d{3}\s*[-–]\s*\d+\w?\s*[-–])"           # dirsearch `] 200 - 1234B - `
        r"|(?:^\s*\d{3}\s+(?:GET|POST|PUT|HEAD|DELETE)\b)"   # feroxbuster
        r"|(?:\(\s*Status:\s*\d{3}\s*\))",                   # gobuster 半角
    ), 9),
    # 通用 web 命中：状态码必须出现在「像 HTTP 结果」的上下文里，
    # 否则会把 nmap 的 `200/tcp closed`（端口号）误判成 HTTP 200。
    ("http-2xx", re.compile(r"(?im)(?:\[status:\s*|\bstatus[=:\s]+|^\s*|/[\w.-]*\s+)"
                            r"(200|201|204|301|302|307|401|403)\b(?![/-]tcp|[/-]udp)"), 5),
    # 认证/爆破成功
    ("creds-hit", re.compile(r"(?i)successfully|login success|password found|"
                             r"valid credential|\[SUCCESS\]|authenticated"), 10),
    # 命令执行/flag
    ("flag", re.compile(r"(?i)flag\{[^}]{1,200}\}|CTF\{[^}]{1,200}\}"), 10),
    # 漏洞命中
    ("vuln", re.compile(r"(?i)\bvulnerable\b|\bexploitable\b|root shell|"
                        r"uid=0\(root\)|command execution|RCE"), 8),
    # 错误/异常：首行最有信息量
    ("traceback", re.compile(r"(?m)^(Traceback \(most recent call last\)|"
                             r"\w*Error:|\w*Exception:)"), 7),
    ("deny", re.compile(r"(?i)\bdenied\b|\bforbidden\b|\bblocked\b|"
                        r"\bunauthorized\b|403|WAF"), 4),
    # ---- HTTP 响应体专用判据（HTML/JS 题第一眼要看这些）----
    ("form", re.compile(r"(?i)<form\b|<input\b|type=[\"']?hidden|"
                        r"<textarea\b"), 6),
    ("js-endpoint", re.compile(r"""(?i)(?:fetch|axios\.\w+|\.open)\(\s*['"`][^'"`]{2,120}['"`]|"""
                               r"""['"`]/(?:api|admin|debug|internal|v1|v2)/[\w./-]{1,80}['"`]|"""
                               r"""(?:src|href)=['"][^'"]{2,120}['"]"""), 5),
    ("sensitive", re.compile(r"(?i)swagger|\.git\b|\.env\b|heapdump|actuator|"
                             r"debug\s*[:=]\s*true|phpmyadmin|manager/html|"
                             r"api[_-]?key|secret|token|password"), 6),
    ("sql-err", re.compile(r"(?i)SQL syntax|mysql_fetch|ORA-\d{4,5}|"
                           r"SQLSTATE|sqlite3?\.|PostgreSQL.*ERROR|"
                           r"Unclosed quotation|XPATH syntax"), 9),
    ("template-err", re.compile(r"(?i)TemplateSyntaxError|TemplateNotFound|"
                                r"jinja2|freemarker|velocity|thymeleaf|"
                                r"OGNL|SpelEvaluationException"), 8),
)

_STDERR_RULES = re.compile(
    r"(?im)^(Traceback|[A-Za-z_.]*(Error|Exception):|"
    r".*(not found|No such file|Permission denied|command not found|"
    r"timeout|refused|unreachable).*)")

MAX_KEY_LINES = 60          # 关键行上限（再多模型也读不完）
MAX_KEY_BYTES = 6000        # 关键区字符上限
MAX_STDERR_BYTES = 1500


def _dedupe(lines: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for ln in lines:
        k = ln.strip()
        if not k or k in seen:
            continue
        seen.add(k)
        out.append(ln)
    return out


def _explode(text: str) -> list[str]:
    """把压缩成一行的 HTML/JS 拆成可判读的片段。

    真实站点常把整个页面压成一行（构建产物），按行匹配会让所有判据失效。
    这里在标签边界/语句分隔处断开，只为判读，不改内容。

    只在「确实是单行」且「看起来像 HTML/JS」时才拆：普通长行文本保持原样，
    否则会把 flag 之类夹在长行里的关键串切碎。
    """
    if text.count("\n") > 1:
        return text.splitlines()
    low = text[:4096].lstrip().lower()
    looks_markup = (low.startswith("<") or "<html" in low or "<script" in low
                    or "<form" in low or "function(" in low or "=>" in low)
    if not looks_markup:
        return text.splitlines()
    out: list[str] = []
    for chunk in re.split(r"(?=<[a-zA-Z!/])|(?<=>)(?=\s*<)|(?<=[;{}])", text):
        if chunk and chunk.strip():
            out.append(chunk)
    return out or text.splitlines()


def extract_key_lines(text: str) -> tuple[list[str], list[str]]:
    """按工具族判据抽关键行。返回 (关键行, 命中的规则名)。"""
    if not text:
        return [], []
    lines = _explode(text)
    hits: list[tuple[int, str]] = []   # (优先级, 行)
    used: list[str] = []

    def _code_rank(ln: str) -> tuple[int, int]:
        """HTTP 结果按状态码重要性排序：2xx/3xx 先，401/403 次之，404 最后。

        ffuf/dirsearch 一次能出几千行 404，若按出现顺序截断，唯一的 200
        会被挤掉 —— 那是整轮最有价值的一行。
        """
        m = re.search(r"\b(200|201|204|301|302|307|401|403|404)\b", ln)
        code = m.group(1) if m else "999"
        order = {"200": 0, "201": 0, "204": 0, "301": 1, "302": 1, "307": 1,
                 "401": 2, "403": 2, "404": 5}
        return (order.get(code, 3), len(ln))

    for name, rx, prio in _RULES:
        got = [ln for ln in lines if rx.search(ln)]
        if got:
            got.sort(key=_code_rank)
            hits.extend((prio, ln) for ln in got[:40])
            used.append(f"{name}×{min(len(got), 40)}")
    if not hits:
        return [], []
    hits.sort(key=lambda x: -x[0])
    picked = _dedupe([ln for _p, ln in hits])[:MAX_KEY_LINES]
    blob = "\n".join(picked)
    if len(blob) > MAX_KEY_BYTES:
        blob = blob[:MAX_KEY_BYTES]
        picked = blob.splitlines()
    return picked, used


def _shape(text: str) -> str:
    """输出形态画像：行数/字节/是否有二进制特征。"""
    n = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
    return f"{n} 行 / {len(text)} 字节"


def html_structure_view(text: str, *, budget: int = 1400) -> str:
    """把 HTML 压成「结构视图」：去掉脚本/样式，只留标题、链接、表单、注释、可见文本。

    Web 题是最大头，而一次 http_request 常带回几十 KB 的 `<script>`/`<style>`，
    真正有用的是：**链接/表单/注释/可见文本**。实测这类压缩能去掉 70~90% 的字符。
    """
    s = str(text or "")
    if not s or len(s) < 2000:
        return ""
    low = s[:2048].lstrip().lower()
    if not (low.startswith("<") or "<html" in low or "<body" in low or "<script" in low):
        return ""
    body = re.sub(r"(?is)<script\b.*?</script>", " ", s)
    body = re.sub(r"(?is)<style\b.*?</style>", " ", body)
    body = re.sub(r"(?is)<!--(.*?)-->", lambda m: "\n[注释] " + " ".join(m.group(1).split()) + "\n", body)
    keep: list[str] = []
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", s)
    if m and m.group(1).strip():
        keep.append("[title] " + " ".join(m.group(1).split())[:160])
    links: list[str] = []
    for attr, url in re.findall(r'(?is)\b(href|src|action)\s*=\s*["\']([^"\']{1,300})["\']', body):
        u = url.strip()
        if u.startswith(("javascript:", "data:")) or u in links:
            continue
        links.append(u)
    if links:
        keep.append("[链接/表单 %d] " % len(links) + " ".join(links[:40]))
    forms: list[str] = []
    for tag in re.findall(r"(?is)<(?:input|select|textarea)\b[^>]{0,300}>", body):
        nm = re.search(r'(?i)\bname\s*=\s*["\']([^"\']+)["\']', tag)
        ty = re.search(r'(?i)\btype\s*=\s*["\']([^"\']+)["\']', tag)
        if nm:
            forms.append(f"{nm.group(1)}:{ty.group(1) if ty else 'text'}")
    if forms:
        keep.append("[表单字段] " + " ".join(dict.fromkeys(forms))[:300])
    visible = re.sub(r"(?is)<[^>]+>", " ", body)
    visible = re.sub(r"\s+", " ", visible).strip()
    if visible:
        keep.append("[可见文本] " + visible[:budget])
    return "\n".join(keep)[: budget * 2]


_STATUS_RE = re.compile(r"^(HTTP/\d(?:\.\d)?)\s+(\d{3})\b")
_HEADER_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]{1,40}):\s*(.*)$")


def _is_http_output(text: str) -> bool:
    return len(re.findall(r"(?m)^HTTP/\d(?:\.\d)?\s+\d{3}\b", text or "")) >= 3


def response_blocks(
    text: str,
    *,
    max_blocks: int = 40,
    head_chars: int = 120,
) -> list[dict]:
    """把「一次调用里的 N 个 HTTP 响应」压成 N 行块表：标签 | 状态 | 长度 | 体首行。

    ## 为什么（T-Vuls 2026-12-08 的 004）

    worker 跑了一条 `for p in …; do curl -si -G --data-urlencode path=$p …; done`：
    200 行、7783 字节、**20 个响应**，每个响应的 `path` 标签和 body 全被通用判据筛掉，
    摘要里只剩一行 `HTTP/1.1 200 OK`（`_dedupe` 把重复的状态行合成一条）。
    模型于是「看不出哪个 path 回了什么」，转去回读 raw、重跑命令 —— 预算是这么烧没的。

    这里按响应块还原：**标签 → 状态 → Content-Length → body 首行**。标签取块前、
    上一块之后的那些非空行（循环里 `echo "== path=/flag"` 的位置）。
    """
    s = str(text or "")
    if not s.strip():
        return []
    lines = s.splitlines()
    starts = [i for i, ln in enumerate(lines) if _STATUS_RE.match(ln.strip())]
    if not starts:
        return []
    out: list[dict] = []
    prev_status = -1
    for idx, start in enumerate(starts[:max_blocks]):
        nxt = starts[idx + 1] if idx + 1 < len(starts) else len(lines)
        label = ""
        # 标签在「上一块的状态行」与「本块状态行」之间（循环脚本 echo 出来的那行）；
        # 但不能把上一块的 body 误当标签，所以以 `{`/`<` 开头的行一律跳过。
        for j in range(start - 1, prev_status, -1):
            cand = lines[j].strip()
            if not cand or cand[0] in "{}<" or _HEADER_RE.match(cand):
                continue
            label = cand[:80]
            break
        m = _STATUS_RE.match(lines[start].strip())
        headers: dict[str, str] = {}
        body_start = start + 1
        while body_start < nxt:
            cur = lines[body_start].strip()
            if not cur:
                body_start += 1
                break
            hm = _HEADER_RE.match(cur)
            if hm:
                headers[hm.group(1).lower()] = hm.group(2).strip()
            body_start += 1
        body_head = ""
        for j in range(body_start, nxt):
            cur = lines[j].strip()
            if cur:
                body_head = cur
                break
        body_lines = list(lines[body_start:nxt])
        while body_lines and not body_lines[-1].strip():
            body_lines.pop()
        # 下一块的标签行（循环脚本 echo）不算本块 body，否则同形响应会因为标签不同而被判成异形
        if body_lines:
            tail = body_lines[-1].strip()
            if tail and len(tail) <= 80 and tail[0] not in "{}<" and not _HEADER_RE.match(tail):
                body_lines.pop()
        body_text = "\n".join(body_lines).strip()
        if body_lines:
            first = next((ln.strip() for ln in body_lines if ln.strip()), "")
            if first:
                body_head = first
        out.append({
            "label": label,
            "status": (m.group(2) if m else ""),
            "length": headers.get("content-length", ""),
            "type": headers.get("content-type", "").split(";")[0],
            "location": headers.get("location", ""),
            "body_head": body_head[:head_chars],
            # 体签名：让「20 个同形 404 + 1 个异形」在块表里一眼分辨
            "sig": hashlib.sha1(body_text.encode("utf-8", "replace")).hexdigest()[:6] if body_text else "",
            "end": nxt,
        })
        prev_status = start
    return out


def render_blocks(blocks: list[dict]) -> str:
    """块表的人读形状：一行一块；**同形块合并**，只把异形的那些逐条摊开。

    20 个 404 铺 20 行没有信息量，真正要看的是「哪一块跟别的不一样」。
    所以按体签名分组：只出现一次的逐条列出，出现多次的合并成一行并带标签列表。
    """
    if not blocks:
        return ""
    counts: dict[str, int] = {}
    for b in blocks:
        sig = str(b.get("sig") or "")
        counts[sig] = counts.get(sig, 0) + 1

    rows: list[str] = []
    merged: dict[str, list[str]] = {}
    for i, b in enumerate(blocks, 1):
        sig = str(b.get("sig") or "")
        if sig and counts.get(sig, 0) > 1:
            merged.setdefault(sig, []).append(str(b.get("label") or f"#{i}"))
            continue
        bits = [f"{i:>2}.", b.get("status") or "?"]
        if b.get("length"):
            bits.append(f"{b['length']}B")
        if b.get("location"):
            bits.append(f"-> {b['location'][:60]}")
        label = (b.get("label") or "").strip()
        if label:
            bits.append(f"[{label[:60]}]")
        head = (b.get("body_head") or "").strip()
        if head:
            bits.append(head)
        rows.append(" ".join(bits))
    for sig, labels in merged.items():
        n = counts.get(sig, 0)
        sample = next((b for b in blocks if str(b.get("sig") or "") == sig), {})
        head = (sample.get("body_head") or "").strip()[:80]
        shown = "、".join(labels[:6]) + ("…" if len(labels) > 6 else "")
        rows.append(f" -- {n} 个同形（{sample.get('length') or '?'}B）: {shown}"
                    + (f" | 体首行 {head}" if head else ""))
    return "\n".join(rows)


def summarize(
    stdout: str,
    stderr: str = "",
    *,
    command: str = "",
    task_dir: str = "",
    raw_budget: int = 1500,
    stderr_budget: int = MAX_STDERR_BYTES,
    force: bool = False,
) -> tuple[str, dict]:
    """把工具输出压成模型视图。返回 (视图文本, 元信息)。

    force=True 时无论多短都走摘要路径（自测用）。
    """
    stdout = stdout or ""
    stderr = stderr or ""
    total = len(stdout) + len(stderr)
    meta = {"total": total, "saved": "", "rules": [], "dropped": 0}

    # 短输出直接全给：摘要反而增加解析负担
    if not force and total <= raw_budget * 2 and total <= 4000:
        return stdout, meta

    key_lines, rules = extract_key_lines(stdout)
    meta["rules"] = rules

    # 原始输出落盘（永远保留，模型可用 grep 精确取）
    if task_dir and total > 0:
        try:
            os.makedirs(task_dir, exist_ok=True)
            tag = hashlib.sha1((command or "").encode()).hexdigest()[:8]
            path = os.path.join(task_dir, f"raw-{tag}.txt")
            with open(path, "w", encoding="utf-8") as f:
                if command:
                    f.write(f"# command: {command}\n")
                f.write("## STDOUT\n")
                f.write(stdout)
                f.write("\n## STDERR\n")
                f.write(stderr)
            meta["saved"] = path
        except OSError:
            pass

    parts: list[str] = []
    parts.append(f"[输出摘要] 原始 {_shape(stdout + stderr)}")
    if meta["saved"]:
        # P45-3：给出【行数 + 短引用 + 回读语法】，把"重跑命令"换成"区间回读"。
        # 实测：同一条命令被原样重复执行 450 次（BCTF 那轮），很大原因是模型
        # 只看到摘要、不知道全文在哪、也不知道该怎么精确取。
        total_lines = stdout.count("\n") + (0 if stdout.endswith("\n") else 1)
        ref = os.path.basename(meta["saved"])
        parts.append(f"全文已落盘：{meta['saved']}（共 {total_lines} 行）")
        parts.append(
            f"回读全文用 read_file(path='{ref}', offset=<起行>, limit=<行数>)；"
            f"**这里是筛选视图，需要细节就回读指定行，不要重跑命令**"
        )

    blocks = response_blocks(stdout) if _is_http_output(stdout) else []
    if len(blocks) >= 3:
        parts.append(f"\n----- 响应块表（{len(blocks)} 个响应，一行一块：状态/长度/标签/体首行）-----")
        parts.append(render_blocks(blocks))
        parts.append("（块表已按响应顺序展开；要看某个响应的完整头/体，用上面落盘文件回读）")
        meta["blocks"] = len(blocks)

    if key_lines:
        parts.append(f"\n----- 关键行（按工具判据筛选: {', '.join(rules)}）-----")
        parts.append("\n".join(key_lines))
        meta["dropped"] = max(0, len(stdout.splitlines()) - len(key_lines))
        parts.append(
            f"\n[注意] 以上是**筛选后的视图**，不是全部输出。"
            f"约 {meta['dropped']} 行未显示；"
            f"「摘要里没有」≠「不存在」，需要确认请查全文。"
        )
    else:
        # 没有命中任何判据：先给 HTML 结构视图（Web 题大头），再退回头尾
        struct = html_structure_view(stdout)
        if struct:
            parts.append("\n----- 页面结构（已去脚本/样式，只留标题·链接·表单·注释·可见文本）-----")
            parts.append(struct)
            parts.append("（原始 HTML 见上方落盘文件，需要源码用 read_file 回读）")
        else:
            head = stdout[: raw_budget // 2]
            tail = stdout[-raw_budget // 2:] if len(stdout) > raw_budget else ""
            parts.append("\n----- 头段 -----")
            parts.append(head)
            if tail:
                parts.append("\n----- 尾段 -----")
                parts.append(tail)
                meta["dropped"] = max(0, len(stdout) - raw_budget)
                parts.append(
                    f"\n[注意] 未命中任何工具判据，只给头尾；"
                    f"中间约 {meta['dropped']} 字符未显示，需要请查全文。"
                )

    if stderr.strip():
        err = stderr[:stderr_budget]
        parts.append("\n----- STDERR -----")
        parts.append(err)
        if len(stderr) > stderr_budget:
            parts.append(f"[stderr 截断，原长 {len(stderr)} 字符]")

    return "\n".join(parts), meta


def selftest() -> int:
    fails = 0

    def ck(name, cond, extra=""):
        nonlocal fails
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        if not cond:
            fails += 1

    # 1. 短输出不摘要（避免无谓包装）
    short = "hello\nworld"
    view, meta = summarize(short, "")
    ck("短输出原样返回", view == short and not meta["rules"])

    # 2. nmap：只留 open 行
    nmap = "\n".join(
        ["Starting Nmap...", "Nmap scan report for h (1.2.3.4)"]
        + [f"{p}/tcp closed http" for p in range(20, 120)]
        + ["80/tcp open http", "443/tcp open https", "Nmap done"]
    )
    view, meta = summarize(nmap, "", command="nmap -p- h", force=True)
    ck("nmap: 抓到 open 行", "80/tcp open" in view and "443/tcp open" in view)
    ck("nmap: 判据名出现", any("nmap-open" in r for r in meta["rules"]))
    ck("nmap: 体积大幅下降", len(view) < len(nmap) * 0.5,
       f"{len(view)}/{len(nmap)}")
    ck("nmap: 声明是筛选视图", "筛选后的视图" in view)

    # 3. flag 必须抓到
    noisy = ("x" * 3000) + "\nflag{th1s_1s_a_t3st}\n" + ("y" * 3000)
    view, _ = summarize(noisy, "", force=True)
    ck("flag 行被保留", "flag{th1s_1s_a_t3st}" in view)

    # 4. http 命中行
    ffuf = "\n".join([f"/p{i} [Status: 404, Size: 100]" for i in range(50)]
                     + ["/admin [Status: 200, Size: 1234]",
                        "/api [Status: 403, Size: 12]"])
    view, meta = summarize(ffuf, "", command="ffuf -w list", force=True)
    ck("ffuf: 200 命中行保留", "/admin [Status: 200" in view)
    ck("ffuf: 403 也保留", "/api [Status: 403" in view)

    # 5. 无判据时给头尾并警告
    blob = "A" * 5000 + "MIDDLE" + "B" * 5000
    view, meta = summarize(blob, "", force=True)
    ck("无判据: 有头尾", view.count("AAAA") > 0 and view.count("BBBB") > 0)
    ck("无判据: 有截断警告", "未命中任何工具判据" in view)

    # 6. stderr 单独保留
    view, _ = summarize("ok\n" * 500, "Traceback:\n  boom", force=True)
    ck("stderr 保留", "Traceback:" in view)

    # 7. 落盘路径
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        long_out = "\n".join(f"line{i}" for i in range(2000))
        view, meta = summarize(long_out, "", command="x", task_dir=td, force=True)
        ck("落盘文件存在", bool(meta["saved"]) and os.path.isfile(meta["saved"]))
        ck("落盘内容完整", "line1999" in open(meta["saved"], encoding="utf-8").read())
        ck("视图里有路径提示", meta["saved"] in view)

    # 8. 空输入不炸
    view, meta = summarize("", "", force=True)
    ck("空输入安全", isinstance(view, str) and meta["total"] == 0)

    # 9. 多响应块表（T-Vuls 004：20 个响应被去重成一行状态行）
    loop_out = []
    for path in ["/", "/healthz", "/flag", "/render", "/diag"]:
        loop_out += [f"== path={path}", "HTTP/1.1 200 OK", "Server: gunicorn",
                     "Content-Length: 237", "",
                     '{"flag":"flag{T}"}' if path == "/flag" else '{"body":"<html>404</html>"}', ""]
    loop_text = "\n".join(loop_out)
    view, meta = summarize(loop_text, "", command="for p in ...; do curl -si; done", force=True)
    ck("块表: 有块数", meta.get("blocks") == 5, str(meta.get("blocks")))
    ck("块表: 异形块带标签", "== path=/flag" in view and "flag{T}" in view)
    ck("块表: 同形合并", "个同形" in view)
    blocks = response_blocks(loop_text)
    ck("块表: 标签逐块解析", blocks[2]["label"] == "== path=/flag", blocks[2]["label"])
    ck("块表: 同形体签名一致", blocks[0]["sig"] == blocks[1]["sig"] != blocks[2]["sig"])

    print(f"\n[{'SELFTEST PASS' if not fails else 'SELFTEST FAIL'}] fails={fails}")
    return 1 if fails else 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="工具输出结构化摘要")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("summarize", help="对文件内容做摘要")
    p.add_argument("--command", default="", help="产生该输出的命令")
    p.add_argument("--file", required=True, help="原始输出文件")
    p.add_argument("--task-dir", default="", help="原始输出落盘目录")
    a = ap.parse_args(argv)
    if a.selftest or a.cmd is None:
        return selftest()
    text = open(a.file, encoding="utf-8", errors="replace").read()
    view, meta = summarize(text, "", command=a.command, task_dir=a.task_dir)
    print(view)
    print(f"\n[meta] total={meta['total']} rules={meta['rules']} "
          f"saved={meta['saved']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
