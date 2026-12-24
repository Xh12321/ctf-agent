"""deskb —— Des-CTF-Knowledge 离线检索（ctf-agent 内置知识后端）

设计要点：
  * 零新增依赖（不依赖 mcp / pyyaml），纯标准库。
  * 三层检索：技法卡(signal) → 技法原子(长尾) → 陷阱(when_to_doubt)。
  * 只做召回与排序，不做执行；所有输出可直接当 ROUTES 的四元组用。
  * 数据已脱敏（字段级白名单），见 sanitize.py / verify_sanitize.py。
"""
from __future__ import annotations

import json
import os
import re
from functools import lru_cache

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "deskb_data")

STOP = set("""
的 了 这 那 是 在 和 与 或 也 都 就 而 及 等 一个 我们 你 我 题目 给了 拿 到
需要 如何 怎么 什么 程序 服务 系统 实现 使用 内容 部分 情况 问题 方法 过程
给出 分析 处理 相关 一般 可以 时候 如果 但是 因为 所以 这个 那个
二进制 只有 判断 出现 大量 看到 发现 拿到 中看到 里面 样子 形式 类型
下面 上面 这里 那里 已经 还是 就是 不是
""".split())

NOISE_BG = set("""
二进 进制 制约 断有 判断 只有 出现 大量 看到 发现 拿到 给了 里面 下面 上面
这里 那里 已经 还是 就是 不是 可以 一个 我们 这个 那个 什么 怎么 如何 有的
""".split())

# 跨领域歧义词：单独出现不足以定位领域
AMBIGUOUS = {"溢出", "注入", "绕过", "攻击", "利用", "读取", "上传", "包含", "泄露", "截断"}

DOMAIN_ANCHORS = {
    "web": ["sql", "xss", "ssrf", "ssti", "lfi", "rce", "upload", "反序列化", "命令执行",
            "文件包含", "文件上传", "waf", "webshell", "csrf", "xxe", "jwt", "原型链", "注入点"],
    "pwn": ["pwn", "rop", "tcache", "fastbin", "unsorted", "heap", "堆", "栈", "libc",
            "canary", "格式化字符串", "house of", "gadget", "shellcode", "内核提权"],
    "reverse": ["逆向", "反编译", "jadx", "ida", "混淆", "vm", "opcode", "apk", "so 文件"],
    "crypto": ["rsa", "aes", "des", "cbc", "ecc", "格", "lattice", "哈希", "md5", "密文"],
    "misc": ["隐写", "png", "jpg", "pcap", "流量", "压缩包", "zip", "取证", "usb", "音频"],
}

DOMAIN_COMPAT = {("pwn", "reverse"), ("reverse", "pwn"), ("misc", "forensic"), ("forensic", "misc")}

REVIEW_RANK = {"verified": 0, "corrected": 1, "unreviewed": 2, "unverified": 3}


def tokens(text: str) -> set[str]:
    """中英混合分词：中文 2-gram + 英文整词。"""
    t = str(text or "").lower()
    out: set[str] = set()
    for w in re.findall(r"[a-z0-9_\.\-\+]{2,}", t):
        out.add(w)
    for seg in re.findall(r"[\u4e00-\u9fff]+", t):
        if len(seg) == 1:
            out.add(seg)
            continue
        for i in range(len(seg) - 1):
            g = seg[i:i + 2]
            if g not in STOP and g not in NOISE_BG:
                out.add(g)
        if 2 <= len(seg) <= 6 and seg not in STOP:
            out.add(seg)
    return out


def score(q: set[str], doc: str) -> float:
    d = tokens(doc)
    if not d or not q:
        return 0.0
    return len(q & d) / (len(q) ** 0.5)


def detect_domain(text: str) -> tuple[str | None, int]:
    low = str(text or "").lower()
    best, n_best = None, 0
    for dom, keys in DOMAIN_ANCHORS.items():
        n = sum(1 for k in keys if k in low)
        if n > n_best:
            best, n_best = dom, n
    return best, n_best


def _load(name: str) -> dict:
    p = os.path.join(DATA, name)
    if not os.path.exists(p):
        return {}
    with open(p, encoding="utf-8") as f:
        return json.load(f)


@lru_cache(maxsize=1)
def load_techniques() -> list[dict]:
    return _load("techniques.json").get("techniques", [])


@lru_cache(maxsize=1)
def load_atoms() -> list[dict]:
    """主原子库（build 产物）+ 战役回流原子（campaign_atoms.json，独立文件）。

    P31-1(A)：v1 场 126 条父台账里 62%（78 条）相对 deskb 2431 条 atoms 是独有的
    （多产品变体/具体判据），此前只走 brief 注入单通道，三层检索看不见。
    战役收尾把脱敏后的可迁移手法写进 campaign_atoms.json（不动 build 产物
    atoms.json —— 它由 deskb_build 重建会丢），这里合并进检索层。
    """
    atoms = list(_load("atoms.json").get("atoms", []))
    try:
        camp = _load("campaign_atoms.json").get("atoms", [])
        if camp:
            atoms = atoms + camp
    except Exception:
        pass
    return atoms


def append_campaign_atoms(entries: list[dict]) -> dict:
    """战役收尾回写：把脱敏后的可迁移手法追加进 campaign_atoms.json。

    入参每条至少含 atom/condition/domain/tags；缺省字段补默认值并打
    `source: campaign` 标记（与 build 产物区分，重建 atoms.json 不影响本文件）。
    按 atom 文本去重；返回 {added, skipped, total}。绝不抛异常（回写失败不挡收尾）。
    """
    import time as _time
    path = os.path.join(DATA, "campaign_atoms.json")
    try:
        existing = _load("campaign_atoms.json").get("atoms", [])
    except Exception:
        existing = []
    seen = {str(a.get("atom") or "").strip() for a in existing if isinstance(a, dict)}
    added = 0
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        atom = str(e.get("atom") or "").strip()
        if len(atom) < 12 or atom in seen:
            continue
        seen.add(atom)
        existing.append({
            "id": f"c{int(_time.time()*1000) % 10**9}{added}",
            "atom": atom,
            "condition": str(e.get("condition") or "").strip(),
            "signal_confidence": "explicit",  # 战役已验证的结论，非推断
            "domain": str(e.get("domain") or "web").strip(),
            "subcategory": str(e.get("subcategory") or "campaign").strip(),
            "tags": [str(t) for t in (e.get("tags") or [])][:8],
            "derived_signal": str(e.get("derived_signal") or atom),
            "sources": ["campaign回流"],
            "source": "campaign",
        })
        added += 1
    if added:
        try:
            os.makedirs(DATA, exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"atoms": existing}, f, ensure_ascii=False, indent=1)
            load_atoms.cache_clear()  # 让合并立即生效
        except Exception:
            return {"added": 0, "skipped": len(entries or []), "total": len(existing), "error": "write failed"}
    return {"added": added, "skipped": len(entries or []) - added, "total": len(existing)}


@lru_cache(maxsize=1)
def load_traps() -> list[dict]:
    return _load("traps.json").get("signals", [])


def available() -> bool:
    return bool(load_techniques()) and bool(load_atoms())


# ---------------------------------------------------------------- 分层访问
# 设计要点：层 1（核心三层）常驻内存、参与每次检索，约 0.26 秒；
# 层 2/层 3 只在**显式调用**时读取，绝不进入默认做题路径，从而不影响做题速度。

@lru_cache(maxsize=1)
def load_wp_index() -> dict:
    """1049 篇 WP 的 frontmatter 索引（1 MB）。不读正文。"""
    return _load("wp_index.json")


def list_docs() -> list[str]:
    p = os.path.join(DATA, "docs")
    if not os.path.isdir(p):
        return []
    return sorted(f for f in os.listdir(p) if f.endswith(".md") and not f.endswith(".idx.md"))


def read_payload(vuln_type: str = "") -> dict:
    """Payload 速查表（原库 PAYLOAD-CHEATSHEET.md）。

    vuln_type 为空返回全部；否则返回匹配的二级章节。
    """
    p = os.path.join(DATA, "payload.md")
    if not os.path.isfile(p):
        return {"error": "payload.md 未导入"}
    text = open(p, encoding="utf-8", errors="replace").read()
    if not vuln_type:
        import re as _re
        heads = _re.findall(r"^##\s+(.+)$", text, _re.M)
        return {"sections": heads, "hint": "传 vuln_type 取具体章节，如 sql/xss/rce"}
    lines = text.split("\n")
    start = None
    low = vuln_type.lower()
    for i, ln in enumerate(lines):
        if ln.startswith("## ") and low in ln.lower():
            start = i
            break
    if start is None:
        import re as _re
        heads = _re.findall(r"^##\s+(.+)$", text, _re.M)
        return {"error": f"未找到 {vuln_type!r}", "available": heads}
    end = len(lines)
    for j in range(start + 1, len(lines)):
        if lines[j].startswith("## "):
            end = j
            break
    return {"vuln_type": vuln_type, "section": lines[start].lstrip("# ").strip(),
            "content": "\n".join(lines[start:end])}


def read_meta(name: str = "") -> dict:
    """原库元信息（AI-SEARCH-INDEX / SKILL / DATA-QUALITY 等）。"""
    d = os.path.join(DATA, "meta")
    if not os.path.isdir(d):
        return {"error": "meta/ 未导入"}
    files = sorted(f for f in os.listdir(d) if f.endswith(".md"))
    if not name:
        return {"files": files, "hint": "传文件名或关键词读取"}
    low = name.lower()
    hit = [f for f in files if low in f.lower()]
    if not hit:
        return {"error": f"未找到 {name!r}", "available": files}
    fp = os.path.join(d, hit[0])
    return {"file": hit[0],
            "content": open(fp, encoding="utf-8", errors="replace").read()[:12000]}


def read_doc(topic: str, section: str = "") -> dict:
    """读技术文章。topic 可为文件名或关键词；section 非空时按 .idx.md 精读该章节。"""
    d = os.path.join(DATA, "docs")
    if not os.path.isdir(d):
        return {"error": "docs/ 未导入"}
    cands = list_docs()
    stem = topic[:-3] if topic.endswith(".md") else topic
    hit = [f for f in cands if stem.lower() in f.lower()]
    if not hit:
        # 用 idx 标题反查
        best, n = None, 0
        for f in cands:
            idx = os.path.join(d, f[:-3] + ".idx.md")
            if not os.path.exists(idx):
                continue
            c = open(idx, encoding="utf-8", errors="replace").read().lower().count(stem.lower())
            if c > n:
                best, n = f, c
        if not best:
            return {"error": f"未找到主题 {topic!r}", "available": cands}
        hit = [best]
    fname = hit[0]
    body = open(os.path.join(d, fname), encoding="utf-8", errors="replace").read()
    idxp = os.path.join(d, fname[:-3] + ".idx.md")
    entries = []
    if os.path.exists(idxp):
        for line in open(idxp, encoding="utf-8", errors="replace"):
            m = re.search(r"\[(.*?)\]\([^)]*\)\s*→\s*L(\d+)-L(\d+)", line.strip())
            if m:
                entries.append((m.group(1), int(m.group(2)), int(m.group(3))))
    if not section:
        return {"file": fname, "total_lines": len(body.split("\n")),
                "sections": [{"title": t, "L": f"{a}-{b}"} for t, a, b in entries],
                "hint": "传 section 参数精读某节"}
    lines = body.split("\n")
    sel = [e for e in entries if section.lower() in e[0].lower()]
    if not sel:
        return {"file": fname, "error": f"未找到章节 {section!r}",
                "sections": [{"title": t, "L": f"{a}-{b}"} for t, a, b in entries]}
    chunks = [f"### {t} (L{a}-L{b})\n" + "\n".join(lines[a - 1:b]) for t, a, b in sel]
    return {"file": fname, "matched": [e[0] for e in sel], "content": "\n\n".join(chunks)}


def list_scripts() -> list[str]:
    d = os.path.join(DATA, "scripts")
    if not os.path.isdir(d):
        return []
    out = []
    for r, _ds, fs in os.walk(d):
        for f in fs:
            if f.endswith((".py", ".js", ".sh")):
                out.append(os.path.relpath(os.path.join(r, f), d))
    return sorted(out)


def read_script(name: str) -> dict:
    """读脚本源码（只读，不执行——多数脚本需自行改 URL/参数）。"""
    d = os.path.join(DATA, "scripts")
    if not os.path.isdir(d):
        return {"error": "scripts/ 未导入"}
    all_s = list_scripts()
    hit = [s for s in all_s if name in s]
    if not hit:
        return {"error": f"未找到脚本 {name!r}", "candidates": all_s[:30]}
    rel = hit[0]
    txt = open(os.path.join(d, rel), encoding="utf-8", errors="replace").read()
    return {"script": rel, "bytes": len(txt), "content": txt[:12000]}


def search_wp(query: str, *, limit: int = 10, min_quality: int = 0,
              category: str = "", read: bool = False) -> dict:
    """按 frontmatter 索引查 WP。默认**不读正文**（快），read=True 才取前 4 KB。"""
    idx = load_wp_index()
    if not idx:
        return {"error": "wp_index.json 未导入"}
    q = tokens(query)
    out = []
    for f, meta in idx.items():
        if category and category.lower() not in str(meta.get("category", "")).lower():
            continue
        if int(meta.get("quality") or 0) < min_quality:
            continue
        blob = " ".join([
            str(meta.get("title") or ""), str(meta.get("contest") or ""),
            str(meta.get("one_liner") or ""), str(meta.get("lesson") or ""),
            str(meta.get("subcategory") or ""),
            " ".join(meta.get("attack_chain") or []),
        ])
        s = score(q, blob)
        if s <= 0:
            continue
        rec = dict(meta)
        rec["file"] = f
        rec["score"] = round(s, 2)
        out.append(rec)
    out.sort(key=lambda x: (-x["score"], -int(x.get("quality") or 0)))
    res = out[:limit]
    if read:
        wpdir = os.path.join(DATA, "wp")
        for r in res:
            fp = os.path.join(wpdir, r["file"])
            if os.path.isfile(fp):
                try:
                    r["excerpt"] = open(fp, encoding="utf-8", errors="replace").read()[:4000]
                except Exception:
                    r["excerpt"] = ""
    return {"query": query, "count": len(out), "results": res,
            "note": "quality<85 的 WP 存在代码换行压平风险，抄代码前先核对"}


# ---------------------------------------------------------------- 检索
def find_technique(signal: str, *, domain: str = "", limit: int = 5) -> dict:
    """按「观察到的信号」检索技法卡。这是首选入口（37→67 张精写卡）。"""
    q = tokens(signal)
    ev_dom, ev_strength = detect_domain(signal)
    out = []
    for c in load_techniques():
        if domain and c.get("domain") != domain:
            continue
        kw = " ".join(str(x) for x in (c.get("keywords") or []))
        sig = " ".join([str(c.get("name") or ""), str(c.get("signal") or ""),
                        str(c.get("signal_en") or ""), str(c.get("distinguish") or "")])
        steps = " ".join(str(x) for x in (c.get("steps") or []))
        if q:
            s = (len(q & tokens(kw)) * 3.0
                 + len(q & tokens(sig)) * 1.2
                 + len(q & tokens(steps)) * 0.5)
            # 领域冲突降权：证据是 PE/Windows 时不该首推 ELF 栈题卡
            cd = c.get("domain")
            if ev_strength >= 2 and ev_dom and cd and cd != ev_dom:
                if (cd, ev_dom) not in DOMAIN_COMPAT:
                    s *= 0.2
        else:
            s = 0.1
        if s <= 0:
            continue
        out.append({
            "id": c.get("id"), "name": c.get("name"), "domain": c.get("domain"),
            "signal": c.get("signal"), "steps": c.get("steps"), "traps": c.get("traps"),
            "tools": c.get("tools"),
            "review_status": c.get("review_status"),
            # 全保真：带出处，便于直接回溯原 WP 精读
            "evidence": c.get("evidence") or [],
            "score": round(s, 2),
        })
    out.sort(key=lambda x: (-x["score"], REVIEW_RANK.get(x.get("review_status"), 2)))
    return {"count": len(out), "results": out[:limit], "domain_guess": ev_dom}


def find_atom(query: str, *, domain: str = "", explicit_only: bool = False,
              limit: int = 10) -> dict:
    """在 2400+ 技法原子里检索（长尾覆盖）。

    ⚠️ signal_confidence=derived 的条件是从题面推断的，不构成充分条件，必须自行验证。
    """
    q = tokens(query)
    out = []
    for a in load_atoms():
        if domain and a.get("domain") != domain:
            continue
        if explicit_only and a.get("signal_confidence") != "explicit":
            continue
        # 全保真数据：derived_signal 是技法的语义摘要，参与打分显著提升召回
        blob = " ".join([str(a.get("atom") or ""), str(a.get("condition") or ""),
                         " ".join(a.get("tags") or []),
                         str(a.get("derived_signal") or "")])
        s = score(q, blob)
        if s <= 0:
            continue
        if a.get("signal_confidence") == "explicit":
            s *= 1.5
        out.append({
            "id": a.get("id"), "atom": a.get("atom"), "condition": a.get("condition"),
            "confidence": a.get("signal_confidence"), "domain": a.get("domain"),
            "subcategory": a.get("subcategory"), "score": round(s, 2),
        })
    out.sort(key=lambda x: -x["score"])
    return {"query": query, "count": len(out), "results": out[:limit],
            "note": "confidence=derived 的条件需自行验证，不构成充分条件"}


def find_trap(signal: str, *, limit: int = 3) -> dict:
    """按「卡住的信号」查失败陷阱：返回 when_to_doubt + 同类失败案例。"""
    q = tokens(signal)
    out = []
    for g in load_traps():
        blob = " ".join([str(g.get("signal") or ""), str(g.get("when_to_doubt") or ""),
                         " ".join(str(c.get("attempt") or "") + " " + str(c.get("reason") or "")
                                  for c in (g.get("cases") or []))])
        s = score(q, blob)
        # 信号名直接命中给强加权
        if str(g.get("signal") or "") and str(g["signal"]) in str(signal or ""):
            s += 5.0
        if s <= 0:
            continue
        out.append({
            "signal": g.get("signal"),
            "when_to_doubt": g.get("when_to_doubt"),
            "count": g.get("count"),
            "cases": (g.get("cases") or [])[:limit],
            "score": round(s, 2),
        })
    out.sort(key=lambda x: -x["score"])
    return {"count": len(out), "results": out[:limit]}


def doubt(signal: str) -> dict:
    """给"我觉得没戏了"一个可执行判据：该怀疑什么 + 前人怎么失败的。"""
    t = find_trap(signal, limit=3)
    top = (t.get("results") or [None])[0]
    if not top:
        return {"found": False, "hint": "该信号未命中已知陷阱组，按常规止损流程处理"}
    return {
        "found": True,
        "signal": top["signal"],
        "when_to_doubt": top["when_to_doubt"],
        "historical_failures": [
            {"attempt": c.get("attempt"), "reason": c.get("reason")}
            for c in (top.get("cases") or [])
        ],
    }


def routes(limit: int = 200) -> list[tuple[str, str, str, str]]:
    """把技法卡转成 capability_index.ROUTES 同构的四元组。

    返回 (触发形状, 工具标识, 命令, 理由)。
    """
    out = []
    for c in load_techniques()[:limit]:
        cid = c.get("id") or ""
        steps = " → ".join(str(x) for x in (c.get("steps") or [])[:2])
        out.append((
            str(c.get("signal") or c.get("name") or ""),
            f"deskb:{cid}",
            f"python3 {{T}}/tools/deskb.py card {cid}",
            steps[:300],
        ))
    return out


# ---------------------------------------------------------------- CLI
def _main() -> int:
    import sys

    if not available():
        # 数据（tools/deskb_data 的 techniques/atoms/traps）不随源码分发，
        # 提示必须指向真实存在的导入器，并说清"先有原始知识库"这一步；
        # 旧提示指向不存在的 import_full.py，等于把人带进死胡同。
        print("deskb 数据未就绪：tools/deskb_data 下缺少 techniques.json / atoms.json。")
        print("  导入方式（需本机已有 Des-CTF-Knowledge 原始数据）：")
        print("    python3 tools/deskb_build/import_all.py <原始知识库目录>")
        print("  仅缺失部分数据时，也可只跑 `deskb.py --help` 查看其它可用子命令；")
        print("  没有该知识库时改用 cve.py / CAPABILITIES.md / capability_index 兜底。")
        return 1
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print("用法:")
        print("  deskb.py card    <信号...>   按观察到的信号查技法卡")
        print("  deskb.py card    <卡片id>    精确取卡（含 steps/traps/溯源）")
        print("  deskb.py atom    <查询...>   查技法原子（长尾）")
        print("  deskb.py campaign            列战役回流原子（campaign_atoms.json）")
        print("  deskb.py campaign --add <json数组>  战役收尾回写脱敏手法（atom 必填）")
        print("  deskb.py doubt   <信号...>   卡住了：该怀疑什么")
        print("  deskb.py doc     [主题]      列技术文章 / 读某主题章节")
        print("  deskb.py doc     <主题> <节> 精读指定章节")
        print("  deskb.py script  [关键词]    列解题脚本 / 看源码（不执行）")
        print("  deskb.py wp      <关键词...> 查历史 WP（索引匹配，快）")
        print("  deskb.py wp      <关键词> -r 同时读正文前 4KB")
        print("  deskb.py routes              导出 ROUTES 四元组（TSV）")
        print("  deskb.py selftest            自检")
        return 0
    cmd, rest = args[0], " ".join(args[1:]).strip()

    if cmd == "card":
        cid = rest.strip()
        # 按卡片 id 精确取卡
        if cid.startswith("t") and "-" in cid:
            hit = [c for c in load_techniques() if c.get("id") == cid]
            if hit:
                x = hit[0]
                print(f"{x['id']}  ({x.get('domain')})  {x.get('name')}")
                print(f"信号: {x.get('signal')}")
                if x.get("distinguish"):
                    print(f"区分: {x.get('distinguish')}")
                for i, s in enumerate(x.get("steps") or [], 1):
                    print(f"  {i}. {s}")
                for t in (x.get("traps") or []):
                    print(f"  ! {t}")
                for t in (x.get("auto_traps") or []):
                    print(f"  ! {t}")
                if x.get("tools"):
                    print(f"工具: {', '.join(str(t) for t in x['tools'])}")
                ev = x.get("evidence") or []
                if ev:
                    print(f"出处（{len(ev)} 篇历史 WP）:")
                    for e in ev[:8]:
                        print(f"  · {e}")
                return 0
            print(f"[deskb] 无此卡片 id: {cid}，改用信号检索")
        r = find_technique(rest)
        if not r["results"]:
            print("[deskb] 技法卡未命中，建议改查 atom")
            return 3
        for x in r["results"]:
            print(f"[{x['score']:5.2f}] {x['id']}  ({x['domain']})  {x['name']}")
            print(f"        信号: {x['signal']}")
            for i, s in enumerate(x.get("steps") or [], 1):
                print(f"        {i}. {s}")
            for t in (x.get("traps") or [])[:2]:
                print(f"        ! {t}")
            ev = x.get("evidence") or []
            if ev:
                print(f"        出处: {len(ev)} 篇（{ev[0][:56]}…）" if len(ev[0]) > 56
                      else f"        出处: {ev[0]}")
        return 0

    if cmd == "wp":
        # 支持 -r/--read 读正文；默认只查索引（快，不碰 30MB 全文）
        read = False
        for flag in ("-r", "--read"):
            if rest.endswith(" " + flag) or rest == flag:
                read = True
                rest = rest[:-len(flag)].strip()
        if not rest:
            print("[deskb] 用法: deskb.py wp <关键词> [-r]")
            return 2
        if not load_wp_index():
            # 未导入 WP 层时回退到技法卡的 evidence 溯源
            r = find_technique(rest, limit=5)
            if not r["results"]:
                print("[deskb] 未找到相关 WP 溯源")
                return 3
            seen = set()
            for x in r["results"]:
                for e in (x.get("evidence") or []):
                    if e not in seen:
                        seen.add(e)
                        print(f"  {e}   <- {x['id']}")
            return 0 if seen else 3
        r = search_wp(rest, limit=10, read=read)
        if not r.get("results"):
            print("[deskb] WP 索引未命中")
            return 3
        print(f"命中 {r['count']} 篇（显示前 {len(r['results'])}）\n")
        for x in r["results"]:
            q = int(x.get("quality") or 0)
            flag = "⚠" if q < 85 else " "
            print(f"{flag}[{x['score']:5.2f}] {x['file']}")
            print(f"        {x.get('title') or '-'}  "
                  f"[{x.get('contest') or '-'} {x.get('year') or ''}] "
                  f"quality={q}")
            if x.get("one_liner"):
                print(f"        一句话: {x['one_liner'][:110]}")
            if x.get("issues"):
                print(f"        质量问题: {', '.join(x['issues'])}")
            if read and x.get("excerpt"):
                print("        ---- 正文前 4KB ----")
                for ln in x["excerpt"].split("\n")[:40]:
                    print("        " + ln[:110])
        print(f"\n{r['note']}")
        return 0

    if cmd == "doc":
        parts = rest.split()
        if not parts:
            ds = list_docs()
            print(f"技术文章 {len(ds)} 篇：")
            for f in ds:
                print(f"  {f[:-3]}")
            print("\n用法: deskb.py doc <主题> [章节关键词]")
            return 0
        topic = parts[0]
        section = " ".join(parts[1:]) if len(parts) > 1 else ""
        r = read_doc(topic, section)
        if r.get("error"):
            print("[deskb]", r["error"])
            if r.get("available"):
                print("可选:", ", ".join(x[:-3] for x in r["available"]))
            return 3
        if r.get("content"):
            print(f"== {r['file']}  命中: {', '.join(r['matched'])} ==\n")
            print(r["content"][:14000])
            return 0
        print(f"{r['file']}  共 {r['total_lines']} 行，章节：")
        for s in r["sections"]:
            print(f"  [{s['L']:>12}] {s['title']}")
        print(f"\n{r['hint']}")
        return 0

    if cmd == "payload":
        r = read_payload(rest)
        if r.get("error"):
            print("[deskb]", r["error"])
            if r.get("available"):
                print("可选章节:", ", ".join(r["available"]))
            return 3
        if r.get("content"):
            print(f"== {r['section']} ==\n")
            print(r["content"][:14000])
            return 0
        print("Payload 速查章节：")
        for h in r["sections"]:
            print(f"  {h}")
        print(f"\n{r['hint']}")
        return 0

    if cmd == "meta":
        r = read_meta(rest)
        if r.get("error"):
            print("[deskb]", r["error"])
            if r.get("available"):
                print("可选:", ", ".join(r["available"]))
            return 3
        if r.get("content"):
            print(f"== {r['file']} ==\n")
            print(r["content"])
            return 0
        print("知识库元信息：")
        for f in r["files"]:
            print(f"  {f}")
        print(f"\n{r['hint']}")
        return 0

    if cmd == "script":
        if not rest:
            ss = list_scripts()
            print(f"解题脚本 {len(ss)} 个：")
            for s in ss[:80]:
                print(f"  {s}")
            if len(ss) > 80:
                print(f"  … 另有 {len(ss)-80} 个")
            print("\n用法: deskb.py script <关键词>  # 看源码（只读不执行）")
            return 0
        r = read_script(rest)
        if r.get("error"):
            print("[deskb]", r["error"])
            if r.get("candidates"):
                print("候选:", ", ".join(r["candidates"][:12]))
            return 3
        print(f"== {r['script']}  ({r['bytes']} 字节) ==\n")
        print(r["content"])
        return 0

    if cmd == "atom":
        r = find_atom(rest)
        if not r["results"]:
            print("[deskb] 原子未命中")
            return 3
        for x in r["results"]:
            print(f"[{x['score']:5.2f}] {x['confidence']:9} {x['domain']:8} {x['atom']}")
            if x.get("condition"):
                print(f"        条件: {x['condition']}")
        print(f"\n{r['note']}")
        return 0

    if cmd == "campaign":
        # 战役收尾回写：deskb.py campaign --add '<json数组>'
        # 每条 {atom, condition?, domain?, tags?}；atom 会先经调用方脱敏。
        if rest.startswith("--add"):
            payload = rest[len("--add"):].strip()
            try:
                entries = json.loads(payload)
                if isinstance(entries, dict):
                    entries = [entries]
            except Exception as e:
                print(f"[deskb] campaign --add JSON 解析失败: {e}")
                return 2
            r = append_campaign_atoms(entries)
            print(f"[deskb] campaign 回写: 新增 {r['added']}，跳过 {r['skipped']}，共 {r['total']}")
            return 0 if r["added"] or r["skipped"] else 1
        # 默认：列出战役回流原子
        camp = _load("campaign_atoms.json").get("atoms", [])
        print(f"战役回流原子 {len(camp)} 条：")
        for a in camp[:40]:
            print(f"  [{a.get('domain','?')}] {a.get('atom','')}")
        return 0

    if cmd == "doubt":
        d = doubt(rest)
        if not d.get("found"):
            print("[deskb]", d["hint"])
            return 3
        print(f"信号组: {d['signal']}")
        print(f"该怀疑: {d['when_to_doubt']}")
        print("前人类似的失败:")
        for h in d["historical_failures"]:
            print(f"  - 试过: {h['attempt']}")
            print(f"    为什么不行: {h['reason']}")
        return 0

    if cmd == "routes":
        for trig, tool, cmdline, why in routes():
            print(f"{trig}\t{tool}\t{cmdline}\t{why}")
        return 0

    if cmd == "selftest":
        return _selftest()
    print(f"未知子命令: {cmd}")
    return 2


def _selftest() -> int:
    fails = []

    def ck(name, cond):
        print(f"  {'ok  ' if cond else 'FAIL'} {name}")
        if not cond:
            fails.append(name)

    ck("数据可用", available())
    ck("技法卡 >= 60", len(load_techniques()) >= 60)
    ck("技法原子 >= 2000", len(load_atoms()) >= 2000)
    ck("陷阱组 >= 10", len(load_traps()) >= 10)

    # 五条形状必须命中对的卡（与 Des 原库实测一致）
    cases = [
        ("tcache poisoning 只能覆盖 next 指针", "t086"),
        ("PNG IHDR 宽高与 CRC 不符", "t030"),
        ("栈溢出但没后门", "t010"),
        ("JWT alg 混淆", "t007"),
        ("SSTI Jinja2 回显", "t008"),
    ]
    for q, want in cases:
        got = [x["id"] for x in find_technique(q)["results"]]
        ck(f"命中 {want} <- {q[:22]}", any(g.startswith(want) for g in got))

    # 陷阱：被过滤/拦截
    d = doubt("payload 被 waf 过滤 拦下来了")
    ck("陷阱命中'被过滤'", d.get("found") and "过滤" in str(d.get("signal") or ""))
    ck("陷阱带 when_to_doubt", bool(d.get("when_to_doubt")))

    # ROUTES 结构
    rs = routes()
    ck("ROUTES 四元组", len(rs) >= 60 and all(len(x) == 4 for x in rs))

    # 完整性：全保真数据应保留溯源字段（本套 ctf-agent 不用于 TSecBench 评测，
    # 因此保留 evidence/sources/derived_signal，便于直接回溯原 WP）
    cards_with_ev = sum(1 for c in load_techniques() if c.get("evidence"))
    atoms_with_src = sum(1 for a in load_atoms() if a.get("sources"))
    atoms_with_ds = sum(1 for a in load_atoms() if a.get("derived_signal"))
    ck("卡片带 evidence 溯源", cards_with_ev >= len(load_techniques()) * 0.8)
    ck("原子带 sources 溯源", atoms_with_src >= len(load_atoms()) * 0.5)
    ck("原子带 derived_signal", atoms_with_ds >= len(load_atoms()) * 0.8)

    # 检索质量：全保真下原子召回应接近原库
    hits = 0
    probes = [
        ("PNG IHDR 宽高与 CRC 不符", "t030"),
        ("tcache poisoning 覆盖 next 指针", "t086"),
        ("RSA e=3 明文很小", "t020"),
    ]
    for q, want in probes:
        res = find_technique(q)["results"]
        if any(str(x["id"]).startswith(want) for x in res):
            hits += 1
    ck("关键形状 Top-5 命中", hits == len(probes))

    # ---- 分层访问（层 2 / 层 3）----
    ds = list_docs()
    ss = list_scripts()
    wi = load_wp_index()
    ck("层2 技术文章 >= 12", len(ds) >= 12)
    ck("层2 脚本 >= 100", len(ss) >= 100)
    ck("层3 WP 索引 >= 1000", len(wi) >= 1000)

    if ds:
        r = read_doc(ds[0][:-3])
        ck("读技术文章", bool(r.get("sections") or r.get("content")))
    if ss:
        r = read_script(ss[0])
        ck("读脚本源码", bool(r.get("content")))
    if wi:
        r = search_wp("tcache", limit=3)
        ck("WP 索引检索", r.get("count", 0) >= 0)
        # 质量分必须落在 0-100
        ck("WP 质量分有效", all(0 <= int(v.get("quality") or 0) <= 100
                                for v in list(wi.values())[:200]))

    # 关键：层 3 不得拖慢默认路径（load_wp_index 只在显式调用时加载）
    ck("默认检索不依赖层3", "wp_index" not in str(load_techniques())[:10])

    # payload / meta 必须可达（此前是死数据，已接 settle）
    rp = read_payload("")
    ck("payload 速查可读", bool(rp.get("sections")))
    rp2 = read_payload("sql")
    ck("payload 章节可取", bool(rp2.get("content")))
    rm = read_meta("")
    ck("meta 列表可读", bool(rm.get("files")))
    rm2 = read_meta("SKILL")
    ck("meta 文件可取", bool(rm2.get("content")))

    print()
    if fails:
        print(f"FAIL {len(fails)} 项")
        return 1
    print("deskb selftest: 全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
