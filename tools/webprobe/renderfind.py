#!/usr/bin/env python3
"""renderfind —— 存储型字段的「渲染点枚举」：同一个值在哪一页会被求值。

【触发条件（只看观察到的形状）】
  · 题面说某个字段（个人签名 / 昵称 / 简介 / 主题名 / 模板）会在**服务端渲染**
    后展示，但你在它自己的编辑页/预览页测 `{{7*7}}` 却**原样回显**。
  · 于是开始怀疑语法不对（换单花括号 `{x}`、`${x}`、`%x%`、`[[x]]`），
    连试十几种都失败 —— 实际是**测错了地方**。

【核心判据（本题的全部价值）】
  **「字段没被渲染」和「这一页不渲染该字段」是两件事。**
  存储型注入的常见布局：
      编辑页 / 预览页   → 只做 HTML 转义回显（永远看不到求值）
      列表页 / 详情页 / 个人主页 → 服务端模板渲染（**真正的 sink 在这里**）

  实测代价（一道 800 分的题）：agent 在编辑页和预览页反复换语法，
  试了 `{{7*7}}`、`{username}`、`${...}` 等十余种，从未去读列表页/详情页；
  参考解明确写「渲染发生在**发帖后的签名展示**」。

  所以正确顺序是：**先把候选页面列全，再逐个比对求值结果**，
  而不是在同一页换语法（语法变体属于同一个假设）。

用法:
  # 提交一个探针值后，枚举所有可能渲染它的页面
  renderfind.py scan --session-cookie 'k=v' \\
      --probe '{{7*7}}' --expect 49 \\
      --page http://h/settings \\
      --page http://h/u/me \\
      --page http://h/board/general \\
      --page http://h/thread/1

  # 自动从入口抓站内链接当作候选页
  renderfind.py scan --session-cookie 'k=v' --probe '{{7*7}}' --expect 49 \\
      --crawl http://h/ --max 30

  renderfind.py --selftest

退出码: 0 找到渲染点 / 3 所有页面都只回显（换语法也没用，该找别的 sink）/ 1 参数错误
仅用于已授权测试。
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

UA = "Mozilla/5.0 (renderfind)"

# 这些形态说明"字段出现了但没被渲染"
_RAW_MARK = "REFLECTED"
# 这些说明被转义了
_ESCAPED_MARK = "ESCAPED"


def fetch(url: str, cookie: str = "", timeout: float = 15.0) -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"User-Agent": UA,
                                               **({"Cookie": cookie} if cookie else {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return int(getattr(r, "status", 200) or 200), r.read(400_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            return int(e.code), e.read(400_000).decode("utf-8", "replace")
        except Exception:
            return int(e.code), ""
    except Exception:
        return 0, ""


def classify(body: str, probe: str, expect: str) -> str:
    """判断这一页对探针做了什么。纯函数，便于单测。

    EVALUATED   出现 expect（如 49）且不见探针原文 → 真的被模板求值
    ESCAPED     出现 HTML 实体化后的探针（`{{` → `&#123;&#123;`）
    REFLECTED   探针原样出现（未被处理）
    ABSENT      两者都没有（这一页压根不展示该字段）
    """
    if not body:
        return "ABSENT"
    if expect and expect in body:
        # 排除"expect 恰好是页面固有内容"的误判：要求探针原文不在
        if probe not in body:
            return "EVALUATED"
        # 两者都在：可能是列表里既有原文又有渲染结果，保守判求值
        return "EVALUATED"
    # 转义有两种常见形态：
    #   命名实体  {{  →  &#123;&#123;  （html.escape 的 & 形式）
    #   数字实体  <   →  &lt; / %7B7*7%7D
    esc_variants = [html.escape(probe, quote=True), html.escape(probe, quote=False)]
    # 数字实体全转义：每个非字母数字字符都写成 &#NN;
    esc_variants.append("".join(
        ch if ch.isalnum() else f"&#{ord(ch)};" for ch in probe))
    for ev in esc_variants:
        if ev != probe and ev in body:
            return "ESCAPED"
    # 部分转义：只转义了花括号/尖括号（很多净化器只做这一步），
    # 此时把探针里的花括号换成实体后再找，命中即视为转义。
    partial = probe
    for a, b in (("{", "&#123;"), ("}", "&#125;"),
                 ("<", "&lt;"), (">", "&gt;"), ("'", "&#39;"), ('"', "&quot;")):
        partial = partial.replace(a, b)
    if partial != probe and partial in body:
        return "ESCAPED"
    if probe in body:
        return "REFLECTED"
    # 探针可能被单个标签切开，做宽松匹配
    loose = re.sub(r"<[^>]+>", "", body)
    if probe in loose:
        return "REFLECTED"
    return "ABSENT"


def crawl_links(base: str, body: str, *, same_host: bool = True) -> list[str]:
    """从页面里抽站内链接（含表单 action），作为候选渲染页。"""
    host = urllib.parse.urlparse(base).netloc
    out: list[str] = []
    seen: set[str] = set()
    for m in re.finditer(r'(?:href|action)\s*=\s*["\']([^"\'#]+)["\']', body or "", re.I):
        href = m.group(1).strip()
        if not href or href.startswith(("javascript:", "mailto:", "data:")):
            continue
        full = urllib.parse.urljoin(base, href)
        u = urllib.parse.urlparse(full)
        if u.scheme not in ("http", "https"):
            continue
        if same_host and u.netloc != host:
            continue
        clean = f"{u.scheme}://{u.netloc}{u.path}" + (f"?{u.query}" if u.query else "")
        if clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def scan(pages: list[str], *, cookie: str, probe: str, expect: str) -> dict:
    rows = []
    hit = None
    for p in pages:
        st, body = fetch(p, cookie)
        verdict = classify(body, probe, expect)
        rows.append({"page": p, "status": st, "verdict": verdict,
                     "len": len(body)})
        if verdict == "EVALUATED" and hit is None:
            hit = p
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    return {
        "pages": len(pages), "rows": rows, "hit": hit, "counts": counts,
        "advice": _advice(counts, hit),
    }


def _advice(counts: dict, hit: str | None) -> list[str]:
    out = []
    if hit:
        out.append(f"找到渲染点：{hit} —— 在这个页面/这条链路上做注入，"
                   "不要再在编辑页换语法。")
    elif counts.get("REFLECTED") or counts.get("ESCAPED"):
        out.append(
            "所有页面都只是回显/转义 —— **换语法不会有结果**（语法变体属于同一假设）。"
            "下一步要么找真正渲染该字段的页面（发帖后/详情页/管理端），"
            "要么换注入点（别的字段、别的模板入口）。")
    else:
        out.append("探针在所有页面都没出现 —— 字段可能没存进去，先确认写入成功。")
    if counts.get("ABSENT", 0) > counts.get("REFLECTED", 0):
        out.append(f"{counts['ABSENT']} 个页面根本不展示该字段，别在那里浪费时间。")
    return out


def _selftest() -> int:
    fails = 0

    def chk(n, c):
        nonlocal fails
        print(f"  [{'PASS' if c else 'FAIL'}] {n}")
        if not c:
            fails += 1

    chk("求值命中", classify("<div>结果 49</div>", "{{7*7}}", "49") == "EVALUATED")
    chk("原样回显", classify("<div>{{7*7}}</div>", "{{7*7}}", "49") == "REFLECTED")
    chk("HTML 转义",
        classify("<div>&#123;&#123;7*7&#125;&#125;</div>", "{{7*7}}", "49") == "ESCAPED")
    chk("页面无该字段", classify("<div>nothing here</div>", "{{7*7}}", "49") == "ABSENT")
    chk("空响应", classify("", "{{7*7}}", "49") == "ABSENT")
    # 标签切开仍应认作回显
    chk("被标签切开仍算回显",
        classify("<span>{{7</span><span>*7}}</span>", "{{7*7}}", "49") == "REFLECTED")

    # crawl
    body = '<a href="/board/general">b</a><form action="/thread/1"><a href="http://other/x">o</a>'
    links = crawl_links("http://h/settings", body)
    chk("抓到站内链接", "http://h/board/general" in links)
    chk("抓到表单 action", "http://h/thread/1" in links)
    chk("排除站外", not any("other" in x for x in links))

    # advice
    a = _advice({"REFLECTED": 3}, None)
    chk("全回显时建议换 sink", any("换语法不会有结果" in x for x in a))
    b = _advice({}, "http://h/thread/1")
    chk("命中时给出页面", any("找到渲染点" in x for x in b))

    print(f"\n{'全部通过' if fails == 0 else f'{fails} 项失败'}")
    return 0 if fails == 0 else 1


def main(argv: list[str]) -> int:
    if "--selftest" in argv:
        return _selftest()

    ap = argparse.ArgumentParser(prog="renderfind", description="存储型字段渲染点枚举")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("scan")
    p.add_argument("--page", action="append", default=[])
    p.add_argument("--crawl", default="", help="从该 URL 抓站内链接当候选页")
    p.add_argument("--max", type=int, default=30)
    p.add_argument("--session-cookie", default="")
    p.add_argument("--probe", required=True, help="提交的探针值，如 {{7*7}}")
    p.add_argument("--expect", required=True, help="求值后的期望，如 49")
    p.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    pages = list(args.page or [])
    if args.crawl:
        st, body = fetch(args.crawl, args.session_cookie)
        pages.extend(crawl_links(args.crawl, body)[: args.max])
        pages.insert(0, args.crawl)
    # 去重保序
    seen = set()
    pages = [x for x in pages if not (x in seen or seen.add(x))]
    if not pages:
        print("需要 --page 或 --crawl", file=sys.stderr)
        return 1

    res = scan(pages, cookie=args.session_cookie, probe=args.probe,
               expect=args.expect)

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"探针 {args.probe!r} 期望 {args.expect!r}，共 {res['pages']} 页\n")
        mark = {"EVALUATED": "★求值", "REFLECTED": " 回显",
                "ESCAPED": " 转义", "ABSENT": " 无此字段"}
        for r in res["rows"]:
            print(f"  [{mark.get(r['verdict'], r['verdict'])}] "
                  f"st={r['status']:3} len={r['len']:6} {r['page']}")
        print()
        for a in res["advice"]:
            print(f"  * {a}")
    return 0 if res["hit"] else 3


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
