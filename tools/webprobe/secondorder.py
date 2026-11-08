#!/usr/bin/env python3
"""secondorder —— 二阶(存储型)渲染点发现器:写入标记,再全站找它"变没变"。

定位:一类 SSTI/存储型 XSS 的注入点与**渲染点不是同一个请求**:
写接口把值存库,另一个页面(列表/详情/搜索/导出/RSS/API)才把它渲染出来。
人工常只回看"写入后的响应",于是得出"字段被转义,无注入"的错误结论。

本工具:
  1) 对种子页发现的每个写表单,把标记 `zq7x{{7*7}}zq` 写进**每一个可填字段**
     (逐个字段一轮,保留其它字段的 benign 值);
  2) 把种子页发现的全部链接 + 额外 --read 页面全部拉一遍;
  3) 对每个页面判定标记形态:
       EVALUATED  标记被求值({{7*7}} → 49,或 --expect 命中)   ← 真渲染点
       RAW        标记原样出现(未渲染,可能是 XSS/需要二次解码)
       ESCAPED    标记被转义(&#123;&#123; 等)
       ABSENT     没出现
  4) 报告"写字段 → 读页面"的对应关系。

用法:
  secondorder.py scan --seed 'http://h/' --cookie 'session=abc'
  secondorder.py scan --write 'http://h/sku_add.php' --read 'http://h/search.php?q=TEST1' \\
      --fields 'sku,name,description' --probe '{{7*7}}' --expect 49
退出码:0=找到 EVALUATED;1=只有 RAW/ESCAPED;2=连通失败。
"""
import argparse
import html
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

UA = "Mozilla/5.0 (secondorder)"
BENIGN = {"name": "zqtest", "sku": "ZQTEST1", "title": "zqtest", "description": "zqdesc",
          "price": "1", "qty": "1", "quantity": "1", "email": "zq@example.com",
          "password": "Passw0rd!23", "content": "zqdesc", "body": "zqdesc",
          "message": "zqtest", "comment": "zqtest", "url": "http://example.com"}
FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.S | re.I)
INPUT_RE = re.compile(r"<(input|textarea|select)\b([^>]*)>", re.S | re.I)
ATTR_RE = re.compile(r'([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*"([^"]*)"')
ATTR_RE2 = re.compile(r"([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*'([^']*)'")
LINK_RE = re.compile(r'href\s*=\s*["\']([^"\']+)["\']', re.I)


def attrs(s):
    d = {}
    for rx in (ATTR_RE, ATTR_RE2):
        for k, v in rx.findall(s):
            d[k.lower()] = v
    return d


def fetch(url, data=None, cookie="", timeout=10):
    h = {"User-Agent": UA}
    if cookie:
        h["Cookie"] = cookie
    if data is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        r = urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h),
                                   timeout=timeout)
        return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001
        return -1, f"__ERR__ {type(e).__name__}"


def parse_forms(html_text, base):
    out = []
    for m in FORM_RE.finditer(html_text):
        fa = attrs(m.group(1))
        action = urllib.parse.urljoin(base, fa.get("action") or base)
        method = (fa.get("method") or "get").lower()
        fields = {}
        for im in INPUT_RE.finditer(m.group(2)):
            a = attrs(im.group(2))
            n = a.get("name")
            if not n:
                continue
            typ = (a.get("type") or ("textarea" if im.group(1).lower() == "textarea"
                                     else "text")).lower()
            fields[n] = {"type": typ, "value": a.get("value", "")}
        out.append({"action": action, "method": method, "fields": fields})
    return out


def links(page, base):
    out = []
    for h in LINK_RE.findall(page):
        if h.startswith(("#", "javascript:", "mailto:")):
            continue
        u = urllib.parse.urljoin(base, h)
        if u.startswith("http") and u not in out:
            out.append(u)
    return out


def verdict(page, probe, expect):
    if expect and expect in page:
        return "EVALUATED"
    if probe in page:
        return "RAW"
    esc = html.escape(probe)
    if esc != probe and esc in page:
        return "ESCAPED"
    if probe.replace("{{", "&#123;&#123;") in page:
        return "ESCAPED"
    return "ABSENT"


def do_write(cfg, form, field):
    vals = {}
    for n, f in form["fields"].items():
        if f["type"] == "hidden":
            vals[n] = f["value"]
        elif n == field:
            vals[n] = cfg.probe
        else:
            vals[n] = BENIGN.get(n, "zqtest")
    data = urllib.parse.urlencode(vals).encode()
    if form["method"] == "post":
        return fetch(form["action"], data, cfg.cookie, cfg.timeout)
    sep = "&" if "?" in form["action"] else "?"
    return fetch(f"{form['action']}{sep}{data.decode()}", None, cfg.cookie, cfg.timeout)


def cmd_scan(cfg):
    # 组装写表单
    writes = []
    if cfg.write:
        for action in [x.strip() for x in cfg.write.split(",") if x.strip()]:
            fields = [f.strip() for f in cfg.fields.split(",") if f.strip()]
            if not fields:
                st, page = fetch(action, None, cfg.cookie, cfg.timeout)
                found = parse_forms(page, action)
                fields = [n for n, f in (found[0]["fields"] if found else {}).items()
                          if f["type"] not in ("hidden", "submit", "button", "checkbox",
                                               "radio", "file", "image", "reset")]
            writes.append({"action": action, "method": cfg.method, "fields":
                           {n: {"type": "text", "value": ""} for n in fields}})
        seed_page = ""
        seeds = []
    else:
        st, seed_page = fetch(cfg.seed, None, cfg.cookie, cfg.timeout)
        if st < 0:
            print(f"[-] 种子页不可达: {seed_page}", file=sys.stderr)
            return 2
        seeds = links(seed_page, cfg.seed)
        for form in parse_forms(seed_page, cfg.seed):
            if form["method"] == "post" and any(
                    f["type"] not in ("hidden", "submit", "button", "checkbox", "radio",
                                      "file", "image", "reset")
                    for f in form["fields"].values()):
                writes.append(form)
    if not writes:
        print("[-] 没找到写表单:用 --write/--fields 显式指定")
        return 2
    reads = list(seeds)
    if cfg.seed:
        reads.insert(0, cfg.seed)
    if cfg.read:
        reads += [x.strip() for x in cfg.read.split(",") if x.strip()]
    reads = [u for i, u in enumerate(reads) if u not in reads[:i]]
    print(f"== 写表单 {len(writes)} 个 / 读页面 {len(reads)} 个 / 探针 {cfg.probe!r}")
    results = []
    for form in writes:
        for field in form["fields"]:
            if form["fields"][field]["type"] in ("hidden", "submit", "button"):
                continue
            st, body = do_write(cfg, form, field)
            flag = re.findall(r"flag\{[^}]*\}", body)
            print(f"  写入 {form['action']} 字段={field:14s} HTTP {st}"
                  + (f"  FLAG={flag[0]}" if flag else ""))
            for url in reads:
                st2, page2 = fetch(url, None, cfg.cookie, cfg.timeout)
                v = verdict(page2, cfg.probe, cfg.expect)
                if v != "ABSENT":
                    fl = re.findall(r"flag\{[^}]*\}", page2)
                    print(f"      {v:10s} ← {url}  HTTP {st2}"
                          + (f"  FLAG={fl[0]}" if fl else ""))
                    results.append((field, url, v, fl[0] if fl else ""))
    print()
    ev = [r for r in results if r[2] == "EVALUATED"]
    if ev:
        print(f"[+] 求值点 {len(ev)} 处: {[(r[0], r[1]) for r in ev]}")
        print("    下一步:把探针换成读文件链;同一字段再试 {% debug %} 导出上下文。")
        return 0
    if results:
        print(f"[!] 只观察到 RAW/ESCAPED {len(results)} 处:")
        for r in results:
            print(f"    {r[2]:9s} 字段={r[0]} → {r[1]}")
        print("    RAW = 未渲染的注入候选(转 reflect_sink 画像);ESCAPED = 该处做了转义,")
        print("    换读页面(导出 CSV/JSON/RSS/邮件模板)再找一次渲染。")
        return 1
    print("[-] 标记在所有读页面都没出现:值可能没落库,或读页面需要不同的查询参数。")
    print("    建议:--read 直接给详情/搜索页;确认写入是否成功(回显/列表条数变化)。")
    return 1


def selftest():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    store = []

    class H(BaseHTTPRequestHandler):
        def _p(self, body, code=200, ctype="text/html"):
            b = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            p = self.path.split("?")[0]
            if p == "/":
                self._p('<a href="/list">list</a>'
                        '<form method="post" action="/add">'
                        '<input name="sku" value=""><textarea name="description"></textarea>'
                        '<button type="submit">add</button></form>')
            elif p == "/list":
                # 真渲染点:请求时把 description 当模板求值
                items = "".join(
                    f"<li>{i['sku']}: {i['description'].replace('{{7*7}}', '49')}</li>"
                    for i in store)
                self._p(f"<ul>{items}</ul>")
            elif p == "/raw":
                items = "".join(f"<li>{i['description']}</li>" for i in store)
                self._p(f"<ul>{items}</ul>")
            else:
                self._p("404", 404)

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            q = urllib.parse.parse_qs(self.rfile.read(n).decode())
            if self.path.split("?")[0] == "/add":
                store.append({"sku": q.get("sku", [""])[0],
                              "description": q.get("description", [""])[0]})
                self.send_response(302)
                self.send_header("Location", "/list")
                self.end_headers()
            else:
                self._p("404", 404)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    cfg = argparse.Namespace(seed=f"http://127.0.0.1:{port}/", write=None, fields="",
                             read=f"http://127.0.0.1:{port}/raw", probe="{{7*7}}",
                             expect="49", cookie="", method="post", timeout=5)
    print("== scan")
    rc = cmd_scan(cfg)
    srv.shutdown()
    ok = rc == 0
    print(f"\n[{'PASS' if ok else 'FAIL'}] 写入 description 后 /list 求值 → 应报 EVALUATED")
    print(f"selftest {'OK' if ok else 'FAILED'} (1/1)")
    return 0 if ok else 1


def main():
    if "--selftest" in sys.argv:
        return selftest()
    ap = argparse.ArgumentParser(description="二阶渲染点发现(写入标记→全站找变化)")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("scan")
    p.add_argument("--seed", default=None)
    p.add_argument("--write", default=None, help="写端点(逗号分隔)")
    p.add_argument("--fields", default="", help="写字段(逗号分隔;空=自动解析)")
    p.add_argument("--read", default=None, help="额外读页面(逗号分隔)")
    p.add_argument("--probe", default="{{7*7}}")
    p.add_argument("--expect", default="49")
    p.add_argument("--method", default="post", choices=["get", "post"])
    p.add_argument("--cookie", default="")
    p.add_argument("--timeout", type=float, default=10)
    a = ap.parse_args()
    if a.cmd != "scan" or not (a.seed or a.write):
        ap.print_help()
        return 2
    return cmd_scan(a)


if __name__ == "__main__":
    sys.exit(main())
