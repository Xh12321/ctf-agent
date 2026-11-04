#!/usr/bin/env python3
"""probe —— 参数化 Web 探针(单文件,仅依赖 requests)。

定位:干掉"bash 内嵌 curl+python 内联解析"的引号地狱。所有 Web 交互
默认走本工具:参数经 argparse 传入,绝不经 shell 二次解释;输出统一为
状态行+提取结果,可直接 diff。

用法示例:
  # GET + 正则提取(默认 HTML 去标签打印正文)
  probe.py http://1.2.3.4/ --extract 'token=[\\w-]+'
  # POST 表单(等号/引号/反斜杠随便写,不经 shell 转义地狱)
  probe.py http://1.2.3.4/login -X POST -d user=admin -d 'pass=P@ss!123'
  # POST JSON
  probe.py http://1.2.3.4/admin -X POST --json '{"key":"a.b[0]","value":"x"}'
  # 带 curl 兼容 cookie jar 登录态 + 响应存文件
  probe.py http://1.2.3.4/dashboard --load-cookies jar.txt -o page.html
  # multipart 上传
  probe.py http://1.2.3.4/upload -F file=@exp.tpl -F name=x
  # SSRF 外壳:目标 URL 塞进 POST 参数,从回显 HTML 里抠状态码/响应体
  probe.py http://web/probe --ssrf-param target_url --ssrf-target http://internal:5000/x

输出:首行 `status=<n> len=<n> ct=<type> sha1=<8> redirect=<loc>` 桶摘要
(多次调用可对比),随后是提取结果或正文(截断到 --max-len)。
连接失败:stderr 报错,exit 1。
"""
from __future__ import annotations

import argparse
import hashlib
import html as html_mod
import json
import re
import sys

try:
    import requests
except ImportError:  # pragma: no cover
    print("probe.py needs `requests` (pip install requests)", file=sys.stderr)
    sys.exit(2)

TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"[ \t]+")


def strip_tags(text: str) -> str:
    text = html_mod.unescape(text)
    text = TAG_RE.sub(" ", text)
    return WS_RE.sub(" ", text).strip()


def load_cookie_jar(session: requests.Session, path: str) -> None:
    """读 curl -c 生成的 Netscape 格式 jar(与 curl 互通)。"""
    import http.cookiejar
    jar = http.cookiejar.MozillaCookieJar(path)
    jar.load(ignore_discard=True, ignore_expires=True)
    session.cookies.update(jar)


def save_cookie_jar(session: requests.Session, path: str) -> None:
    import http.cookiejar
    jar = http.cookiejar.MozillaCookieJar(path)
    for c in session.cookies:
        jar.set_cookie(c)
    jar.save(ignore_discard=True, ignore_expires=True)


def build_request(args):
    method = args.method.upper()
    headers = {}
    for h in args.header or []:
        if ":" not in h:
            sys.exit(f"bad -H (want 'K: V'): {h!r}")
        k, v = h.split(":", 1)
        headers[k.strip()] = v.strip()
    cookies = {}
    for c in args.cookie or []:
        if "=" not in c:
            sys.exit(f"bad --cookie (want 'k=v'): {c!r}")
        k, v = c.split("=", 1)
        cookies[k.strip()] = v.strip()

    url = args.url
    data = None
    json_body = None
    files = None

    if args.ssrf_param:
        # SSRF 外壳模式:把 --ssrf-target 塞进 POST 参数,其余照常
        method = "POST"
        data = {args.ssrf_param: args.ssrf_target}
        for kv in args.data or []:
            if "=" in kv:
                k, v = kv.split("=", 1)
                data[k] = v
    elif args.json is not None:
        json_body = json.loads(args.json)
    elif args.form:
        data = {}
        files = {}
        for kv in args.form:
            if "=" not in kv:
                sys.exit(f"bad -F (want k=v or k=@file): {kv!r}")
            k, v = kv.split("=", 1)
            if v.startswith("@"):
                files[k] = open(v[1:], "rb")
            else:
                data[k] = v
    elif args.data:
        data = {}
        for kv in args.data:
            if "=" not in kv:
                sys.exit(f"bad -d (want k=v): {kv!r}")
            k, v = kv.split("=", 1)
            data[k] = v
    return method, url, headers, cookies, data, json_body, files


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="probe", description="参数化 Web 探针")
    ap.add_argument("url")
    ap.add_argument("-X", "--method", default="GET")
    ap.add_argument("-H", "--header", action="append",
                    help="请求头 'K: V',可重复")
    ap.add_argument("-d", "--data", action="append",
                    help="表单字段 k=v,可重复(自动 POST)")
    ap.add_argument("--json", help="JSON body(原文)")
    ap.add_argument("-F", "--form", action="append",
                    help="multipart 字段 k=v 或 k=@文件,可重复")
    ap.add_argument("--cookie", action="append", help="Cookie k=v,可重复")
    ap.add_argument("--load-cookies", help="读 curl 兼容 Netscape jar")
    ap.add_argument("--save-cookies", help="把响应 Set-Cookie 存成 jar")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--extract", action="append",
                    help="正则提取(打印捕获组或整match),可重复")
    ap.add_argument("--raw", action="store_true", help="不去 HTML 标签")
    ap.add_argument("--max-len", type=int, default=2000)
    ap.add_argument("-o", "--output", help="响应体存文件")
    ap.add_argument("--ssrf-param", help="SSRF 外壳参数名(如 target_url)")
    ap.add_argument("--ssrf-target", help="SSRF 外壳里的真实目标 URL")
    ap.add_argument("--ssrf-status", default=r"(\d{3})",
                    help="外壳回显里抓状态码的正则(默认 (\\d{3}))")
    ap.add_argument("--ssrf-body", default=r"<pre[^>]*>(.*?)</pre>",
                    help="外壳回显里抓响应体的正则(默认 <pre>)")
    ap.add_argument("--no-follow", action="store_true", help="不跟随重定向")
    args = ap.parse_args(argv)

    method, url, headers, cookies, data, json_body, files = build_request(args)
    sess = requests.Session()
    if args.load_cookies:
        load_cookie_jar(sess, args.load_cookies)
    try:
        resp = sess.request(method, url, headers=headers, cookies=cookies,
                            data=data, json=json_body, files=files,
                            timeout=args.timeout,
                            allow_redirects=not args.no_follow)
    except Exception as exc:
        print(f"[probe] request failed: {exc}", file=sys.stderr)
        return 1
    finally:
        for f in (files or {}).values():
            try:
                f.close()
            except Exception:
                pass

    if args.save_cookies:
        save_cookie_jar(sess, args.save_cookies)

    body = resp.text

    # SSRF 外壳:从回显 HTML 里还原内层状态码/响应体
    if args.ssrf_param:
        ms = re.search(args.ssrf_status, body)
        mb = re.search(args.ssrf_body, body, re.S)
        inner_status = ms.group(1) if ms else "?"
        inner_body = html_mod.unescape(mb.group(1)) if mb else "(no inner body)"
        print(f"inner-status={inner_status} inner-len={len(inner_body)}")
        text = inner_body.strip()
        print(text[:args.max_len])
        return 0

    sha = hashlib.sha1(body.encode("utf-8", "ignore")).hexdigest()[:8]
    print(f"status={resp.status_code} len={len(body)} "
          f"ct={resp.headers.get('Content-Type', '-')} sha1={sha} "
          f"redirect={resp.headers.get('Location', '-')}")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(body)
        print(f"[saved] {args.output}")

    if args.extract:
        text = body
        for pat in args.extract:
            for m in re.finditer(pat, text, re.S):
                print(m.group(1) if m.groups() else m.group(0))
        return 0

    text = body if args.raw else strip_tags(body)
    print(text[:args.max_len])
    return 0


if __name__ == "__main__":
    sys.exit(main())
