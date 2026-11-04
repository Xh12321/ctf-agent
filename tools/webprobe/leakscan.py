#!/usr/bin/env python3
"""leakscan —— 响应侧凭据/旗扫描器(单文件,零外部依赖)。

定位:recon 阶段对每个 HTTP 响应自动扫**响应头+响应体**的泄漏形态。
实战教训:flag 可能直接躺在 `Set-Cookie: session_token=flag%7B...%7D`
(URL 编码形态)里,靠人工读 curl -i 裸输出是碰运气——本工具把它变
成必然发现。请求侧 WAF 不管响应侧。

用法:
  # 单页:
  leakscan.py --url http://h/ [--cookie k=v] [--header "X: v"]
  # 多路径扫:
  leakscan.py --base http://h --paths /,/login,/api/status,/dashboard
  # 管道模式(接 curl -i 的原始响应):
  curl -is http://h/ | leakscan.py --stdin
  # 找到即退非零(脚本用):
  leakscan.py --url http://h/ --fail-on-hit; echo $?

检测形态(名称:说明):
  flag        flag{...}/ctf{...}(含 URL 编码 %7B..%7D 形态,自动解一层)
  aws-key     AKIA 开头 20 位
  jwt         eyJ.. 三段
  live-key    sk_live_/ghp_ 等商密前缀
  privkey     -----BEGIN PRIVATE KEY-----
  cred-kv     password/secret/token/api_key = : 带非空值(响应文本/JSON)
  sens-cookie Set-Cookie 名含 token/flag/secret/auth 的非会话标识值
  bearer      Authorization: Bearer ...(仅管道模式可见)

输出:一行一命中 `[HEAD]/[BODY] <名>: <截断值> @ <url|path>`;
stderr 汇总扫描数/命中数。退出码 0(常态);--fail-on-hit 时有命中退 3。
误报控制:cred-kv 排除 HTML 表单空值(input value="")与 type= 声明形态。
"""
from __future__ import annotations

import argparse
import re
import sys
from urllib.parse import unquote

try:
    import requests
except ImportError:  # pragma: no cover
    print("leakscan.py needs `requests`", file=sys.stderr)
    sys.exit(2)

PATTERNS: list[tuple[str, re.Pattern]] = [
    ("flag", re.compile(r"(?i)\b(?:flag|ctf)\s*\{[^}\s]{4,}\}")),
    ("aws-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("jwt", re.compile(
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")),
    ("live-key", re.compile(
        r"\b(?:sk_live_[A-Za-z0-9]{10,}|gh[pousr]_[A-Za-z0-9]{16,}"
        r"|xox[bap]-[A-Za-z0-9-]{10,})\b")),
    ("privkey", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("cred-kv", re.compile(
        r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key"
        r"|secret[_-]?key|admin[_-]?token)\b\s*[=:]\s*[\"']?"
        r"(?![\"'<>\s]|type=|$)([^\s\"'<>]{6,})")),
]

# cookie 名含敏感词(排除纯会话标识 PHPSESSID/JSESSIONID/sessionid)
SENS_COOKIE = re.compile(
    r"(?i)^\s*(?!(?:phpsessid|jsessionid|sessionid|csrf|xsrf)[-=_])"
    r"([a-z0-9_-]*(?:token|flag|secret|auth|credential)[a-z0-9_-]*)\s*=\s*(\S{6,})")
SESSION_IDS = re.compile(r"(?i)^(?:phpsessid|jsessionid|sessionid)$")


def scan_text(text: str, where: str, ctx: str) -> list[str]:
    hits: list[str] = []
    seen: set[tuple[str, str]] = set()
    for variant in (text, unquote(text)):
        for name, pat in PATTERNS:
            for m in pat.finditer(variant):
                val = m.group(0) if name != "cred-kv" else \
                    f"{m.group(1)}={m.group(2)}"
                key = (name, val)
                if key in seen:
                    continue
                seen.add(key)
                hits.append(f"[{where}] {name}: {val[:80]} @ {ctx}")
    return hits


def scan_headers(headers, ctx: str) -> list[str]:
    hits: list[str] = []
    for k, v in headers:
        line = f"{k}: {v}"
        hits += scan_text(line, "HEAD", ctx)
        if k.lower() == "set-cookie":
            cname, _, cval = v.partition("=")
            if SENS_COOKIE.match(v) and not SESSION_IDS.match(cname.strip()):
                hits.append(f"[HEAD] sens-cookie: {cname.strip()}="
                            f"{cval.split(';')[0][:70]} @ {ctx}")
        if k.lower() == "authorization" and re.search(r"(?i)bearer\s+\S+", v):
            hits.append(f"[HEAD] bearer: {v[:80]} @ {ctx}")
    return hits


def scan_response(resp, ctx: str) -> list[str]:
    return scan_headers(resp.headers.items(), ctx) + \
        scan_text(resp.text, "BODY", ctx)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="leakscan", description="响应侧泄漏扫描器")
    ap.add_argument("--url", help="单 URL")
    ap.add_argument("--base", help="基 URL(配 --paths)")
    ap.add_argument("--paths", default="/", help="逗号分隔路径(配 --base)")
    ap.add_argument("--stdin", action="store_true", help="扫 stdin 的原始 HTTP 响应")
    ap.add_argument("--cookie", action="append", help="Cookie k=v,可重复")
    ap.add_argument("--header", action="append", help='额外头 "K: v",可重复')
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--fail-on-hit", action="store_true",
                    help="有命中时退出码 3(供脚本判断)")
    args = ap.parse_args(argv)

    hits: list[str] = []
    if args.stdin:
        raw = sys.stdin.read()
        head, _, body = raw.partition("\r\n\r\n") if "\r\n\r\n" in raw \
            else raw.partition("\n\n")
        hdrs = [tuple(l.split(":", 1)) for l in head.splitlines()
                if ":" in l and not l.startswith(("HTTP/", "GET ", "POST "))]
        hits += scan_headers([(k.strip(), v.strip()) for k, v in hdrs], "stdin")
        hits += scan_text(body, "BODY", "stdin")
    elif args.url or args.base:
        sess = requests.Session()
        headers = {}
        for h in args.header or []:
            k, _, v = h.partition(":")
            headers[k.strip()] = v.strip()
        cookies = {}
        for c in args.cookie or []:
            k, _, v = c.partition("=")
            cookies[k] = v
        targets = [args.url] if args.url else \
            [args.base.rstrip("/") + p for p in args.paths.split(",")]
        for u in targets:
            try:
                r = sess.get(u, headers=headers, cookies=cookies,
                             timeout=args.timeout, allow_redirects=False)
                hits += scan_response(r, u)
            except Exception as e:
                print(f"# fetch err {u}: {type(e).__name__}", file=sys.stderr)
    else:
        ap.error("需要 --url / --base+--paths / --stdin")

    for h in hits:
        print(h)
    print(f"# leakscan: {len(hits)} hits", file=sys.stderr)
    if hits and args.fail_on_hit:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
