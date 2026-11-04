#!/usr/bin/env python3
"""credmatrix —— 凭据应用矩阵(单文件)。

定位:实战教训工具化——SSRF/泄露拿到 token 或账密后,"token 用在哪"
不能靠发散手试。本工具对「已发现路径 × 注入方式」做全组合重扫并与
**无凭据基线 diff**,任何差异(状态码/长度/新字段)都会被报出。

铁律(本工具是该铁律的执行器):**拿到任何新凭据/token,必须对全部
已知端点带凭据重扫一遍。** 实战漏点:某 API 的 /admin/info 无凭据时
返回 404,带 ?token= 才给 200+flag——"非 404"扫描永远看不见它。

注入方式(可多选,默认全开):
  param    ?<名>=<凭据> × 常见参数名(token/admin_token/api_key/key/auth/
           apikey/access_token/secret/admin/debug)
  segment  /<凭据>/<路径> 与 /<路径>/<凭据> 路径段
  header   Authorization: Bearer / X-Admin-Token / X-API-Key / X-Auth-Token
  basic    http://<user>:<凭据>@ 形式(参数 --basic-users,默认 admin,root,api,x)
  cookie   Cookie: <名>=<凭据>(token/admin_token/auth)

用法:
  # 拿到 internal token 后,对已发现的路径全组合重扫
  credmatrix.py --base http://<host>:<port> --token <token> \
      --paths /debug/config,/status,/health,/flag,/admin,/admin/info
  # 配合词表:对整个 dicc 词表带 token 重扫(发现被 404 伪装的端点)
  credmatrix.py --base http://10.0.0.2:5000 --token T --path-file words.txt
  # SSRF 外壳隧道
  credmatrix.py --base http://0xac120002:5000 --token T --paths /admin/info \
      --proxy http://web/probe --proxy-param target_url
输出:基线表 + 每个差异行 [方式/位置] path -> 差异片段。
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures as cf
import hashlib
import html as html_mod
import re
import sys

try:
    import requests
except ImportError:  # pragma: no cover
    print("credmatrix.py needs `requests`", file=sys.stderr)
    sys.exit(2)

PARAM_NAMES = ["token", "admin_token", "api_key", "key", "auth", "apikey",
               "access_token", "secret", "admin", "debug"]
HEADER_STYLES = ["bearer", "x-admin-token", "x-api-key", "x-auth-token"]
COOKIE_NAMES = ["token", "admin_token", "auth"]


def ck(args) -> dict:
    out = {}
    for c in args.cookie or []:
        if "=" in c:
            k, v = c.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def fetch(url: str, args, sess: requests.Session, headers=None, cookies=None):
    try:
        r = sess.get(url, timeout=args.timeout, allow_redirects=False,
                     headers=headers or {}, cookies={**ck(args), **(cookies or {})})
        return r.status_code, r.text
    except Exception as e:
        return None, f"(err {type(e).__name__})"


def fetch_proxy(target: str, args, sess: requests.Session):
    """SSRF 外壳:POST 转发,回显里抠内层状态码/响应体。"""
    try:
        r = sess.post(args.proxy, data={args.proxy_param: target, "timeout": "3"},
                      cookies=ck(args), timeout=args.timeout + 8)
        ms = re.search(args.proxy_status, r.text)
        mb = re.search(args.proxy_body, r.text, re.S)
        status = int(ms.group(1)) if ms else 0
        body = html_mod.unescape(mb.group(1)) if mb else r.text[:200]
        return status, body
    except Exception as e:
        return None, f"(err {type(e).__name__})"


def direct(url: str, args, sess, headers=None, cookies=None):
    if args.proxy:
        return fetch_proxy(url, args, sess)
    return fetch(url, args, sess, headers, cookies)


def sig(status: int, body: str) -> str:
    return (f"{status} {len(body)} "
            f"{hashlib.sha1(body.encode('utf-8', 'ignore')).hexdigest()[:8]}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="credmatrix",
                                 description="凭据应用矩阵")
    ap.add_argument("--base", required=True)
    ap.add_argument("--token", required=True, help="凭据/token/口令")
    ap.add_argument("--paths", help="逗号分隔路径")
    ap.add_argument("--path-file", help="路径词表文件")
    ap.add_argument("--modes", default="param,segment,header,basic,cookie",
                    help="注入方式子集,逗号分隔")
    ap.add_argument("--basic-users", default="admin,root,api,x")
    ap.add_argument("--cookie", action="append", help="登录态 Cookie k=v")
    ap.add_argument("-t", "--threads", type=int, default=8)
    ap.add_argument("--timeout", type=float, default=6)
    ap.add_argument("--snippet", type=int, default=110)
    ap.add_argument("--proxy", help="SSRF 外壳 URL")
    ap.add_argument("--proxy-param", default="url")
    ap.add_argument("--proxy-status", default=r"(\d{3})")
    ap.add_argument("--proxy-body", default=r"<pre[^>]*>(.*?)</pre>")
    args = ap.parse_args(argv)

    paths: list[str] = []
    if args.paths:
        paths += [p.strip() for p in args.paths.split(",") if p.strip()]
    if args.path_file:
        with open(args.path_file, encoding="utf-8") as f:
            paths += [ln.strip() for ln in f
                      if ln.strip() and not ln.startswith("#")]
    if not paths:
        ap.error("need --paths or --path-file")

    modes = set(args.modes.split(","))
    sess = requests.Session()
    base = args.base.rstrip("/")

    # 1) 基线
    jobs: list[tuple[str, str, dict, dict]] = []  # (label, url, headers, cookies)
    for p in paths:
        url = base + (p if p.startswith("/") else "/" + p)
        label = f"baseline {p}"
        jobs.append((label, url, {}, {}))

    # 2) 矩阵
    T = args.token
    for p in paths:
        url = base + (p if p.startswith("/") else "/" + p)
        if "param" in modes:
            for name in PARAM_NAMES:
                jobs.append((f"param {name} {p}", f"{url}{'&' if '?' in url else '?'}{name}={T}", {}, {}))
        if "segment" in modes:
            clean = p.split("?")[0]
            jobs.append((f"segment pre {p}", f"{base}/{T}{clean}", {}, {}))
            jobs.append((f"segment post {p}", f"{base}{clean}/{T}", {}, {}))
        if "header" in modes:
            hs = {
                "bearer": {"Authorization": f"Bearer {T}"},
                "x-admin-token": {"X-Admin-Token": T},
                "x-api-key": {"X-API-Key": T},
                "x-auth-token": {"X-Auth-Token": T},
            }
            for style, h in hs.items():
                jobs.append((f"header {style} {p}", url, h, {}))
        if "basic" in modes:
            for u in args.basic_users.split(","):
                cred = base64.b64encode(f"{u}:{T}".encode()).decode()
                jobs.append((f"basic {u} {p}", url,
                             {"Authorization": f"Basic {cred}"}, {}))
        if "cookie" in modes:
            for name in COOKIE_NAMES:
                jobs.append((f"cookie {name} {p}", url, {}, {name: T}))

    def work(job):
        label, url, headers, cookies = job
        st, body = direct(url, args, sess, headers, cookies)
        return label, p_of(label), st, body

    def p_of(label: str) -> str:
        # baseline <p> / param <name> <p> / segment pre <p> ...
        parts = label.split(" ")
        return parts[-1]

    baseline: dict[str, str] = {}
    diffs: list[tuple[str, str, int, str]] = []
    with cf.ThreadPoolExecutor(max_workers=args.threads) as ex:
        for label, path, st, body in ex.map(work, jobs):
            if label.startswith("baseline"):
                baseline[path] = sig(st, body)
                continue
            bs = baseline.get(path) or sig(0, "")
            if sig(st, body) != bs:
                diffs.append((label, path, st, body))

    print("== 基线(无凭据)==")
    for p in sorted(baseline):
        print(f"  {baseline[p]}  {p}")

    print(f"\n== 差异(带凭据后响应变化)==  {len(diffs)} 项")
    for label, path, st, body in diffs:
        snip = re.sub(r"\s+", " ", body or "")[:args.snippet]
        print(f"  [{label}] status={st} :: {snip}")
    if not diffs:
        print("  (无差异——该凭据在这些路径/方式下未生效)")
    print(f"\n# credmatrix: {len(jobs)} probes "
          f"({len(paths)} paths × {len(jobs) // max(len(paths), 1)} styles)",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
