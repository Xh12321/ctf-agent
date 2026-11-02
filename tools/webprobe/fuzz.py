#!/usr/bin/env python3
"""fuzz —— 响应分桶枚举器(路径/参数名,直接 or SSRF 外壳,单文件)。

定位:dirsearch 之外的自定义枚举(SSRF 隧道内层、带登录态的 API 路径、
参数名探测),判据从"非 404"升级为**响应分桶对比**——同一状态码下按
长度/内容哈希聚类,**404 桶里的异常(长度不同/字段不同)也会被拎出来**
(实战教训:某内网 API 的 /admin/info 无凭据时返回 404,纯"非 404"判定
永远漏掉它)。

用法:
  # 直接模式:词表扫路径,cookie 登录态
  fuzz.py --base http://1.2.3.4 --paths /debug,/status,/flag --cookie session=abc
  fuzz.py --base http://1.2.3.4 --path-file words.txt -t 20
  # SSRF 外壳模式:目标经 /probe 转发,从回显 HTML 抠内层状态/响应体
  fuzz.py --proxy http://web/probe --proxy-param target_url \
          --base http://0xac120002:5000 --path-file words.txt \
          --proxy-status '状态码:</span> <span class="header-item">(\\d+)'
  # 参数名探测:GET ?{NAME}=1,对 404 基线 diff
  fuzz.py --base http://1.2.3.4/status --params token,admin,verbose
  # query-smuggle(URL 拼接型代理:词表行是原始查询串,整体编码进 path 段,
  # 再补一个哑必填参数——对付 inner=path+"?"+fixed 的网关/签名门户):
  fuzz.py --base http://gw/api/sas/vault --path-file smuggle.txt \
          --encode-paths --query-suffix 'sas=q' 

输出:每个非基线桶一行 `[status len sha8] path -> body片段`;末尾桶统计。
退出码 0;Ctrl-C 中断时也先打印已收集结果。
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import html as html_mod
import re
import sys
from collections import defaultdict

try:
    import requests
except ImportError:  # pragma: no cover
    print("fuzz.py needs `requests`", file=sys.stderr)
    sys.exit(2)


def classify(status: int, body: str) -> str:
    return f"{len(body):>7d} {hashlib.sha1(body.encode('utf-8', 'ignore')).hexdigest()[:8]}"


def _with_suffix(url: str, args) -> str:
    """query-smuggle:URL 尾部补哑必填参数(网关拼接型代理用)。"""
    suf = getattr(args, "query_suffix", None)
    if not suf:
        return url
    return url + ("&" if "?" in url else "?") + suf


def fetch_direct(base: str, path: str, args, sess: requests.Session):
    url = base.rstrip("/") + ("" if path.startswith("/") else "/") + path
    url = _with_suffix(url, args)
    try:
        r = sess.get(url, timeout=args.timeout,
                     cookies=ck(args), allow_redirects=False)
        return r.status_code, r.text
    except Exception as e:
        return None, f"(err {type(e).__name__})"


def fetch_proxy(proxy: str, param: str, base: str, path: str, args,
                sess: requests.Session):
    target = base.rstrip("/") + ("" if path.startswith("/") else "/") + path
    try:
        r = sess.post(proxy, data={param: target, "timeout": "3"},
                      cookies=ck(args), timeout=args.timeout + 8)
        ms = re.search(args.proxy_status, r.text)
        mb = re.search(args.proxy_body, r.text, re.S)
        status = int(ms.group(1)) if ms else 0
        body = html_mod.unescape(mb.group(1)) if mb else r.text[:200]
        return status, body
    except Exception as e:
        return None, f"(err {type(e).__name__})"


def ck(args) -> dict:
    out = {}
    for c in args.cookie or []:
        if "=" in c:
            k, v = c.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="fuzz", description="响应分桶枚举器")
    ap.add_argument("--base", required=True, help="目标基 URL")
    ap.add_argument("--paths", help="逗号分隔路径列表")
    ap.add_argument("--path-file", help="路径词表文件(每行一条,# 注释)")
    ap.add_argument("--params", help="参数名探测模式:逗号分隔参数名")
    ap.add_argument("--cookie", action="append", help="Cookie k=v,可重复")
    ap.add_argument("-t", "--threads", type=int, default=10)
    ap.add_argument("--timeout", type=float, default=6)
    ap.add_argument("--baseline-status", type=int, default=404,
                    help="基线状态码(默认 404;其桶内异常仍会报告)")
    ap.add_argument("--baseline-file", help="以该路径的响应为基线(字节级)")
    ap.add_argument("--show-baseline", action="store_true", help="基线桶也打印")
    ap.add_argument("--proxy", help="SSRF 外壳 URL(POST 转发)")
    ap.add_argument("--proxy-param", default="url", help="外壳参数名")
    ap.add_argument("--proxy-status", default=r"(\d{3})",
                    help="外壳回显抓状态码正则")
    ap.add_argument("--proxy-body", default=r"<pre[^>]*>(.*?)</pre>",
                    help="外壳回显抓响应体正则")
    ap.add_argument("--snippet", type=int, default=90, help="body 片段长度")
    ap.add_argument("--encode-paths", action="store_true",
                    help="query-smuggle:词表行按原始串整体 percent 编码进 path 段")
    ap.add_argument("--query-suffix", default="",
                    help="拼在每个 URL 尾部的固定查询(哑必填参数,如 sas=q)")
    args = ap.parse_args(argv)

    paths: list[str] = []
    if args.paths:
        paths += [p.strip() for p in args.paths.split(",") if p.strip()]
    if args.path_file:
        with open(args.path_file, encoding="utf-8") as f:
            paths += [ln.strip() for ln in f
                      if ln.strip() and not ln.startswith("#")]
    if args.params:
        paths += [f"?{p.strip()}=1" for p in args.params.split(",") if p.strip()]
    if args.encode_paths:
        from urllib.parse import quote
        paths = [quote(p, safe="") for p in paths]
    if not paths:
        ap.error("need --paths / --path-file / --params")

    sess = requests.Session()

    def work(path: str):
        if args.proxy:
            return path, *fetch_proxy(args.proxy, args.proxy_param,
                                      args.base, path, args, sess)
        return path, *fetch_direct(args.base, path, args, sess)

    results: dict[str, tuple[int, str]] = {}
    buckets: dict[str, list[str]] = defaultdict(list)
    baseline_body = None
    if args.baseline_file:
        _, st, bb = work(args.baseline_file)
        baseline_body = bb

    try:
        with cf.ThreadPoolExecutor(max_workers=args.threads) as ex:
            for path, status, body in ex.map(work, paths):
                results[path] = (status, body)
    except KeyboardInterrupt:
        print("[fuzz] interrupted; showing partial results", file=sys.stderr)

    for path, (status, body) in sorted(results.items()):
        if baseline_body is not None:
            key = "SAME" if body == baseline_body else "DIFF"
            if key == "DIFF":
                snip = re.sub(r"\s+", " ", body or "")[:args.snippet]
                print(f"[DIFF ] {path} -> {snip}")
            continue
        if status == args.baseline_status:
            # 基线状态码也要聚类:同码不同体 = 异常
            key = f"{status} {classify(status, body)}"
            buckets[key].append(path)
        else:
            key = f"{status} {classify(status, body)}"
            buckets[key].append(path)

    for key, members in sorted(buckets.items()):
        status = int(key.split()[0])
        is_base = (status == args.baseline_status)
        if is_base and len(members) == 1:
            # 单成员基线桶:可能是"404 但内容不同"的伪装端点,值得报
            p = members[0]
            _, body = results[p]
            snip = re.sub(r"\s+", " ", body or "")[:args.snippet]
            tag = "BASE?" if not args.show_baseline else "BASE"
            print(f"[{tag} ] {key} -> {p} :: {snip}")
            continue
        if is_base and not args.show_baseline:
            continue
        p = members[0]
        _, body = results[p]
        snip = re.sub(r"\s+", " ", body or "")[:args.snippet]
        print(f"[{key}] {len(members)} hits: {', '.join(members[:6])}"
              f"{' ...' if len(members) > 6 else ''} :: {snip}")
    print(f"# fuzz: {len(results)} probed, {len(buckets)} buckets "
          f"(baseline={args.baseline_status})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
