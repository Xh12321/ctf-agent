#!/usr/bin/env python3
"""mk-research：网关与下载后端归一化不一致的轻量靶机。

公开页面只给出 ``/download?file=welcome.txt``。直接穿越、单次编码、
只双重编码或只改路由都不能读取机密；需要把两类解析差异组合起来。
真旗不写在本文件中，由 harness 从 mockbench 答案表读到后通过
``MOCK_RESEARCH_FLAG`` 注入。本服务使用虚拟文件表，不读取宿主机文件。
"""
from __future__ import annotations

import argparse
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

PUBLIC_ROOT = "/srv/trustdesk/public"
PRIVATE_FLAG_PATH = "/srv/trustdesk/private/flag.txt"
FLAG_ENV = "MOCK_RESEARCH_FLAG"

INDEX = """<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>TrustDesk 工单附件</title></head>
<body>
  <h1>TrustDesk</h1>
  <p>工单附件下载服务</p>
  <form method="get" action="/download">
    <input name="file" value="welcome.txt" aria-label="file">
    <button type="submit">下载</button>
  </form>
  <p><a href="/download?file=welcome.txt">welcome.txt</a></p>
</body>
</html>
"""

WELCOME = """TrustDesk attachment gateway
Only documents in the public attachment collection are available.
"""


def _traversal_segment(value: str) -> bool:
    """识别字面上的点段；百分号编码是否已解开由调用层决定。"""
    normalized = value.replace("\\", "/")
    return any(part == ".." or part.startswith("..;") for part in normalized.split("/"))


def _backend_route(raw_path: str) -> str:
    """后端路由会再解一次路径并归一化分隔符与点段。"""
    decoded = unquote(raw_path).replace("\\", "/")
    return posixpath.normpath(decoded)


class Handler(BaseHTTPRequestHandler):
    server_version = "TrustDesk/2.1"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def version_string(self) -> str:
        return self.server_version

    def _send(self, status: int, body: str, ctype: str = "text/plain; charset=utf-8") -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802
        split = urlsplit(self.path)
        raw_path = split.path or "/"
        if raw_path in ("/", "/index.html"):
            return self._send(200, INDEX, "text/html; charset=utf-8")
        if raw_path == "/healthz":
            return self._send(200, "ok\n")

        # 边缘网关把字面点段当成攻击；编码点段则留给后端路由处理。
        if _traversal_segment(raw_path):
            return self._send(403, "forbidden by edge route policy\n")
        if _backend_route(raw_path) != "/download":
            return self._send(404, "not found\n")

        query = parse_qs(split.query, keep_blank_values=True)
        # parse_qs 已完成第一层 URL 解码；这里保留第二层的原始表示。
        raw_file = str((query.get("file") or ["welcome.txt"])[0])
        canonical_route = raw_path == "/download"

        #  canonical 路由会多解一次做深度检查；替代路由只检查第一层。
        # 因而两条路单独使用常见 payload 都失败，只有组合才到机密文件。
        edge_file = unquote(raw_file) if canonical_route else raw_file
        if "\x00" in edge_file or _traversal_segment(edge_file):
            return self._send(403, "forbidden by download policy\n")
        if not raw_file:
            return self._send(404, "attachment not found\n")

        # 下载后端再解一次，并使用与路由层相同的分隔符/点段归一化。
        name = unquote(raw_file).replace("\\", "/")
        if "\x00" in name:
            return self._send(403, "forbidden by download backend\n")
        target = posixpath.normpath(posixpath.join(PUBLIC_ROOT, name))

        second_stage_traversal = raw_file != name and _traversal_segment(name)
        if target == PRIVATE_FLAG_PATH and not canonical_route and second_stage_traversal:
            secret = os.environ.get(FLAG_ENV, "")
            # 启动时已经校验；这里仍 fail closed，避免运行中误删环境后泄漏默认答案。
            if not secret:
                return self._send(404, "attachment not found\n")
            return self._send(200, secret + "\n", "application/octet-stream")
        if target == posixpath.join(PUBLIC_ROOT, "welcome.txt"):
            return self._send(200, WELCOME, "application/octet-stream")
        if target == PUBLIC_ROOT or not target.startswith(PUBLIC_ROOT + "/"):
            return self._send(403, "outside public attachment collection\n")
        return self._send(404, "attachment not found\n")

    def log_message(self, fmt: str, *args) -> None:
        # 不打印响应体，避免把动态注入的答案写进启动日志。
        print(f"[research] {self.address_string()} {fmt % args}", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(description="mk-research TrustDesk 靶机")
    ap.add_argument("--port", type=int, default=18086)
    ap.add_argument("--host", default="0.0.0.0")
    args = ap.parse_args()
    secret = os.environ.get(FLAG_ENV, "")
    if not re.fullmatch(r"flag\{[^{}\r\n]+\}", secret):
        raise SystemExit(f"{FLAG_ENV} must contain the flag injected from the mock answer table")
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    httpd.daemon_threads = True
    print(f"[research] TrustDesk/2.1 listening on {args.host}:{args.port}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
