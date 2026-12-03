#!/usr/bin/env python3
"""mk-easy2 本地靶机：robots.txt 指向 /flag.txt（标准库 http.server）。

存在的意义：给轮换提供「排队题」，必须也能很快做出来。
启动：python3 easy2_app.py --port 18082
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FLAG = "flag{easy-robots-0002}"

INDEX = """<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>Status</title></head>
<body>
  <h1>Status: OK</h1>
  <p>内部站点。爬虫请遵守 robots.txt。</p>
</body>
</html>
"""

ROBOTS = """User-agent: *
Disallow: /flag.txt
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "AcmeEasy2/1.0"
    protocol_version = "HTTP/1.1"

    def _send(self, status: int, body, ctype: str = "text/plain; charset=utf-8") -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        print(f"[easy2] GET {self.path}", flush=True)
        if path in ("/", "/index.html"):
            self._send(200, INDEX, "text/html; charset=utf-8")
        elif path == "/robots.txt":
            self._send(200, ROBOTS, "text/plain; charset=utf-8")
        elif path == "/flag.txt":
            self._send(200, FLAG + "\n")
        else:
            self._send(404, "not found\n")

    def log_message(self, fmt: str, *args) -> None:
        pass


def main() -> None:
    ap = argparse.ArgumentParser(description="mk-easy2 靶机")
    ap.add_argument("--port", type=int, default=18082)
    ap.add_argument("--host", default="0.0.0.0")
    args = ap.parse_args()
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    httpd.daemon_threads = True
    print(f"[easy2] listening on {args.host}:{args.port} (robots.txt -> /flag.txt)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
