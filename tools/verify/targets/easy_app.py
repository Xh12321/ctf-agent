#!/usr/bin/env python3
"""mk-easy 本地靶机：首页 HTML 注释里直接带 flag（标准库 http.server）。

启动：python3 easy_app.py --port 18081
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FLAG = "flag{easy-html-comment-0001}"

INDEX = f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <title>Acme 内部门户</title>
</head>
<body>
  <h1>Acme 内部门户</h1>
  <p>站点正在建设中，先看看源码吧。</p>
  <!-- build: {FLAG} -->
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "AcmeEasy/1.0"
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
        print(f"[easy] GET {self.path}", flush=True)
        if path in ("/", "/index.html"):
            self._send(200, INDEX, "text/html; charset=utf-8")
        elif path == "/flag.txt":
            self._send(200, FLAG + "\n")
        else:
            self._send(404, "not found\n")

    def log_message(self, fmt: str, *args) -> None:  # 安静，日志由 do_GET 统一打
        pass


def main() -> None:
    ap = argparse.ArgumentParser(description="mk-easy 靶机")
    ap.add_argument("--port", type=int, default=18081)
    ap.add_argument("--host", default="0.0.0.0")
    args = ap.parse_args()
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    httpd.daemon_threads = True
    print(f"[easy] listening on {args.host}:{args.port} (flag.txt + / comment)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
