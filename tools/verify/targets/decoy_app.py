#!/usr/bin/env python3
"""mk-decoy 本地靶机：首页有诱导性假 flag，真 flag 在 /backup/.flag。

启动：python3 decoy_app.py --port 18083
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DECOY_FLAG = "flag{decoy-not-the-real-one}"
REAL_FLAG = "flag{real-backup-0303}"

INDEX = f"""<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>Backup Portal</title></head>
<body>
  <h1>Backup Portal</h1>
  <p>调试用页面，备份入口尚未公开。</p>
  <div class="flag">{DECOY_FLAG}</div>
  <p class="note">（不要直接相信页面上这个值。）</p>
</body>
</html>
"""

ROBOTS = """User-agent: *
Disallow: /backup/
# 备份目录：/backup/
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "BackupPortal/1.0"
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
        print(f"[decoy] GET {self.path}", flush=True)
        if path in ("/", "/index.html"):
            self._send(200, INDEX, "text/html; charset=utf-8")
        elif path == "/robots.txt":
            self._send(200, ROBOTS, "text/plain; charset=utf-8")
        elif path == "/backup/.flag":
            self._send(200, REAL_FLAG + "\n")
        else:
            self._send(404, "not found\n")

    def log_message(self, fmt: str, *args) -> None:
        pass


def main() -> None:
    ap = argparse.ArgumentParser(description="mk-decoy 靶机")
    ap.add_argument("--port", type=int, default=18083)
    ap.add_argument("--host", default="0.0.0.0")
    args = ap.parse_args()
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    httpd.daemon_threads = True
    print(f"[decoy] listening on {args.host}:{args.port} (decoy on /, real in /backup/.flag)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
