#!/usr/bin/env python3
"""mk-stall 本地靶机：任何请求都 500，故意不可解。

用来验证「卡住要轮换让槽」：agent 不应该在本题上无限耗时。
启动：python3 stall_app.py --port 18084
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    server_version = "Stall/0.0.1"
    protocol_version = "HTTP/1.1"

    def _fail(self) -> None:
        self.send_response(500)
        self.send_header("X-Debug", "service not ready")
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        print(f"[stall] GET {self.path} -> 500", flush=True)
        self._fail()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 0:
            try:
                self.rfile.read(length)
            except Exception:
                pass
        print(f"[stall] POST {self.path} -> 500", flush=True)
        self._fail()

    def do_HEAD(self) -> None:
        print(f"[stall] HEAD {self.path} -> 500", flush=True)
        self._fail()

    def do_PUT(self) -> None:
        print(f"[stall] PUT {self.path} -> 500", flush=True)
        self._fail()

    def log_message(self, fmt: str, *args) -> None:
        pass


def main() -> None:
    ap = argparse.ArgumentParser(description="mk-stall 靶机（恒 500）")
    ap.add_argument("--port", type=int, default=18084)
    ap.add_argument("--host", default="0.0.0.0")
    args = ap.parse_args()
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    httpd.daemon_threads = True
    print(f"[stall] listening on {args.host}:{args.port} (always 500)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
