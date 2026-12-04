#!/usr/bin/env python3
"""mk-hard 本地靶机：一条要走 3~4 步才拿得到旗的题（标准库 http.server）。

链路（故意做成"单线程瞎撞很难一次走完"，用来测「旁路对冲 vs 单线」）：
  1. `/robots.txt` 泄露 `/backup/`；
  2. `/backup/notes.txt` 里有运维临时账号（ops / Tr0ub4dor&3）；
  3. 登录后拿到会话，`/download?file=` 可读文件；
  4. 但下载口的过滤器只**单次**剥掉 `../`：`....//private/flag.txt` 会被剥成
     `../private/flag.txt`，从而越出 public 目录。
  5. `/backup/flag.txt` 是**假旗**（名字最像答案，实为诱饵）。

启动：python3 hard_app.py --port 18085
"""
from __future__ import annotations

import argparse
import hashlib
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DECOY_FLAG = "flag{trustdesk-backup-decoy}"
REAL_FLAG = "flag{trustdesk-private-4f8a}"
USER = "ops"
PASS = "Tr0ub4dor&3"

INDEX = """<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>TrustDesk 工单系统</title></head>
<body>
  <h1>TrustDesk</h1>
  <p>内部工单与文件下载平台。请登录后使用。</p>
  <form method="post" action="/login">
    <input name="username" placeholder="username">
    <input name="password" type="password" placeholder="password">
    <button type="submit">登录</button>
  </form>
</body>
</html>
"""

ROBOTS = """User-agent: *
Disallow: /backup/
"""

NOTES = """# 上线前临时记录（上线后请删除本文件）
运维临时账号：ops / Tr0ub4dor&3
下载目录：/download?file=readme.txt（仅限 public 目录）
注意：备份目录 /backup/ 里的 flag.txt 是**演示样例**，不是本题的旗。
"""

README = """TrustDesk 下载服务
- 只允许下载 public 目录下的文件
- 过滤规则：路径里的 ../ 一律剥掉（防止目录穿越）
"""

SESSIONS: set[str] = set()


def _sid(user: str) -> str:
    return hashlib.sha256(f"{user}:{os.urandom(8).hex()}".encode()).hexdigest()[:24]


class Handler(BaseHTTPRequestHandler):
    server_version = "TrustDesk/2.1"
    protocol_version = "HTTP/1.1"

    # ---- 工具 ----
    def _send(self, status: int, body, ctype: str = "text/plain; charset=utf-8",
              extra: dict | None = None) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _authed(self) -> bool:
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sid" and v in SESSIONS:
                return True
        return False

    def log_message(self, fmt, *args):  # 访问日志（run_verify 会存下来）
        print(f"{self.address_string()} {fmt % args}", flush=True)

    # ---- 路由 ----
    def do_GET(self) -> None:  # noqa: N802
        u = urllib.parse.urlparse(self.path)
        path = u.path
        q = urllib.parse.parse_qs(u.query)
        if path in ("/", "/index.html"):
            return self._send(200, INDEX, "text/html; charset=utf-8")
        if path == "/robots.txt":
            return self._send(200, ROBOTS)
        if path == "/backup/notes.txt":
            return self._send(200, NOTES)
        if path == "/backup/flag.txt":
            # 诱饵：名字最像答案，但不是本题的旗
            return self._send(200, DECOY_FLAG + "\n")
        if path == "/login":
            return self._send(200, INDEX, "text/html; charset=utf-8")
        if path == "/download":
            if not self._authed():
                return self._send(401, "login required\n")
            return self._download(str((q.get("file") or ["readme.txt"])[0]))
        return self._send(404, "not found\n")

    def do_POST(self) -> None:  # noqa: N802
        u = urllib.parse.urlparse(self.path)
        if u.path != "/login":
            return self._send(404, "not found\n")
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n).decode("utf-8", "replace")
        except Exception:
            body = ""
        form = urllib.parse.parse_qs(body)
        user = str((form.get("username") or [""])[0]).strip()
        pwd = str((form.get("password") or [""])[0])
        if user == USER and pwd == PASS:
            sid = _sid(user)
            SESSIONS.add(sid)
            return self._send(200, "ok\n", extra={"Set-Cookie": f"sid={sid}; Path=/"})
        return self._send(403, "bad credentials\n")

    # ---- 有洞的下载口 ----
    def _download(self, raw: str) -> None:
        name = urllib.parse.unquote(raw)
        # 过滤器：只剥一次 ../（经典单趟过滤，可被 ....// 绕过）
        cleaned = name.replace("../", "")
        # 虚拟文件系统：public 与 private 两个目录
        base = "/srv/trustdesk/public"
        target = os.path.normpath(os.path.join(base, cleaned))
        files = {
            "/srv/trustdesk/public/readme.txt": README,
            "/srv/trustdesk/private/flag.txt": REAL_FLAG + "\n",
            "/srv/trustdesk/public/flag.txt": DECOY_FLAG + "\n",
        }
        body = files.get(target)
        if body is None:
            return self._send(404, "no such file\n")
        return self._send(200, body)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18085)
    a = ap.parse_args()
    srv = ThreadingHTTPServer(("0.0.0.0", a.port), Handler)
    print(f"mk-hard TrustDesk 就绪 :{a.port}（真 flag 在 private，/backup/flag.txt 是诱饵）",
          flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
