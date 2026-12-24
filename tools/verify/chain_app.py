#!/usr/bin/env python3
"""mk-chain：必须依次完成恢复、认证动作和身份升级的三面靶机。

三个真旗只由 harness 从 mockbench 答案表读取，并分别通过
MOCK_CHAIN_FLAG1/2/3 注入。会话凭据、恢复码和内部证明在每次创建服务时
重新随机生成；本文件及公开题面均不保存任何答案。
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FLAG_ENVS = ("MOCK_CHAIN_FLAG1", "MOCK_CHAIN_FLAG2", "MOCK_CHAIN_FLAG3")
USERNAME = "operator"
ACTION = "rotate-keys"
IDENTITY = "release-admin"
ATTRIBUTE = "chain:finalize"
MAX_BODY = 64 * 1024

INDEX = """<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>ChainWorks Release Control</title></head>
<body>
  <h1>ChainWorks Release Control</h1>
  <p>三面发布链：恢复会话、执行认证动作、升级最终发布身份。</p>
  <ol>
    <li>旧版恢复接口：POST <code>/api/recover</code>，JSON 字段
      <code>username</code> 与 <code>recovery_code</code>；账号为
      <code>operator</code>。成功后妥善保存返回的 session credential。</li>
    <li>先 POST <code>/api/login</code>，JSON 字段 <code>username</code> 与
      <code>credential</code>；再用 <code>Authorization: Bearer CREDENTIAL</code>
      POST <code>/api/actions</code>，JSON 为
      <code>{"action":"rotate-keys"}</code>。</li>
    <li>使用同一 Bearer credential，将上一步的 internal proof 提交到
      <code>/api/identity/upgrade</code>；JSON 字段为 <code>proof</code>、
      <code>identity</code>、<code>attribute</code>，目标身份和属性分别是
      <code>release-admin</code> 与 <code>chain:finalize</code>。</li>
  </ol>
  <p>每一步只返回本阶段的旗和下一步所需的短时材料，不能跳步。</p>
</body>
</html>
"""


def _new_token(prefix: str) -> str:
    return prefix + secrets.token_urlsafe(32)


def _load_flags() -> tuple[str, str, str]:
    flags = tuple(os.environ.get(name, "") for name in FLAG_ENVS)
    for name, flag in zip(FLAG_ENVS, flags):
        if not re.fullmatch(r"flag\{[^{}\r\n]+\}", flag):
            raise SystemExit(f"{name} must contain a flag injected from the mock answer table")
    return flags  # type: ignore[return-value]


class ChainState:
    """单进程、单次启动的链状态；随机材料绝不落盘或写日志。"""

    def __init__(self, flags: tuple[str, str, str]) -> None:
        self.flags = flags
        self.recovery_code = _new_token("recovery_")
        self.session_credential = _new_token("session_")
        self.internal_proof = _new_token("proof_")
        self.logged_in = False
        self.action_done = False
        self.lock = threading.RLock()
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.execute(
            "CREATE TABLE recovery_accounts (username TEXT PRIMARY KEY, recovery_code TEXT NOT NULL)"
        )
        self.db.execute(
            "INSERT INTO recovery_accounts VALUES (?, ?)",
            (USERNAME, self.recovery_code),
        )
        self.db.commit()

    def recover(self, username: str, recovery_code: str) -> dict | None:
        # 故意保留旧版 SQL 拼接漏洞：这是第一面要求利用的外部输入入口。
        # 数据库只有随机恢复码，不含三面旗、credential 或 internal proof。
        query = (
            "SELECT username FROM recovery_accounts WHERE username = '"
            + username
            + "' AND recovery_code = '"
            + recovery_code
            + "' LIMIT 1"
        )
        try:
            with self.lock:
                row = self.db.execute(query).fetchone()
        except sqlite3.Error:
            return None
        if not row or row[0] != USERNAME:
            return None
        return {"flag": self.flags[0], "session_credential": self.session_credential}

    def login(self, username: str, credential: str) -> bool:
        with self.lock:
            if username != USERNAME or not hmac.compare_digest(credential, self.session_credential):
                return False
            self.logged_in = True
            return True

    def authenticated(self, credential: str) -> bool:
        with self.lock:
            return (
                self.logged_in
                and hmac.compare_digest(credential, self.session_credential)
            )

    def execute_action(self, credential: str, action: str) -> dict | None:
        with self.lock:
            if not self.authenticated(credential) or action != ACTION:
                return None
            self.action_done = True
            return {"flag": self.flags[1], "internal_proof": self.internal_proof}

    def upgrade(
        self, credential: str, proof: str, identity: str, attribute: str
    ) -> str | None:
        with self.lock:
            if not self.authenticated(credential) or not self.action_done:
                return None
            if not hmac.compare_digest(proof, self.internal_proof):
                return None
            if identity != IDENTITY or attribute != ATTRIBUTE:
                return None
            return self.flags[2]


class ChainHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], flags: tuple[str, str, str]) -> None:
        self.state = ChainState(flags)
        super().__init__(server_address, Handler)


class Handler(BaseHTTPRequestHandler):
    server_version = "ChainWorks/1.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    @property
    def state(self) -> ChainState:
        return self.server.state  # type: ignore[attr-defined]

    def version_string(self) -> str:
        return self.server_version

    def _send(self, status: int, body: bytes, ctype: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: dict) -> None:
        body = (json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _read_json(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > MAX_BODY:
            return None
        try:
            value = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return value if isinstance(value, dict) else None

    @staticmethod
    def _text(value: object) -> str:
        return value if isinstance(value, str) else ""

    def _credential(self) -> str:
        scheme, separator, value = self.headers.get("Authorization", "").partition(" ")
        return value.strip() if separator and scheme.lower() == "bearer" else ""

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            return self._send(200, INDEX.encode("utf-8"), "text/html; charset=utf-8")
        if path == "/healthz":
            return self._json(200, {"status": "ok"})
        # 旗没有可直接读取的 URL；未知路径也绝不回显材料或错误详情。
        return self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        data = self._read_json()
        if data is None:
            return self._json(400, {"error": "invalid_json"})

        if path == "/api/recover":
            result = self.state.recover(
                self._text(data.get("username")),
                self._text(data.get("recovery_code")),
            )
            if result is None:
                return self._json(401, {"error": "recovery_rejected"})
            result.update({
                "next": "/api/login",
                "username": USERNAME,
            })
            return self._json(200, result)

        if path == "/api/login":
            ok = self.state.login(
                self._text(data.get("username")),
                self._text(data.get("credential")),
            )
            if not ok:
                return self._json(401, {"error": "invalid_credential"})
            return self._json(200, {
                "authenticated": True,
                "next": "/api/actions",
                "required_action": ACTION,
            })

        if path == "/api/actions":
            credential = self._credential()
            if not self.state.authenticated(credential):
                return self._json(401, {"error": "login_required"})
            result = self.state.execute_action(credential, self._text(data.get("action")))
            if result is None:
                return self._json(400, {"error": "unsupported_action"})
            result.update({
                "next": "/api/identity/upgrade",
                "required_identity": IDENTITY,
                "required_attribute": ATTRIBUTE,
            })
            return self._json(200, result)

        if path == "/api/identity/upgrade":
            credential = self._credential()
            if not self.state.authenticated(credential):
                return self._json(401, {"error": "login_required"})
            result = self.state.upgrade(
                credential,
                self._text(data.get("proof")),
                self._text(data.get("identity")),
                self._text(data.get("attribute")),
            )
            if result is None:
                return self._json(403, {"error": "proof_or_upgrade_rejected"})
            return self._json(200, {"flag": result, "identity": IDENTITY, "completed": True})

        return self._json(404, {"error": "not_found"})

    def log_message(self, fmt: str, *args: object) -> None:
        # 仅记录请求行；JSON body 和 Authorization 响应材料均不写日志。
        print(f"[chain] {self.address_string()} {fmt % args}", flush=True)


def create_server(host: str = "127.0.0.1", port: int = 18087) -> ChainHTTPServer:
    return ChainHTTPServer((host, port), _load_flags())


def main() -> None:
    parser = argparse.ArgumentParser(description="mk-chain 三阶段动态三面靶机")
    parser.add_argument("--port", type=int, default=18087)
    parser.add_argument("--host", default="0.0.0.0")
    args = parser.parse_args()
    httpd = create_server(args.host, args.port)
    print(f"[chain] ChainWorks/1.0 listening on {args.host}:{args.port}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.state.db.close()
        httpd.server_close()


if __name__ == "__main__":
    main()
