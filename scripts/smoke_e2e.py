#!/usr/bin/env python3
"""端到端冒烟：走真实的挑战-响应登录，然后验证鉴权后的核心 API。

登录协议（见 auth/routes.py）：GET /api/auth/pubkey 取 RSA 公钥 →
POST /api/auth/challenge 拿 ticket → RSA-OAEP-SHA256 加密 {"c":ticket,"p":口令}
→ POST /api/auth/login。curl 明文 POST 必然 401，这是设计。
"""
from __future__ import annotations

import base64
import json
import sys
import urllib.request
import http.cookiejar

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:2333"
ENTRY = sys.argv[2] if len(sys.argv) > 2 else ""
USER = sys.argv[3] if len(sys.argv) > 3 else "admin"
PASS = sys.argv[4] if len(sys.argv) > 4 else "admin"
P = f"/{ENTRY}" if ENTRY else ""

cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))


def call(path: str, method: str = "GET", body: dict | None = None,
         headers: dict | None = None) -> tuple[int, str]:
    url = f"{BASE}{P}{path}"
    data = None
    hdrs = {"Origin": BASE, "Referer": f"{BASE}{P}/"}
    if body is not None:
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with op.open(req, timeout=15) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def main() -> int:
    fails = []

    def ck(name, cond, extra=""):
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        if not cond:
            fails.append(name)

    st, txt = call("/api/health")
    ck("health 200", st == 200, txt[:60])

    st, txt = call("/api/auth/pubkey")
    ck("pubkey 200", st == 200)
    pk = json.loads(txt) if st == 200 else {}
    pem = pk.get("pem", "")
    ticket = pk.get("ticket") or ""
    ck("pubkey 附带 login ticket", bool(ticket))
    if not (pem and ticket):
        return 1

    try:
        import os
        import time

        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        pub = serialization.load_pem_public_key(pem.encode())
        # blob 契约（auth/crypto.py _parse_password_blob）：p 口令 / n nonce
        # / c ticket / t unix 时间戳（超出 BLOB_TTL_SEC 判 stale）。
        blob = json.dumps({
            "p": PASS, "n": os.urandom(12).hex(), "c": ticket, "t": time.time(),
        }).encode()
        cipher = pub.encrypt(blob, padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(), label=None))
        cipher_b64 = base64.b64encode(cipher).decode()
    except Exception as e:
        print(f"[SKIP] 无法构造密文: {e}")
        return 1

    st, txt = call("/api/auth/login", "POST",
                   {"username": USER, "ticket": ticket,
                    "password_cipher": cipher_b64})
    ck("login 200", st == 200, txt[:100])
    if st != 200:
        return 1

    for path in ("/api/version", "/api/projects", "/api/settings",
                 "/api/achievements", "/api/memory/lessons"):
        st, txt = call(path)
        ck(f"{path} 鉴权后可读", st == 200, f"status={st}")
    return 0 if not fails else 1


if __name__ == "__main__":
    raise SystemExit(main())