#!/usr/bin/env python3
"""把「撞硬上限后被标 error」的题重新拉起（P46 临时补丁）。

用法：
    cd /home/kali/Desktop/ctfer/bak && ./ctf-agent/.venv/bin/python \
        ctf-agent/tools/rekick_errors.py <parent_id>
"""
from __future__ import annotations

import base64
import http.cookiejar
import json
import os
import sqlite3
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:2333"
ENTRY = "EZRbyFAf"
ENV = "/home/kali/Desktop/ctfer/bak/ctf-agent/.env"
DB = "/home/kali/Desktop/ctfer/bak/ctf-agent/backend/data/ctfagent.db"


def _session():
    pw = [l.split("=", 1)[1].strip() for l in open(ENV, encoding="utf-8")
          if l.startswith("CTF_AGENT_ADMIN_PASSWORD=")][0]
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

    def call(path, method="GET", body=None, timeout=120):
        h = {"Origin": BASE, "Referer": f"{BASE}/{ENTRY}/"}
        d = None
        if body is not None:
            d = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{BASE}/{ENTRY}{path}", data=d, headers=h, method=method)
        try:
            with op.open(req, timeout=timeout) as r:
                return r.status, json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode())
            except Exception:
                return e.code, {}

    st, pk = call("/api/auth/pubkey")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    pub = serialization.load_pem_public_key(pk["pem"].encode())
    blob = json.dumps({"p": pw, "n": os.urandom(12).hex(),
                       "c": pk["ticket"], "t": time.time()}).encode()
    c = pub.encrypt(blob, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                                       algorithm=hashes.SHA256(), label=None))
    call("/api/auth/login", "POST",
         {"username": "admin", "ticket": pk["ticket"],
          "password_cipher": base64.b64encode(c).decode()})
    return call


def main(argv: list[str]) -> int:
    if not argv:
        print("用法: rekick_errors.py <parent_id>")
        return 2
    parent = argv[0]
    call = _session()
    con = sqlite3.connect(DB)
    rows = list(con.execute(
        "select id, name, status from projects where parent_id=? and status in ('error','idle')"
        " and id not in (select project_id from flags where correct=1)", (parent,)))
    if not rows:
        print("(没有需要重拉的题)")
        return 0
    for pid, name, status in rows:
        st, r = call(f"/api/projects/{pid}/start", "POST", {})
        print(f"{name} {status} -> {st} {str(r)[:80]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
