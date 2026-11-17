#!/usr/bin/env python3
"""一次性动作：登录 → 建项目 → 启动猎面。不跟踪，立刻返回。

用法: battle_start.py <base> <entry> <user> <pass> <target> [category]
"""
from __future__ import annotations

import base64
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE, ENTRY, USER, PASS, TARGET = sys.argv[1:6]
CAT = sys.argv[6] if len(sys.argv) > 6 else "web"
P = f"/{ENTRY}" if ENTRY else ""

cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))


def call(path, method="GET", body=None, timeout=30):
    hdrs = {"Origin": BASE, "Referer": f"{BASE}{P}/"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{BASE}{P}{path}", data=data, headers=hdrs, method=method)
    try:
        with op.open(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            try:
                return r.status, json.loads(raw)
            except Exception:
                return r.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


st, pk = call("/api/auth/pubkey")
if st != 200:
    sys.exit(f"pubkey {st}: {pk}")
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
pub = serialization.load_pem_public_key(pk["pem"].encode())
blob = json.dumps({"p": PASS, "n": os.urandom(12).hex(),
                   "c": pk["ticket"], "t": time.time()}).encode()
cipher = pub.encrypt(blob, padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(), label=None))
st, r = call("/api/auth/login", "POST", {
    "username": USER, "ticket": pk["ticket"],
    "password_cipher": base64.b64encode(cipher).decode()})
if st != 200:
    sys.exit(f"login {st}: {r}")
print(f"[+] 登录成功: {r.get('username')}")

st, proj = call("/api/projects", "POST", {
    "kind": "single", "name": "dasctf-live", "target": TARGET,
    "track": "ctf", "objective": "flag", "ctf_category": CAT,
    "mode": "strict", "hint": f"入口 http://{TARGET}:80",
})
if st not in (200, 201):
    sys.exit(f"建项目失败 {st}: {proj}")
pid = proj.get("id")
print(f"[+] 项目: {pid}")

st, r = call(f"/api/projects/{pid}/start", "POST", {})
print(f"[+] 启动: {st} {r}")
print(f"PID={pid}")