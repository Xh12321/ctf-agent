#!/usr/bin/env python3
"""端到端：登录 → 建项目 → 观察猎面能否起来 → 清理。

用法: smoke_project.py <base> <entry> <user> <pass> [target_url]
不给 target_url 只建项目不启动猎面（避免对外发起真实渗透）。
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

BASE = sys.argv[1]
ENTRY = sys.argv[2]
USER = sys.argv[3]
PASS = sys.argv[4]
TARGET = sys.argv[5] if len(sys.argv) > 5 else ""
P = f"/{ENTRY}" if ENTRY else ""

cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))


def call(path, method="GET", body=None):
    hdrs = {"Origin": BASE, "Referer": f"{BASE}{P}/"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{BASE}{P}{path}", data=data, headers=hdrs, method=method)
    try:
        with op.open(req, timeout=20) as r:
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


def login():
    st, pk = call("/api/auth/pubkey")
    if st != 200:
        raise SystemExit(f"pubkey {st}: {pk}")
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
        raise SystemExit(f"login {st}: {r}")
    return r


def main():
    fails = []

    def ck(name, cond, extra=""):
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        if not cond:
            fails.append(name)

    info = login()
    ck("登录成功", info.get("ok") is True, f"user={info.get('username')}")

    st, body = call("/api/projects")
    ck("项目列表可读", st == 200, f"n={len(body) if isinstance(body, list) else body}")

    payload = {
        "name": "smoke-e2e",
        "target": TARGET or "127.0.0.1",
        "track": "ctf",
        "objective": "flag",
        "ctf_category": "web",
        "mode": "strict",
    }
    st, body = call("/api/projects", "POST", payload)
    ck("创建项目", st in (200, 201), f"status={st} {str(body)[:160]}")
    pid = ""
    if isinstance(body, dict):
        pid = str(body.get("id") or (body.get("project") or {}).get("id") or "")
    ck("返回项目 id", bool(pid), pid)

    if pid:
        st, body = call(f"/api/projects/{pid}")
        ck("读项目详情", st == 200, f"status={st}")
        st, body = call(f"/api/projects/{pid}/graph")
        ck("读攻击图", st == 200, f"status={st}")

        if TARGET:
            st, body = call(f"/api/projects/{pid}/start", "POST", {})
            ck("启动猎面", st in (200, 202), f"status={st} {str(body)[:160]}")
            time.sleep(8)
            st, body = call(f"/api/projects/{pid}/runs")
            ck("查运行状态", st == 200, f"{str(body)[:120]}")

        st, body = call(f"/api/projects/{pid}", "DELETE")
        ck("删除项目(清理)", st in (200, 204), f"status={st}")

    st, body = call("/api/settings")
    ck("设置可读", st == 200, f"keys={list(body)[:6] if isinstance(body, dict) else '?'}")
    return 0 if not fails else 1


if __name__ == "__main__":
    raise SystemExit(main())