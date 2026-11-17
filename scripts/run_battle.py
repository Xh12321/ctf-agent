#!/usr/bin/env python3
"""对真实 CTF 目标跑一局：登录 → 建项目 → 起猎面 → 跟踪进度。

用法: run_battle.py <base> <entry> <user> <pass> <target> [category]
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
TARGET = sys.argv[5]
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
    print(f"[+] 登录成功: {r.get('username')}")


def main():
    login()
    payload = {
        "kind": "single",
        "name": "dasctf-live",
        "target": TARGET,
        "track": "ctf",
        "objective": "flag",
        "ctf_category": CAT,
        "mode": "strict",
        "hint": f"入口 http://{TARGET}:80",
    }
    st, proj = call("/api/projects", "POST", payload)
    if st not in (200, 201):
        raise SystemExit(f"建项目失败 {st}: {proj}")
    pid = proj.get("id")
    print(f"[+] 项目已建: {pid}  target={proj.get('target')}")

    st, r = call(f"/api/projects/{pid}/start", "POST", {})
    print(f"[+] 启动猎面: {st} {r}")

    print("\n=== 跟踪进度（每 30s，最多 10 分钟）===")
    seen = 0
    for i in range(20):
        time.sleep(30)
        st, g = call(f"/api/projects/{pid}/graph")
        st2, ev = call(f"/api/projects/{pid}/events")
        st3, pr = call(f"/api/projects/{pid}")
        nodes = (g or {}).get("stats", {}) if isinstance(g, dict) else {}
        n_ev = len(ev) if isinstance(ev, list) else 0
        status = (pr or {}).get("status") if isinstance(pr, dict) else "?"
        flags = (pr or {}).get("flags_correct") if isinstance(pr, dict) else 0
        print(f"[{(i+1)*30:4d}s] status={status} nodes={nodes.get('nodes',0)} "
              f"edges={nodes.get('edges',0)} findings={nodes.get('findings',0)} "
              f"flags={flags} events={n_ev}")
        if n_ev > seen and isinstance(ev, list):
            for e in ev[seen:][-6:]:
                t = str(e.get("type") or "")
                p = e.get("payload") or {}
                brief = (p.get("command") or p.get("tool") or p.get("text")
                         or p.get("url") or "")
                print(f"        · {t}: {str(brief)[:110]}")
            seen = n_ev
        if str(status) in ("idle", "done", "stopped") and i > 2:
            print("[+] 猎面已停止")
            break
    print(f"\n项目 id = {pid}（可在控制台查看）")


if __name__ == "__main__":
    main()