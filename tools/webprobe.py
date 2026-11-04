#!/usr/bin/env python3
"""webprobe.py —— 交互式 Web 探测阶梯（g-31 / g-35 的重复劳动收口）

实战痛点（本轮实测）：
  · g-31：注入载荷有时被服务端"原样回显"（没渲染），把吞包误判成"注入失败"→ 必须带渲染判据 + 重试
  · g-35：不知道 JSON 接口要哪个字段名 → 只能一个个试，靠回显内容区分"字段错"和"值错"
  · 两题都得手写"载荷电池 → 看回显 → 再升级"的循环

本工具提供四件事：
  render_ok(resp, payload)     —— 判断"到底是渲染了还是被原样回显"
  detect_ssti(client)          —— 载荷电池跨引擎识别（jinja/twig、freemarker、velocity、erb、thymeleaf…）
  discover_fields(url, ...)    —— 表单/JSON 字段名枚举，用回显差异区分"字段被接受"
  probe_routes(base, words)    —— 常见路径存活探测

CLI: python3 webprobe.py --selftest
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

# 每条：(载荷, 期望渲染结果, 归属引擎)
SSTI_BATTERY = [
    ("{{7*7}}", "49", "jinja2/twig/nunjucks"),
    ("${7*7}", "49", "freemarker/jsp-el"),
    ("#{7*7}", "49", "ruby-slim/spring-el"),
    ("#set($a=7*7)$a", "49", "apache-velocity"),
    ("<%= 7*7 %>", "49", "erb"),
    ("*{7*7}", "49", "thymeleaf"),
    ("{{7*'7'}}", "7777777", "jinja2(string-mul)"),
    ("${7*7}${7*7}", "4949", "freemarker(repeat)"),
]

DEFAULT_FIELDS = ["text", "q", "query", "input", "cmd", "name", "message", "data",
                  "command", "search", "value", "content", "body", "payload"]

DEFAULT_ROUTES = ["/", "/api", "/api/options", "/api/monitor", "/admin", "/login",
                  "/flag", "/robots.txt", "/debug", "/actuator", "/actuator/health",
                  "/static/", "/.git/config", "/console"]


# ------------------------------------------------------------------ 客户端
class Client:
    """把"发一个值、拿回响应"抽出来；自动重试，且能判定是否真的渲染"""

    def __init__(self, url, field="text", method="POST", as_json=False,
                 extra=None, timeout=20, retries=3):
        self.url, self.field, self.method = url, field, method.upper()
        self.as_json, self.extra = as_json, extra or {}
        self.timeout, self.retries = timeout, retries
        self.history = []

    def _raw(self, value):
        body = dict(self.extra)
        body[self.field] = value
        if self.method == "GET":
            url = self.url + ("&" if "?" in self.url else "?") + urllib.parse.urlencode(body)
            req = urllib.request.Request(url)
        elif self.as_json:
            req = urllib.request.Request(self.url, data=json.dumps(body).encode(),
                                         headers={"Content-Type": "application/json"},
                                         method="POST")
        else:
            req = urllib.request.Request(self.url, data=urllib.parse.urlencode(body).encode(),
                                         method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.read().decode("utf-8", "replace"), r.status
        except urllib.error.HTTPError as e:
            return e.read().decode("utf-8", "replace"), e.code
        except Exception as e:
            return f"__ERROR__ {type(e).__name__}: {e}", 0

    def send(self, value, want_render=None):
        """want_render=None 时不重试；否则仅在"未渲染"时重试"""
        last = ("", 0)
        for _ in range(self.retries):
            resp, code = self._raw(value)
            self.history.append((value, code, resp[:200]))
            last = (resp, code)
            if want_render is None or render_ok(resp, value, want_render):
                return last
        return last


def render_ok(resp: str, payload: str, expect: str | None = None) -> bool:
    """渲染判据：期望结果出现 且 载荷原文不再整段出现"""
    if expect is not None and expect in resp:
        return True
    if payload and payload in resp:
        return False
    return expect is None


# ------------------------------------------------------------------ SSTI
def detect_ssti(client: Client, verbose=False):
    hits, reflected = [], []
    errors = 0
    for payload, expect, engine in SSTI_BATTERY:
        resp, code = client.send(payload, want_render=expect)
        if resp.startswith("__ERROR__"):
            errors += 1
            if errors >= 2:                  # 连不上就别把电池跑完（省时间）
                return {"ssti": False, "engine": None, "hits": [], "reflected": [],
                        "why": f"目标不可达：{resp[:80]}"}
        if expect in resp and payload not in resp:
            hits.append({"engine": engine, "payload": payload, "expect": expect})
            if verbose:
                print(f"    HIT  {engine:22s} {payload!r} → {expect}")
        elif payload in resp:
            reflected.append(engine)
            if verbose:
                print(f"    原样回显 {engine:22s} {payload!r}（重试后仍未渲染）")
    verdict = hits[0]["engine"] if hits else None
    return {"ssti": bool(hits), "engine": verdict, "hits": hits,
            "reflected": reflected,
            "why": (f"{hits[0]['payload']!r} → {hits[0]['expect']}（{hits[0]['engine']}）"
                    if hits else "电池全部未命中：可能非模板注入，或输出被转义/不在响应中")}


# ------------------------------------------------------- 字段名 / 路由枚举
def discover_fields(url, value="1", candidates=None, method="POST",
                    as_json=False, timeout=10):
    """返回每个候选字段的回显指纹，用于区分"字段被接受"与"字段被忽略" """
    cands = candidates or DEFAULT_FIELDS
    out = {}
    for f in cands:
        c = Client(url, field=f, method=method, as_json=as_json,
                   timeout=timeout, retries=1)
        resp, code = c.send(value, want_render=None)
        fp = re.sub(r"\s+", " ", resp.strip())[:120]
        out[f] = {"status": code, "fingerprint": fp}
    # 接受判据：指纹与其他字段不同，且不是单纯的回显原值
    fps = [v["fingerprint"] for v in out.values()]
    for f, v in out.items():
        v["distinct"] = fps.count(v["fingerprint"]) == 1
    return out


def probe_routes(base, words=None, timeout=8):
    words = words or DEFAULT_ROUTES
    out = {}
    for w in words:
        url = base.rstrip("/") + w
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                out[w] = r.status
        except urllib.error.HTTPError as e:
            out[w] = e.code
        except Exception:
            out[w] = 0
    return out


# ------------------------------------------------------------------ 自测
def selftest():
    """起本地假服务端（velocity/twig/WAF 三种行为），验证判据与重试"""
    import http.server
    import threading

    state = {"seen": 0, "flake": 2}     # 前 2 次请求故意"吞包"（原样回显）

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, body, code=200):
            b = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            if self.path.startswith("/api/options"):
                self._send(json.dumps({"secret": ["s"]}))
            elif self.path.startswith("/missing"):
                self._send("no", 404)
            else:
                self._send("<h2>x</h2>")

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(n).decode()
            if self.headers.get("Content-Type", "").startswith("application/json"):
                data = json.loads(raw)
            else:
                data = {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}
            val = data.get("text") or data.get("whatever") or ""
            state["seen"] += 1
            if "kill" in val:                       # 简易 WAF
                return self._send("Blocked by policy", 403)
            if state["seen"] <= state["flake"]:     # 模拟"吞包"：原样回显
                return self._send(f"<h2>{val}</h2>")
            if val == "#set($a=7*7)$a":
                return self._send("<h2>49</h2>")    # velocity 行为
            if "@@ACCEPT@@" in val:                 # 字段名判据：只有 text 域生效
                return self._send("<h2>ACCEPTED</h2>")
            if val and "{{7*7}}" in val:
                return self._send(f"<h2>{val}</h2>")   # twig 未生效 → 原样回显
            return self._send(f"<h2>echo:{val}</h2>")

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"

    print("[selftest] Web 探测阶梯（渲染判据 + 重试 + 字段枚举 + 路由）")
    ok = True

    # 1) 渲染判据
    ok &= render_ok("<h2>49</h2>", "#set($a=7*7)$a", "49") is True
    ok &= render_ok("<h2>#set($a=7*7)$a</h2>", "#set($a=7*7)$a", "49") is False
    print("  渲染判据：命中/回显 区分正确")

    # 2) SSTI 识别 + 吞包重试
    c = Client(base + "/", field="text", retries=4)
    r = detect_ssti(c, verbose=True)
    ok &= r["ssti"] and r["engine"] == "apache-velocity"
    print(f"  引擎识别 = {r['engine']}  ssti={r['ssti']}  重试后仍命中={r['ssti']}")

    # 3) 字段枚举：只有 text 会被处理
    Client(base + "/", field="text", retries=1).send("warm")   # 消耗掉故意吞包的次数
    got = {}
    for f in ["text", "q", "nope"]:
        cc = Client(base + "/", field=f, retries=1)
        resp, _ = cc.send("@@ACCEPT@@")
        got[f] = "ACCEPTED" in resp
    ok &= got["text"] and not got["q"] and not got["nope"]
    print(f"  字段枚举 text/q/nope → {got}")

    # 4) 路由探测
    routes = probe_routes(base, ["/api/options", "/missing", "/"])
    ok &= routes["/api/options"] == 200 and routes["/missing"] == 404
    print(f"  路由探测 {routes}")

    # 5) WAF 拦截要能看出来
    resp, code = Client(base + "/", field="text", retries=1).send("kill")
    ok &= code == 403 and "Blocked" in resp
    print(f"  拦截识别 code={code} body={resp[:24]!r}")

    srv.shutdown()
    print("[selftest]", "全绿" if ok else "失败")
    return 0 if ok else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--ssti", metavar="URL")
    ap.add_argument("--field", default="text")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if a.selftest or not a.ssti:
        sys.exit(selftest())
    r = detect_ssti(Client(a.ssti, field=a.field, as_json=a.json), verbose=True)
    print(json.dumps(r, ensure_ascii=False, indent=1))
    sys.exit(0 if r["ssti"] else 1)
