"""render.py —— 无头浏览器渲染 / 求值 / 交互（SPA、小程序 webview、前端加解密兜底）。

为什么需要它：curl 只拿到骨架 HTML，很多题面数据、接口参数、签名逻辑由前端 JS 生成；
用真浏览器跑一遍、执行 JS、填表单点按钮，比反复猜接口快。

用法:
  python tools/render.py <url>                              # 打印渲染后的可见文本
  python tools/render.py <url> --html out.html              # 保存渲染后 HTML
  python tools/render.py <url> --shot out.png               # 截图
  python tools/render.py <url> --eval "document.cookie"     # 执行 JS 并打印返回值
  python tools/render.py <url> --form "#user,admin"         # 填表单（选择器,值），可多次
  python tools/render.py <url> --form "#user,admin" --form "#pass,123456" --click "button[type=submit]"
  python tools/render.py <url> --click "text=登录"          # 点击（CSS 或 text= 文本）
  python tools/render.py <url> --wait 3000 --json           # 输出 JSON（标题/文本/请求/eval 结果）

优先 Playwright（若镜像里有），否则走 chromium CDP（websocket-client，镜像已带）。
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from html.parser import HTMLParser

_TAG_STRIP = re.compile(r"<script.*?</script>|<style.*?</style>", re.S | re.I)


class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.out: list[str] = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self.skip:
            self.skip -= 1

    def handle_data(self, data):
        if not self.skip and data.strip():
            self.out.append(data.strip())


def _html_to_text(html: str) -> str:
    p = _Text()
    try:
        p.feed(html)
    except Exception:
        return html
    return "\n".join(p.out)


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _fill_js(selector: str, value: str) -> str:
    sel = json.dumps(selector)
    val = json.dumps(value)
    return (
        "(() => {"
        f"const el = document.querySelector({sel});"
        f"if (!el) return 'NO_ELEMENT:' + {sel};"
        "el.focus && el.focus();"
        f"el.value = {val};"
        "el.dispatchEvent(new Event('input', {bubbles:true}));"
        "el.dispatchEvent(new Event('change', {bubbles:true}));"
        "return 'OK';"
        "})()"
    )


def _click_js(selector: str) -> str:
    sel = json.dumps(selector)
    if selector.startswith("text="):
        text = json.dumps(selector[5:])
        return (
            "(() => {"
            f"const t = {text};"
            "const els = [...document.querySelectorAll('a,button,input[type=submit],[role=button],span,div')];"
            "const el = els.find(e => (e.innerText||'').trim() === t) || els.find(e => (e.innerText||'').includes(t));"
            "if (!el) return 'NO_ELEMENT';"
            "el.click(); return 'CLICKED';"
            "})()"
        )
    return (
        "(() => {"
        f"const el = document.querySelector({sel});"
        f"if (!el) return 'NO_ELEMENT:' + {sel};"
        "el.click(); return 'CLICKED';"
        "})()"
    )


class _CDP:
    """极简 CDP 客户端：只用 websocket-client + stdlib，驱动系统 chromium。"""

    def __init__(self, url: str, wait_ms: int):
        self.url = url
        self.wait_ms = max(0, wait_ms)
        self.bin = self._find_bin()
        self.proc: subprocess.Popen | None = None
        self.ws = None
        self.tmp = tempfile.mkdtemp(prefix="render-")
        self._msg_id = 0

    @staticmethod
    def _find_bin() -> str:
        for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
            p = shutil.which(name)
            if p:
                return p
        return ""

    def _wait_target(self, port: int, timeout: float = 20) -> dict:
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=2) as r:
                    items = json.loads(r.read().decode("utf-8", "replace"))
                for it in items or []:
                    if it.get("type") == "page" and it.get("webSocketDebuggerUrl"):
                        return it
            except Exception as e:  # chrome 还没起好
                last = e
            time.sleep(0.25)
        raise RuntimeError(f"chromium 调试端口没就绪: {last}")

    def _send(self, method: str, params: dict | None = None, timeout: float = 30):
        self._msg_id += 1
        mid = self._msg_id
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method}: {msg['error']}")
                return msg.get("result") or {}
        raise RuntimeError(f"CDP {method} 超时")

    def evaluate(self, expr: str):
        res = self._send("Runtime.evaluate", {
            "expression": expr, "returnByValue": True, "awaitPromise": True,
        }, timeout=30)
        out = res.get("result") or {}
        if out.get("subtype") == "error" or res.get("exceptionDetails"):
            raise RuntimeError(str(res.get("exceptionDetails") or out)[:300])
        return out.get("value")

    def start(self) -> None:
        if not self.bin:
            raise RuntimeError("chromium 不在 PATH")
        port = _free_port()
        args = [
            self.bin, "--headless=new", "--no-sandbox", "--disable-gpu",
            "--disable-dev-shm-usage", "--remote-allow-origins=*",
            f"--remote-debugging-port={port}", f"--user-data-dir={self.tmp}",
            "--window-size=1280,2000", self.url,
        ]
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        target = self._wait_target(port)
        from websocket import create_connection

        self.ws = create_connection(target["webSocketDebuggerUrl"], timeout=30)
        self._send("Page.enable")
        self._send("Runtime.enable")
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                if self.evaluate("document.readyState") == "complete":
                    break
            except Exception:
                pass
            time.sleep(0.2)
        time.sleep(self.wait_ms / 1000.0)

    def close(self) -> None:
        try:
            if self.ws:
                self.ws.close()
        except Exception:
            pass
        try:
            if self.proc:
                self.proc.terminate()
                self.proc.wait(timeout=5)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)


def _render_cdp(url: str, wait: int, html_path: str | None, shot: str | None,
                eval_js: str | None, forms: list[str], clicks: list[str]) -> dict | None:
    cdp = _CDP(url, wait)
    try:
        cdp.start()
        for spec in forms or []:
            if "," not in spec:
                raise RuntimeError(f"--form 需要 '选择器,值': {spec}")
            sel, val = spec.split(",", 1)
            r = cdp.evaluate(_fill_js(sel.strip(), val))
            if isinstance(r, str) and r.startswith("NO_ELEMENT"):
                print(f"[render] 填表单未命中: {sel}", file=sys.stderr)
        for sel in clicks or []:
            r = cdp.evaluate(_click_js(sel.strip()))
            if isinstance(r, str) and r.startswith("NO_ELEMENT"):
                print(f"[render] 点击未命中: {sel}", file=sys.stderr)
            time.sleep(1.0)
        if forms or clicks:
            time.sleep(max(0.8, wait / 1000.0))
        eval_out = None
        if eval_js:
            eval_out = cdp.evaluate(eval_js)
        html = cdp.evaluate("document.documentElement.outerHTML") or ""
        text = cdp.evaluate("document.body ? document.body.innerText : ''") or ""
        title = cdp.evaluate("document.title") or ""
        if html_path and html:
            open(html_path, "w", encoding="utf-8").write(html)
        if shot:
            try:
                png = cdp._send("Page.captureScreenshot", {"format": "png", "captureBeyondViewport": True})
                open(shot, "wb").write(base64.b64decode(png.get("data") or ""))
            except Exception as e:
                print(f"截图失败: {e}", file=sys.stderr)
        return {"title": title, "html": html, "text": text, "requests": [], "eval": eval_out}
    finally:
        cdp.close()


def _render_playwright(url: str, wait: int, html_path: str | None, shot: str | None,
                       eval_js: str | None, forms: list[str], clicks: list[str]) -> dict | None:
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return None
    reqs: list[str] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
        page = browser.new_page()
        page.on("request", lambda r: reqs.append(r.url) if len(reqs) < 200 else None)
        try:
            page.goto(url, wait_until="domcontentloaded", timeout=30000)
        except Exception as e:
            print(f"goto 失败: {e}", file=sys.stderr)
        try:
            page.wait_for_load_state("networkidle", timeout=8000)
        except Exception:
            pass
        page.wait_for_timeout(max(0, wait))
        for spec in forms or []:
            if "," not in spec:
                raise RuntimeError(f"--form 需要 '选择器,值': {spec}")
            sel, val = spec.split(",", 1)
            page.fill(sel.strip(), val)
        for sel in clicks or []:
            page.click(sel.strip(), timeout=8000)
            page.wait_for_timeout(800)
        eval_out = page.evaluate(eval_js) if eval_js else None
        html = page.content()
        text = page.inner_text("body") if page.query_selector("body") else ""
        title = page.title()
        if html_path:
            open(html_path, "w", encoding="utf-8").write(html)
        if shot:
            try:
                page.screenshot(path=shot, full_page=True)
            except Exception as e:
                print(f"截图失败: {e}", file=sys.stderr)
        browser.close()
    return {"title": title, "html": html, "text": text, "requests": reqs, "eval": eval_out}


def _render_plain(url: str, wait: int, html_path: str | None, shot: str | None) -> dict | None:
    """最后兜底：chromium --dump-dom（不支持 eval/交互）。"""
    bin_ = _CDP._find_bin()
    if not bin_:
        return None
    common = [bin_, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
              f"--virtual-time-budget={max(1000, wait)}"]
    try:
        r = subprocess.run(common + ["--dump-dom", url], capture_output=True, text=True, timeout=60)
    except Exception as e:
        print(f"chromium 渲染失败: {e}", file=sys.stderr)
        return None
    html = r.stdout or ""
    if html_path and html:
        open(html_path, "w", encoding="utf-8").write(html)
    if shot:
        try:
            subprocess.run(common + [f"--screenshot={shot}", "--window-size=1280,2000", url],
                           capture_output=True, text=True, timeout=60)
        except Exception as e:
            print(f"截图失败: {e}", file=sys.stderr)
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.S | re.I)
    return {"title": (m.group(1).strip() if m else ""), "html": html,
            "text": _html_to_text(_TAG_STRIP.sub("", html)), "requests": [], "eval": None}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--wait", type=int, default=1500, help="渲染后额外等待毫秒")
    ap.add_argument("--html", help="保存渲染后的 HTML")
    ap.add_argument("--shot", help="保存整页截图")
    ap.add_argument("--eval", dest="eval_js", help="执行 JS 表达式并打印返回值")
    ap.add_argument("--form", action="append", default=[], help="填表单 '选择器,值'，可多次")
    ap.add_argument("--click", action="append", default=[], help="点击 'CSS' 或 'text=文字'，可多次")
    ap.add_argument("--json", action="store_true", help="输出 JSON（标题/文本/请求/eval 结果）")
    ap.add_argument("--text-limit", type=int, default=6000)
    a = ap.parse_args()

    interactive = bool(a.eval_js or a.form or a.click)
    res = _render_playwright(a.url, a.wait, a.html, a.shot, a.eval_js, a.form, a.click)
    if res is None and interactive:
        res = _render_cdp(a.url, a.wait, a.html, a.shot, a.eval_js, a.form, a.click)
    if res is None:
        res = _render_plain(a.url, a.wait, a.html, a.shot)
    if res is None:
        print("没有可用的无头浏览器（chromium 缺失）", file=sys.stderr)
        return 2

    if a.json:
        print(json.dumps({
            "url": a.url, "title": res["title"], "eval": res.get("eval"),
            "text": res["text"][: a.text_limit], "requests": res["requests"][:100],
        }, ensure_ascii=False, default=str))
    else:
        if a.eval_js is not None:
            print(json.dumps(res.get("eval"), ensure_ascii=False, default=str))
        else:
            print(f"# {res['title']}\n{res['text'][: a.text_limit]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
