"""render.py —— 用无头浏览器渲染 JS 页面（SPA / 小程序 webview / 前端加解密兜底）。

为什么需要它：curl 只拿到骨架 HTML，很多题面数据、接口参数、签名逻辑由前端 JS 生成；
用真浏览器跑一遍，拿渲染后的 DOM/网络请求，比反复猜接口快。

用法:
  python tools/render.py <url>                       # 打印渲染后的可见文本
  python tools/render.py <url> --html out.html       # 保存渲染后 HTML
  python tools/render.py <url> --shot out.png        # 截图
  python tools/render.py <url> --wait 3000           # 额外等待毫秒

优先用 Playwright（若镜像里有）；没有就走 chromium --headless --dump-dom。
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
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


def _render_playwright(url: str, wait: int, html_path: str | None, shot: str | None) -> dict | None:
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
    return {"title": title, "html": html, "text": text, "requests": reqs}


def _render_chromium(url: str, wait: int, html_path: str | None, shot: str | None) -> dict | None:
    bin_ = shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome")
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
            "text": _html_to_text(_TAG_STRIP.sub("", html)), "requests": []}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--wait", type=int, default=1500, help="渲染后额外等待毫秒")
    ap.add_argument("--html", help="保存渲染后的 HTML")
    ap.add_argument("--shot", help="保存整页截图")
    ap.add_argument("--json", action="store_true", help="输出 JSON（文本/标题/请求 URL）")
    ap.add_argument("--text-limit", type=int, default=6000)
    a = ap.parse_args()

    res = _render_playwright(a.url, a.wait, a.html, a.shot) or _render_chromium(a.url, a.wait, a.html, a.shot)
    if not res:
        print("没有可用的无头浏览器（playwright/chromium 均缺失）", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps({
            "url": a.url, "title": res["title"],
            "text": res["text"][: a.text_limit], "requests": res["requests"][:100],
        }, ensure_ascii=False))
    else:
        print(f"# {res['title']}\n{res['text'][: a.text_limit]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
