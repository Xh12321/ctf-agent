#!/usr/bin/env python3
"""themename —— 主题词→文件名/路径候选生成+直打探针(实战教训工具化)。

定位:目录爆破撞出 403 目录(/db/、/backup/)或"预期功能坏死"时,下一发不是
继续换请求形状,而是**把页面主题词翻译成文件名**去打这些目录。
实战翻车:某运维面板登录后控制台 200 空 body(后端 DB 挂了),目录爆破
找到 403 目录却只试了 data.db/app.db 一类通用名——没把**产品标题翻成
它的英文缩写**,盘上那个库漏掉,靠提示才补中。本工具把
「提词→译名→生成→直打」一条命令化。

流程:
  1. 提词(--url 拉页面或 --text):<title>/meta/og:/h1-h3/HTML注释/JS文件名;
     中文词经内置 zh→en 映射表翻译(进销存→erp、运维平台→ops…),
     英文词直接取(len>=3);--extra 手工补词优先级最高。
  2. 生成:词 × {词, 词db, 词_db, backup_词, 词-backup} × 扩展名
     (.db/.sqlite/.sql/.bak/.old/.zip/.tar.gz/.json/.log…)。
  3. **自动并入常备静态库名表** wordlists/db_filenames.txt(通用库名/备份名,
     主题词没覆盖的兜底),去重后一起打。
  4. --probe 时逐个 GET --dirs 每个目录下(默认 /,/db,/backup,/data,
     /download,/files,/static,/public),**非 404 即报**(status/size/type);
     也把词本身当子目录探一遍。输出可直接交给 fuzz.py 复扫。

用法:
  python3 themename.py --url http://h/ [--dirs /db,/backup] [--probe]
  python3 themename.py --text "<title>进销存管理平台</title>" --probe --base http://h
  python3 themename.py --url http://h/ --probe --extra erp,diag  # 补种子词
"""
import argparse
import re
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urljoin

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

# 中文产品词 → 英文/拼音候选(企业自研站高频词;命中即译,未命中靠 --extra)
ZH2EN = {
    "系统": ["system", "sys"], "诊断": ["diag", "diagnose"], "面板": ["panel", "console"],
    "平台": ["platform"], "管理": ["admin", "manage"], "后台": ["admin", "backend"],
    "网关": ["gateway", "gw"], "认证": ["auth"], "授权": ["authz"],
    "服务": ["service", "svc"], "服务器": ["server"], "运维": ["ops"],
    "监控": ["monitor"], "日志": ["log", "logs"], "审计": ["audit"],
    "备份": ["backup", "bak"], "数据": ["data"], "数据库": ["db", "database"],
    "配置": ["config", "conf"], "密钥": ["key", "keys"], "静态": ["static"],
    "资源": ["asset", "res"], "企业": ["ent", "corp"], "内部": ["internal"],
    "云": ["cloud"], "函数": ["func", "function"], "计算": ["compute"],
    "应用": ["app"], "中心": ["center", "hub"], "门户": ["portal"],
    "办公": ["oa", "office"], "人事": ["hr"], "考勤": ["attend"],
    "财务": ["finance", "fin"], "报销": ["expense"], "票据": ["bill", "receipt"],
    "仓库": ["warehouse", "wms"], "进销存": ["erp"], "商城": ["shop", "mall"],
    "订单": ["order"], "支付": ["pay"], "工单": ["ticket"], "客服": ["cs"],
    "邮件": ["mail"], "文档": ["doc", "docs"], "知识": ["kb", "knowledge"],
    "会议": ["meeting"], "报表": ["report"], "导出": ["export"],
    "调度": ["sched", "cron"], "任务": ["task", "job"], "消息": ["msg", "mq"],
    "队列": ["queue", "mq"], "缓存": ["cache"], "会话": ["session"],
}
# 高频整词优先(组合有惯用英文缩写时)
ZH2EN_PHRASE = {
    "系统诊断": ["sysdiag"], "诊断面板": ["sysdiag", "diagpanel"],
    "运维平台": ["opsplatform"], "知识库": ["knowledge"],
    "进销存": ["erp"], "办公自动化": ["oa"], "人力资源": ["hr"],
    "工单系统": ["ticket"], "监控平台": ["monitor"], "日志系统": ["logs"],
    "支付网关": ["paygw"], "消息队列": ["mq"], "单点登录": ["sso"],
}

DEFAULT_DIRS = ["/", "/db", "/backup", "/data", "/download", "/files",
                "/static", "/public", "/uploads", "/assets"]
DEFAULT_EXTS = [".db", ".sqlite", ".sqlite3", ".sql", ".bak", ".old",
                ".zip", ".tar.gz", ".tgz", ".json", ".xml", ".csv", ".log"]
NAME_SUFFIXES = ["", "db", "_db", "_data", "-backup", "_backup", "bak"]
NAME_PREFIXES = ["", "backup_", "app_"]


def extract_words(html: str) -> list[str]:
    """从页面文本提主题词(英文 token + 中文词翻译)。"""
    words: list[str] = []
    # 中文短语(先于单字词)
    for zh, en in ZH2EN_PHRASE.items():
        if zh in html:
            words += en
    for zh, en in ZH2EN.items():
        if zh in html:
            words += en
    # 英文 token:title/meta/og/h1-3/注释/JS 文件名
    fields = []
    fields += re.findall(r"<title>(.*?)</title>", html, re.S | re.I)
    fields += re.findall(r'<meta[^>]+(?:name|property)="(?:description|keywords|og:title|og:site_name)"[^>]+content="([^"]*)"', html, re.I)
    fields += re.findall(r"<h[1-3][^>]*>(.*?)</h[1-3]>", html, re.S | re.I)
    fields += re.findall(r"<!--(.*?)-->", html, re.S)
    fields += re.findall(r'(?:src|href)="([\w./-]+\.(?:js|css|json))"', html)
    text = " ".join(fields) + " " + re.sub(r"<[^>]+>", " ", html)
    for tok in re.findall(r"[A-Za-z][A-Za-z0-9_]{2,}", text):
        t = tok.lower()
        if t not in ("www", "http", "https", "utf", "viewport", "content", "script",
                     "style", "link", "meta", "text", "css", "javascript", "charset"):
            words.append(t)
    # camelCase/snake_case 拆词后的整词也保留原样(短名常即文件名)
    seen, out = set(), []
    for w in words:
        if w and w not in seen:
            seen.add(w)
            out.append(w)
    return out


def gen_candidates(words: list[str], exts: list[str], limit: int = 4000) -> list[str]:
    names, seen = [], set()
    for w in words:
        for pre in NAME_PREFIXES:
            for suf in NAME_SUFFIXES:
                n = pre + w + suf
                if n not in seen:
                    seen.add(n)
                    names.append(n)
    cands = []
    for n in names:
        for e in exts:
            cands.append(n + e)
        cands.append(n)  # 裸名(当子目录/无扩展文件)
        if len(cands) >= limit:
            break
    return cands


def merge_static(cands: list[str]) -> list[str]:
    """并入常备静态库名表 db_filenames.txt(主题词之外的通用落盘名兜底)。"""
    from pathlib import Path
    static_wl = Path(__file__).resolve().parents[1] / "wordlists" / "db_filenames.txt"
    seen = set(cands)
    if static_wl.exists():
        for ln in static_wl.read_text(encoding="utf-8").splitlines():
            ln = ln.strip()
            if ln and not ln.startswith("#") and ln not in seen:
                seen.add(ln)
                cands.append(ln)
    return cands


def probe(base: str, dirs: list[str], cands: list[str],
          cookie: str = "", timeout: float = 6, threads: int = 12,
          limit: int = 3000) -> list[tuple]:
    if requests is None:
        print("themename: 缺 requests,无法 --probe(先生成候选不探测)", file=sys.stderr)
        return []
    sess = requests.Session()
    if cookie:
        sess.headers["Cookie"] = cookie
    hits, lock = [], threading.Lock()
    urls = []
    for d in dirs:
        d = "/" + d.strip("/") if d.strip("/") else "/"
        d = d if d.endswith("/") else d + "/"
        for c in cands:
            urls.append(urljoin(base, d + c))
    if len(urls) > limit:
        print(f"  (请求量 {len(urls)} 超过 --probe-limit {limit},已截断;"
              f"收窄 --dirs 或 --exts 可提密度)")
        urls = urls[:limit]
    def go(u):
        try:
            r = sess.get(u, timeout=timeout, allow_redirects=False)
            if r.status_code != 404:
                with lock:
                    hits.append((u, r.status_code, len(r.content),
                                 r.headers.get("Content-Type", "")))
        except Exception:
            pass
    with ThreadPoolExecutor(threads) as ex:
        list(ex.map(go, urls))
    return sorted(hits)


class _SelfServer(BaseHTTPRequestHandler):
    def log_message(self, *a):  # noqa: D102
        pass

    def do_GET(self):
        if self.path in ("/db/erp.db", "/db/audit.db"):
            body = b"SQLite format 3\x00fake"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()


def selftest() -> int:
    html = ('<html><head><title>进销存管理平台 - 登录</title>'
            '<meta name="description" content="MyERP enterprise console">'
            '</head><body><h1>进销存管理平台</h1>'
            '<!-- /public/static/ --><script src="js/login.js"></script></body></html>')
    words = extract_words(html)
    assert "erp" in words, f"中文词未译: {words[:20]}"
    assert "myerp" in words, "英文主题词未提取"
    assert "panel" in words or "manage" in words or "admin" in words
    cands = gen_candidates(words, DEFAULT_EXTS)
    assert "erp.db" in cands and "myerp.sqlite" in cands, cands[:10]
    assert any(c.endswith(".bak") for c in cands)
    merged = merge_static(cands[:50])
    assert "audit.db" in merged and "dump.sql" in merged, "静态库名表未并入"
    srv = HTTPServer(("127.0.0.1", 0), _SelfServer)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    hits = probe(f"http://127.0.0.1:{srv.server_port}", ["/", "/db"], merged)
    urls = [h[0] for h in hits]
    assert any(u.endswith("/db/erp.db") for u in urls), f"probe 未命中: {urls[:5]}"
    assert any(u.endswith("/db/audit.db") for u in urls), \
        f"静态库名表未并入(audit.db 应命中): {urls[:5]}"
    srv.shutdown()
    print("themename selftest: PASS(提取/生成/直打全链路)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="主题词→文件名候选生成+直打探针")
    ap.add_argument("--url", default="", help="拉取页面提词")
    ap.add_argument("--text", default="", help="直接给页面文本")
    ap.add_argument("--extra", default="", help="手工补种子词,逗号分隔(优先)")
    ap.add_argument("--dirs", default=",".join(DEFAULT_DIRS), help="探测目录,逗号分隔")
    ap.add_argument("--exts", default=",".join(DEFAULT_EXTS), help="扩展名,逗号分隔")
    ap.add_argument("--probe", action="store_true", help="实际 HTTP 探测(默认只生成)")
    ap.add_argument("--base", default="", help="探测基 URL(默认取 --url)")
    ap.add_argument("--cookie", default="", help="Cookie 头")
    ap.add_argument("--out", default="", help="候选写文件(喂 fuzz.py/dirsearch)")
    ap.add_argument("--limit", type=int, default=4000)
    ap.add_argument("--probe-limit", type=int, default=3000,
                    help="probe 总请求封顶(默认 3000,防拖垮目标)")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()

    html = a.text
    if not html and a.url:
        if requests is None:
            print("themename: 缺 requests", file=sys.stderr)
            return 1
        html = requests.get(a.url, timeout=10).text
    if not html:
        print("themename: 需要 --url 或 --text", file=sys.stderr)
        return 1
    words = [w.strip() for w in a.extra.split(",") if w.strip()] + extract_words(html)
    # 去重保序
    seen, ws = set(), []
    for w in words:
        if w not in seen:
            seen.add(w)
            ws.append(w)
    exts = [e if e.startswith(".") else "." + e for e in a.exts.split(",") if e.strip()]
    cands = merge_static(gen_candidates(ws, exts, a.limit))
    print(f"== 已并入常备库名表 db_filenames.txt(候选共 {len(cands)} 个)")
    print(f"== 主题词({len(ws)}): {' '.join(ws[:40])}")
    print(f"== 候选文件名({len(cands)} 个,前 30): {' '.join(cands[:30])}")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write("\n".join(cands) + "\n")
        print(f"== 候选已写 {a.out}(可喂 fuzz.py -w / dirsearch -w)")
    if a.probe:
        base = a.base or a.url
        if not base:
            print("themename: --probe 需要 --base 或 --url", file=sys.stderr)
            return 1
        dirs = [d.strip() for d in a.dirs.split(",") if d.strip()]
        hits = probe(base, dirs, cands, cookie=a.cookie, limit=a.probe_limit)
        print(f"== 探测命中(非 404,{len(hits)} 个):")
        for u, code, ln, ct in hits:
            print(f"  {code} {ln:>8}B {ct:28s} {u}")
        if not hits:
            print("  (无命中:换 --extra 种子词/扩 --dirs/--exts 再来)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
