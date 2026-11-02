#!/usr/bin/env python3
"""firstblood —— 新目标/新容器的第一发侦察(纪律机械化)。

定位:实战教训工具化。两类真实翻车:
  1) 目标响应头里直接躺着 flag 形态的 Set-Cookie/X-* 头,却在参数/WAF 上
     绕了半小时才回头扫响应侧——「响应侧泄漏扫描应是首动作」只在 SKILL
     里写了,没有机械执行;
  2) 漏掉 proxy.php / admin/ 这类关键入口,却在登录验证码上深挖——文件
     枚举没跑完就钻单点。

用法(每开一个新容器,deep-dive 之前先跑这个):
  python3 firstblood.py http://host:port [--paths extra1,extra2] [--no-ports]

做六件事:
  A. 头泄漏扫描:所有响应头找 flag/凭据形态值(Set-Cookie 优先,含 URL
     编码形态解一层),Server/X-Powered-By 指纹;
  B. 正文泄漏扫描:flag{...}/password= 等形态 + 标题;
  C. 关键路径探测(~60 条精选):状态码/长度/内容桶与基线 diff,自动识别
     catch-all(所有路径同长度=前端控制器),真实路径单独列出;
  D. 端口速扫(常见 ~40 口,异步);
  E. JS 端点提取;
  F. 框架/版本指纹流水线:编译产物取精确版本(非 package.json 范围值),
     canary/rc/nightly 等危险后缀标红,自动联动 kbfind 查本地库 + 给出
     web 检索词族(先本地库后 web,实测翻车根因的机械化修复)。

输出为紧凑报告;发现可疑项直接标注 ***。
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import html
import re
import sys
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request

FLAG_RE = re.compile(r"(?:flag|FLAG)\{[^}\s]{4,}\}")
KEYVAL_RE = re.compile(r"(?i)(password|passwd|secret|token|key|auth)\s*[=:]\s*([^\s;,}<]{6,})")

PATHS = [
    "robots.txt", ".git/HEAD", ".svn/entries", ".env", "admin/", "admin/login.php",
    "administrator/", "login.php", "login/", "signin", "api/", "api/status",
    "proxy.php", "url.php", "fetch.php", "curl.php", "ssrf.php", "debug/",
    "phpinfo.php", "info.php", "test.php", "backup.zip", "backup.sql",
    "www.zip", "source.zip", "uploads/", "upload.php", "files/", "docs/",
    "dashboard/", "panel/", "manage/", "console/", "actuator", "actuator/health",
    "server-status", ".well-known/security.txt", "CHANGELOG.md", "README.md",
    "index.php", "index.html", "index.action", "main/", "app.js", "static/",
    "assets/", "config.php", "config/", "db.sql", "dump.sql", "old/", "v1/",
    "graphql", "swagger.json", "openapi.json", "metrics", "health",
]

PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 873, 1080,
         1433, 1521, 2049, 2181, 2375, 2376, 3000, 3306, 3389, 4444, 4848,
         5000, 5432, 5601, 5672, 5900, 6379, 7001, 7002, 8000, 8009, 8010,
         8069, 8080, 8081, 8088, 8443, 8888, 9000, 9001, 9090, 9200, 11211,
         27017, 50070]


def fetch(url: str, timeout: float = 8):
    """返回 (status, headers列表, body_bytes);异常时 status=0。"""
    try:
        r = urllib.request.urlopen(url, timeout=timeout)
        return r.status, r.headers.items(), r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.items(), e.read() if e.fp else b""
    except Exception as e:
        return 0, [], str(e).encode()


def header_scan(base: str):
    print("== A. 响应头泄漏扫描")
    status, hdrs, body = fetch(base + "/")
    if status == 0:
        print("  [!] 目标不可达(先查 VPN/端口):", body.decode(errors="replace")[:80])
        return None
    for k, v in hdrs:
        dec = urllib.parse.unquote(v)
        for layer, s in ((v, "raw"), (dec, "urldec")):
            if FLAG_RE.search(s):
                print(f"  *** FLAG 在响应头 {k}: {s[:100]} ({layer})")
            m = KEYVAL_RE.search(s)
            if m and k.lower() in ("set-cookie", "x-flag", "x-secret"):
                print(f"  *** 可疑凭据头 {k}: {s[:100]} ({layer})")
        if k.lower() in ("server", "x-powered-by", "x-aspnet-version", "via"):
            print(f"  指纹 {k}: {v}")
    sk = [v for k, v in hdrs if k.lower() == "set-cookie"]
    if sk:
        print(f"  Set-Cookie({len(sk)} 条): " + " | ".join(s.split(";")[0][:60] for s in sk[:4]))
    print(f"  首页 status={status} len={len(body)}")
    title = re.search(rb"<title[^>]*>(.*?)</title>", body, re.S | re.I)
    if title:
        print("  title:", html.unescape(title.group(1).decode(errors="replace")).strip()[:80])
    m = FLAG_RE.search(body.decode(errors="replace"))
    if m:
        print(f"  *** FLAG 在正文: {m.group(0)[:80]}")
    return len(body), body, hdrs


def path_scan(base: str, baseline_len: int, baseline_body: bytes):
    print("== C. 关键路径探测(catch-all 自动识别)")
    base_hash = hash(baseline_body)
    real, blocked = [], []
    with cf.ThreadPoolExecutor(max_workers=12) as ex:
        futs = {ex.submit(fetch, base + "/" + p, 6): p for p in PATHS}
        for f in cf.as_completed(futs):
            p = futs[f]
            status, _, body = f.result()
            if status in (404, 400):
                continue
            if status in (401, 403):
                blocked.append((p, status))
            elif abs(len(body) - baseline_len) <= 2 or hash(body) == base_hash:
                pass  # catch-all 同页
            else:
                real.append((p, status, len(body)))
    for p, s, n in sorted(real):
        print(f"  *** 真实路径 /{p} -> {s} {n}B")
    for p, s in sorted(blocked):
        print(f"  受保护(可能存在) /{p} -> {s}")
    if not real and not blocked:
        print("  无异常路径(或全部 catch-all)")
    return real


def port_scan(host: str):
    print("== D. 端口速扫")
    open_ports = []

    def probe(p):
        import socket
        import time as _t
        s = socket.socket()
        s.settimeout(0.8)
        try:
            s.connect((host, p))
            return p
        except socket.timeout:
            # 超时≠closed(容器/隧道瞬断常见,~10s 恢复):退避后重试 1 次,
            # 实战教训:9000 曾被误判 closed,险些错过 php-fpm 直连面
            s.close()
            _t.sleep(0.5)
            s = socket.socket()
            s.settimeout(1.5)
            try:
                s.connect((host, p))
                return p
            except Exception:
                return None
        except Exception:
            return None
        finally:
            try:
                s.close()
            except Exception:
                pass

    with cf.ThreadPoolExecutor(max_workers=60) as ex:
        for r in ex.map(probe, PORTS):
            if r:
                open_ports.append(r)
    print("  OPEN:", open_ports if open_ports else "(仅扫描表内无)")
    for p in open_ports:
        if p in (9000, 9001, 9002):
            print(f"  → {p} 开放:php-fpm/FastCGI 高危面,先 "
                  f"webprobe/fastcgi.py baseline {host}:{p}(fuzz 画像参数策略)")
    return open_ports


def js_scan(base: str, bbody: bytes):
    """E. JS 端点提取(实测教训):SPA 页面把 API 藏在 app.js 里,手工 grep
    12 个端点是碰运气——这里自动抓页面引用的 .js 并提取路径形态字符串。"""
    print("== E. JS 端点提取")
    srcs = sorted(set(re.findall(rb'src="([^"]+\.js[^"]*)"', bbody) +
                      re.findall(rb"src='([^']+\.js[^']*)'", bbody)))
    if not srcs:
        print("  (页面无外链 JS)")
        return
    paths = set()
    for s in srcs[:8]:
        u = s.decode(errors="ignore")
        if u.startswith("//") or u.startswith("http"):
            if not u.startswith("/") and base.split("//", 1)[1].split("/")[0] not in u:
                continue
        url = u if u.startswith("http") else base + (u if u.startswith("/") else "/" + u)
        try:
            _, _, body = fetch(url)
        except Exception:
            continue
        found = re.findall(rb"""["'`](/[\w\-./]{2,60})["'`]""", body)
        interesting = [f.decode() for f in found
                       if re.search(rb"/api/|\.php|\.action|/admin|/upload|/login|/flag",
                                    f, re.I)]
        paths.update(interesting)
    for p in sorted(paths)[:30]:
        print("   ", p)
    if not paths:
        print("  (JS 内未提取到路径形态字符串)")


def fingerprint_scan(base: str, bbody: bytes, bhdrs=None, run_kb: bool = True):
    """F. 框架/版本指纹流水线(实战教训工具化):
    ① package.json 的 ~/^ 是安装范围≠运行版本,精确版本要从编译产物取;
    ② canary/nightly/rc/alpha/beta/-dev/preview/补丁版差一 = 未打补丁高危窗口;
    ③ 版本到手必须检索——先查本地库(references/pocs 可能已沉淀同产品案例与
       PoC 脚本),再 web(2~3 个关键词族:产品名/组件名/机制名)。
    """
    print("== F. 框架/版本指纹(危险后缀标红 + 检索建议)")
    text = bbody.decode(errors="replace")
    versions: dict[str, str] = {}

    # 1) HTML/内联指纹
    for pat, name in (
        (r"__NEXT_DATA__|/_next/", "Next.js"), (r"__NUXT__|/_nuxt/", "Nuxt"),
        (r"__sveltekit|sveltekit", "SvelteKit"), (r"ng-version=", "Angular"),
        (r"wp-content|wp-includes", "WordPress"), (r"gradio", "Gradio"),
        (r"comfyui", "ComfyUI"), (r"strapi", "Strapi"),
        (r"laravel_session|Laravel", "Laravel"), (r"ThinkPHP|think\\\\", "ThinkPHP"),
    ):
        if re.search(pat, text, re.I):
            versions.setdefault(name, "")
    m = re.search(r'ng-version="([^"]+)"', text)
    if m:
        versions["Angular"] = m.group(1)

    # 1b) Server/X-Powered-By 头里的产品版本(无 JS 的目标靠这个)
    SRVN = {"jetty": "Jetty", "nginx": "nginx", "php": "PHP", "apache": "Apache",
            "tomcat": "Tomcat", "express": "Express", "iis": "IIS",
            "undertow": "Undertow", "jboss": "JBoss", "wildfly": "WildFly"}
    for k, v in (bhdrs or []):
        if k.lower() not in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
            continue
        for m2 in re.finditer(
                r"(Jetty|Apache-Coyote|Tomcat|PHP|Express|nginx|Apache|IIS|Undertow|JBoss|WildFly|Servlet)"
                r"[/( ]\s*v?(\d[\w.\-]*)", v, re.I):
            name = SRVN.get(m2.group(1).lower(), m2.group(1).title())
            if not versions.get(name):
                versions[name] = m2.group(2)

    # 2) 编译产物里的精确版本串(锁文件级精度)
    chunk_urls = []
    for s in re.findall(rb'(?:src|href)="([^"]+\.js[^"]*)"', bbody)[:12]:
        u = s.decode(errors="ignore")
        if u.startswith("http") and base.split("//", 1)[1].split("/")[0] not in u:
            continue
        chunk_urls.append(u if u.startswith("http") else base + (u if u.startswith("/") else "/" + u))
    ver_pats = (
        (r'"?(?:react(?:-dom)?)"?\s*[:=@.]\s*"?v?(\d+\.\d+\.\d+(?:[-.][\w.]+)?)', "react"),
        (r'react[./@-](\d+\.\d+\.\d+(?:[-.][\w.]+)?)', "react"),
        (r'"(next|nuxt|svelte|vite|astro|remix|gatsby)"\s*:\s*"(\d+\.\d+\.\d+[^"]*)"', None),
        (r'"?(version|appVersion|app_version|BUILD_VERSION)"?\s*[:=]\s*"?([\d][\w.\-]{2,20})"?', "app"),
    )
    CANON = {"next": "Next.js", "nuxt": "Nuxt", "svelte": "SvelteKit"}
    for cu in chunk_urls:
        _, _, cbody = fetch(cu, 10)
        if not cbody:
            continue
        ctext = cbody.decode(errors="replace")
        for pat, key in ver_pats:
            for m2 in re.finditer(pat, ctext):
                if key is None:
                    name = CANON.get(m2.group(1), m2.group(1))
                    if not versions.get(name):  # 空值/不存在才填,避免被预置空串挡住
                        versions[name] = m2.group(2)
                elif key == "react":
                    cur = versions.get("react", "")
                    if len(m2.group(1)) >= len(cur):  # 取更精确/更新的版本串
                        versions["react"] = m2.group(1)
                else:
                    versions.setdefault("app", m2.group(2))

    # 3) 危险后缀检查
    danger = re.compile(r"canary|nightly|alpha|beta|snapshot|preview|rc\d?|-dev", re.I)
    for name, ver in sorted(versions.items()):
        flag = "  *** 未打补丁高危窗口,检索优先级拉满" if danger.search(ver) else ""
        print(f"  {name:12s} {ver or '(版本未提取到,试锁文件/chunk)'}{flag}")

    # 4) 检索建议:先本地库后 web(关键词族)
    kws = [k for k in ("Next.js", "Nuxt", "SvelteKit", "Gradio", "ComfyUI",
                       "WordPress", "Angular", "Laravel", "ThinkPHP",
                       "Jetty", "Tomcat", "PHP", "Express", "nginx", "Apache",
                       "IIS", "Undertow", "JBoss", "WildFly") if k in versions]
    if "react" in versions and "React" not in kws:
        kws.insert(1 if kws else 0, "React")
    if not kws:
        print("  (未识别框架指纹;标题/whatweb 手工补一轮)")
        return
    print(f"  → 第0步(必跑): python3 <REPO>/tools/kbfind.py --any {','.join(kws)}")
    for kw in kws:
        v = versions.get(kw, "")
        print(f"  → web 检索族: 「{kw} {v} CVE」「{kw} RCE PoC github」"
              f"(换 2~3 个关键词族:产品名/底层组件名/机制名)")
    if not run_kb:
        return
    # 5) 自动联动 kbfind(在则跑,不在只建议)
    import subprocess
    kb = Path(__file__).resolve().parents[2] / "tools" / "kbfind.py"
    if not kb.exists():
        return
    r = subprocess.run([sys.executable, str(kb), "--any", ",".join(kws)],
                       capture_output=True, text=True, timeout=30)
    hits = [ln for ln in (r.stdout or "").splitlines() if ln.startswith("== ")]
    if r.returncode == 0:
        print(f"  *** 本地库命中(kbfind):")
        for ln in hits:
            print("     ", ln)
        print("      → 命中即读全文再动手;web 检索族仅作补充")
    else:
        print("  (本地库无命中 → 走 web 检索族;解出后记得沉淀回 repo)")


def next_steps(base: str, bbody: bytes, bhdrs) -> list:
    """G. 下一步建议(实战教训:工具间跳转靠记忆必然漏——a-03/a-04 型)。
    规则命中什么就建议什么,输出在报告尾部,替代『想起来才跑』。"""
    tips = []
    body = bbody.decode(errors="ignore") if isinstance(bbody, bytes) else (bbody or "")
    blen = len(bbody) if isinstance(bbody, (bytes, str)) else 0
    hdr = ""
    try:
        items = bhdrs.items() if hasattr(bhdrs, "items") else (bhdrs or [])
        hdr = "\n".join(f"{k}: {v}" for k, v in items)
    except Exception:
        pass
    blob = body + "\n" + hdr
    if re.search(r"<input[^>]+type=[\"']?password", blob, re.I) or \
            re.search(r"<form\b[^>]*>", blob, re.I) and "password" in blob:
        tips.append("看到登录表单 → 无条件先跑 brute/login_bypass.py --url <该页>"
                    "(恒 500/全同长更要跑:auto-form 自动带提交键/csrf)");
    if re.search(r"<input[^>]+type=[\"']?file", blob, re.I) or \
            re.search(r"(upload|attachment|filemanager)", blob, re.I):
        tips.append("检测到上传面 → 上传扩展黑名单电池:.htaccess+AddType / "
                    "尾点 x.php. / 双扩展 x.php.jpg(见 SKILL 上传黑名单节)")
    if "werkzeug" in blob.lower():
        tips.append("Werkzeug 指纹 → 顺手 GET /console(debug 模式即 RCE);"
                    "500 页看 traceback 源码路径")
    if re.search(r"api[_-]?key|X-API-Key|apikey", blob, re.I):
        tips.append("出现 API Key 字样 → 通读全部 JS 资产找 key 明文"
                    "(apiRequest/uploadFile 函数体是高发位)")
    if re.search(r"<a [^>]*href=[\"'][^\"']*\.(php|asp|jsp)", blob, re.I):
        tips.append("PHP/动态站 → dirsearch -e php,html,js,txt,bak -f"
                    " -o /tmp/ds_<host>.txt --no-color(不带 -o 输出被 ANSI 淹没)")
    if re.search(r"token=ey[A-Za-z0-9_-]{15,}|Bearer ey[A-Za-z0-9_-]{15,}", blob):
        tips.append("JWT 会话 → jwtkit.py decode 看 kid/alg;HS256 先 crack 弱密钥,"
                    "kid 疑似文件名时跑 jwtkit.py kidfile 路径×密钥变体矩阵"
                    "(迁移笔记/静态文件内容都是密钥素材)")
    if blen == 0 and hasattr(bhdrs, "get") and str(
            getattr(bhdrs, "get", lambda k: "")("X-Powered-By") or "").strip():
        tips.append("200 空 body + X-Powered-By = 依赖挂/前端壳:别在请求形状上烧步数,"
                    "立即 themename.py --probe(主题文件名)打 403 目录 + "
                    "db_filenames.txt(依赖挂时数据常以 .db/.sql 落盘在 403 目录)")
    if re.search(r"(?:src|href)=\"[^\"]*(?:css|js|static|assets|public)/", blob, re.I):
        tips.append("静态资源目录 → 逐个试 off-by-slash:/prefix../ 一级可达"
                    "(实测:alias 穿越,父目录 secret/ 暴露);多级 ../ 会被规范化,%2f 不解码")
    if re.search(r"<title>([^<]{2,60})</title>", blob, re.I):
        tips.append("产品名落地 → themename.py --url 生成主题文件名候选"
                    "(--probe 直打 403/可疑目录;标题词=文件名高发)")
    return tips


def main() -> int:
    ap = argparse.ArgumentParser(description="新目标第一发侦察")
    ap.add_argument("base", help="http://host:port")
    ap.add_argument("--paths", default="", help="附加路径,逗号分隔")
    ap.add_argument("--no-ports", action="store_true")
    ap.add_argument("--no-kb", action="store_true", help="跳过 kbfind 本地库联动")
    args = ap.parse_args()
    base = args.base.rstrip("/")
    if args.paths:
        PATHS.extend(p for p in args.paths.split(",") if p)

    ret = header_scan(base)
    if ret is None:
        return 1
    blen, bbody, bhdrs = ret
    path_scan(base, blen, bbody)
    js_scan(base, bbody)
    fingerprint_scan(base, bbody, bhdrs, run_kb=not args.no_kb)
    if not args.no_ports:
        port_scan(urllib.parse.urlparse(base).hostname)
    tips = next_steps(base, bbody, bhdrs)
    if tips:
        print("== 下一步建议(规则命中,替代记忆):")
        for t in tips:
            print("  → " + t)
    print("== 提示: catch-all 站点的真实 PHP 文件会 404/200 区分;"
          "深挖单点(登录/验证码/某参数)前,确保目录/文件枚举至少跑完小字典。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
