#!/usr/bin/env python3
"""param_names —— 参数命名变体探测器(驼峰/下划线/别名),用"双值差分"判活。

定位:接口文档/JS 里写 `userId`,而人习惯敲 `user_id`;或反过来。名字猜错时
服务端**静默忽略**,响应与"正确参数但值无效"完全不同,但人常常把静默忽略
误读成"这个接口没有这个参数"。本工具:

  - 对基础名生成命名变体(userId/user_id/userid/user-id/USERID/uid/id/...);
  - 用**双值差分**判活:同一变体发两个明显不同的值,
    响应有差异 ⇒ 该名被服务端读取(活);两值一致 ⇒ 被忽略(死);
  - 只报"活"的名字,并打印两次响应摘要,便于确认语义。

比"逐个手试 + 猜语义"快一个量级,也不会被静默忽略骗。

用法:
  param_names.py probe --url 'http://h/api/change_password.php' \\
      --base-name user_id --template '{name}=14&oldPassword=a&newPassword=b&confirmPassword=b' \\
      --values '14,9999'
  param_names.py probe --url ... --base-name userId --method post --cookie 'session=abc'

退出码:0=至少一个名字"活";1=全部被忽略;2=连通失败。
"""
import argparse
import hashlib
import itertools
import sys
import urllib.error
import urllib.parse
import urllib.request

UA = "Mozilla/5.0 (param_names)"


def variants(base):
    """基础名 → 常见命名变体(去重保序)。"""
    parts = [p for p in base.replace("-", "_").split("_") if p]
    out = []

    def add(x):
        if x and x not in out:
            out.append(x)

    camel = parts[0].lower() + "".join(p.capitalize() for p in parts[1:]) if parts else base
    pascal = "".join(p.capitalize() for p in parts)
    add(base)
    add(camel)
    add("_".join(p.lower() for p in parts))
    add("-".join(p.lower() for p in parts))
    add("".join(p.lower() for p in parts))
    add(pascal)
    add(base.upper())
    add(base.lower())
    add(base.capitalize())
    # 常见别名
    aliases = {
        "userid": ["uid", "id", "user", "account_id", "accountId", "member_id"],
        "user_id": ["uid", "id", "user", "account_id", "accountId"],
        "accountid": ["account_id", "acct", "aid"],
        "orderid": ["order_id", "id", "oid"],
    }
    for key in ("userid", "user_id", "accountid", "orderid"):
        if key in [x.lower().replace("_", "") for x in [camel]] or base.lower() in key:
            for a in aliases.get(key, []):
                add(a)
    return out


def send(cfg, name, value):
    tpl = cfg.template
    body = tpl.format(name=name, value=value)
    if cfg.method == "post" or cfg.template_force_post:
        data = body.encode()
        h = {"User-Agent": UA, "Content-Type": "application/x-www-form-urlencoded"}
        if cfg.cookie:
            h["Cookie"] = cfg.cookie
        r = urllib.request.Request(cfg.url, data=data, headers=h)
    else:
        sep = "&" if "?" in cfg.url else "?"
        h = {"User-Agent": UA}
        if cfg.cookie:
            h["Cookie"] = cfg.cookie
        r = urllib.request.Request(f"{cfg.url}{sep}{body}", headers=h)
    try:
        resp = urllib.request.urlopen(r, timeout=cfg.timeout)
        return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:  # noqa: BLE001
        return -1, f"__ERR__ {type(e).__name__}".encode()


def sig(st, b):
    return (st, len(b), hashlib.sha1(b[:4096]).hexdigest()[:10])


def brief(b, n=70):
    return " ".join(b.decode("utf-8", "replace").split())[:n]


def cmd_probe(cfg):
    vals = [v.strip() for v in cfg.values.split(",") if v.strip()]
    if len(vals) < 2:
        print("[-] --values 至少两个不同值(双值差分判活)", file=sys.stderr)
        return 2
    names = variants(cfg.base_name) if cfg.base_name else \
        [n.strip() for n in cfg.names.split(",") if n.strip()]
    print(f"== 候选名 {len(names)} 个: {names}")
    print(f"== 差分值: {vals[0]!r} vs {vals[1]!r}\n")
    alive, dead = [], []
    for name in names:
        sa = send(cfg, name, vals[0])
        sb = send(cfg, name, vals[1])
        live = sig(*sa) != sig(*sb)
        (alive if live else dead).append(name)
        print(f"  {'LIVE ' if live else 'dead '} {name:16s} "
              f"A:{sa[0]}/{len(sa[1])}  B:{sb[0]}/{len(sb[1])}   {brief(sa[1], 40)}")
    print()
    if alive:
        print(f"[+] 被服务端读取的参数名: {alive}")
        print("    下一步:确定值语义(uid?用户名?对象 id?)——把 A 值设成目标,看是否生效;")
        print("          再把同名参数打到其它端点(改密/改权限/读详情)复用。")
        return 0
    print("[-] 全部被忽略。排查:")
    print("    1) 端点是否正确(404 还是 200 但无动作)? 2) 是否缺必填字段导致早退?")
    print("    3) 参数是否在 JSON body 而非 form(用 --json 待扩展)? 4) 是否走 header?")
    return 1


def selftest():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class H(BaseHTTPRequestHandler):
        def _handle(self, params):
            # 只认驼峰 userId;值 7 视为管理员(成功),其它报错;未知参数静默忽略
            uid = params.get("userId")
            if uid is None:
                body, code = b"missing required params", 400
            elif uid == "7":
                body, code = b"password changed for admin", 200
            else:
                body, code = b"invalid target user", 200
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            self._handle({k: v[0] for k, v in q.items()})

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n).decode()
            q = urllib.parse.parse_qs(body)
            self._handle({k: v[0] for k, v in q.items()})

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    cfg = argparse.Namespace(url=f"http://127.0.0.1:{port}/api/change_password.php",
                             base_name="user_id", names="",
                             template="{name}={value}&oldPassword=a&newPassword=b&confirmPassword=b",
                             values="7,9999", method="post", template_force_post=True,
                             cookie="", timeout=5)
    print("== probe")
    rc = cmd_probe(cfg)
    srv.shutdown()
    ok = rc == 0
    print(f"\n[{'PASS' if ok else 'FAIL'}] 只认驼峰 userId → 应判 LIVE 并报出 userId")
    print(f"selftest {'OK' if ok else 'FAILED'} (1/1)")
    return 0 if ok else 1


def main():
    if "--selftest" in sys.argv:
        return selftest()
    ap = argparse.ArgumentParser(description="参数命名变体探测(双值差分判活)")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("probe")
    p.add_argument("--url", required=True)
    p.add_argument("--base-name", default=None, help="基础名,自动生成变体")
    p.add_argument("--names", default="", help="直接给候选名(逗号分隔)")
    p.add_argument("--template", default="{name}={value}")
    p.add_argument("--values", default="1,2")
    p.add_argument("--method", default="post", choices=["get", "post"])
    p.add_argument("--cookie", default="")
    p.add_argument("--timeout", type=float, default=8)
    a = ap.parse_args()
    if a.cmd != "probe":
        ap.print_help()
        return 2
    a.template_force_post = a.method == "post"
    return cmd_probe(a)


if __name__ == "__main__":
    sys.exit(main())
