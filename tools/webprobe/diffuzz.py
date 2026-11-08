#!/usr/bin/env python3
"""diffuzz —— 通用差分 oracle 探测器(实战教训工具化)。

定位:凡是「一组 payload → 观察响应差异」的场景,禁止再手搓 curl/循环。
实战翻车:单场战役里手搓了至少 6 套矩阵(上传审计标签画像、参数名 fuzz、
FastCGI record type 1..255、UNION 列数×位置 64 组、HTTP 头映射、登录真值表),
每套都要现写解析/分类/打印,轮次浪费且聚类结论靠肉眼。

模式:
  HTTP:--url 带 {P} 占位(或 --data/--header 内带 {P}),payload 来自
       --payloads a;b;c 或 -w 词表;记录 状态码/长度/时延桶/关键词命中/连接错误,
       按签名聚类,输出与基线(第一个 payload 或 --baseline)的差异簇。
  TCP :--tcp host:port,payload 为原始字节(--encoding plain|hex|b64);
       分类:RST / 0B干净关闭 / 响应NB+首字节签名 / 超时。
       **0B 干净关闭单独标黄**:可能是请求成功而响应被链路设备吃掉,
       换 --split/--delay 分段重试再下结论(实测教训,勿直接判死)。

用法:
  python3 diffuzz.py --url 'http://h/index.php' --data 'username={P}&password=x&submit=登录' \
      --payloads "admin@x.com;admin@x.com' -- -;' OR 1=1 -- -" --keywords 'role=admin'
  python3 diffuzz.py --tcp 10.0.0.1:9000 --encoding hex \
      --payloads '0101000100080000000100000000000000;0101000100080000000100000000000001040001...' -w fcgi_payloads.txt
"""
import argparse
import base64
import binascii
import re
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None


def _time_bucket(t: float) -> str:
    if t < 0.3:
        return "t<0.3s"
    if t < 1.0:
        return "t<1s"
    if t < 3.0:
        return "t<3s"
    return "t>=3s"


def http_class(base_cfg: dict, payload: str, keywords: list[str]) -> dict:
    """发一个 HTTP 请求(替换 {PAYLOAD} 占位),返回分类签名。"""
    t0 = time.time()
    try:
        url = base_cfg["url"].replace("{PAYLOAD}", payload)
        data = (base_cfg.get("data") or "").replace("{PAYLOAD}", payload) or None
        headers = {k: v.replace("{PAYLOAD}", payload)
                   for k, v in (base_cfg.get("headers") or {}).items()}
        # 教训:data 是字符串时 requests 不会补 Content-Type,服务端取不到表单
        # 字段 → 全部 500/空响应,看起来"这个点没有注入",实际是请求发得不合法。
        if isinstance(data, str) and not any(
                k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        r = requests.request(base_cfg["method"], url, timeout=base_cfg["timeout"],
                             data=data, headers=headers,
                             allow_redirects=False, verify=False)
        el = time.time() - t0
        body = r.text[:4000]
        hits = [k for k in keywords if re.search(k, body, re.I)]
        return {"err": "", "status": r.status_code, "len": len(r.content),
                "t": _time_bucket(el), "kw": ",".join(hits) or "-",
                "ct": (r.headers.get("Content-Type") or "").split(";")[0]}
    except Exception as e:
        return {"err": type(e).__name__, "status": -1, "len": -1,
                "t": _time_bucket(time.time() - t0), "kw": "-", "ct": "-"}


def tcp_class(host: str, port: int, payload: bytes, timeout: float,
              split: int = 0, delay: float = 0.0) -> dict:
    """发原始 TCP payload,返回分类签名。"""
    t0 = time.time()
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        if split and delay:
            for i in range(0, len(payload), split):
                s.sendall(payload[i:i + split])
                time.sleep(delay)
        else:
            s.sendall(payload)
        data = b""
        try:
            while True:
                x = s.recv(65536)
                if not x:
                    break
                data += x
                if len(data) > 262144:
                    break
        except ConnectionResetError:
            s.close()
            return {"err": "RST", "n": len(data), "t": _time_bucket(time.time() - t0),
                    "sig": data[:16].hex()}
        except socket.timeout:
            s.close()
            return {"err": "TIMEOUT", "n": len(data), "t": _time_bucket(time.time() - t0),
                    "sig": data[:16].hex()}
        s.close()
        return {"err": "CLOSE0" if not data else "", "n": len(data),
                "t": _time_bucket(time.time() - t0), "sig": data[:16].hex()}
    except Exception as e:
        return {"err": type(e).__name__, "n": -1, "t": _time_bucket(time.time() - t0),
                "sig": "-"}


def sig_of(cls: dict) -> str:
    if cls.get("err") == "RST":
        return "TCP-RST"
    if cls.get("err") == "CLOSE0":
        return "TCP-0B干净关闭(响应可能被链路吃掉,--split/--delay 重试!)"
    if cls.get("err"):
        return f"ERR:{cls['err']}"
    if "status" in cls:
        return f"HTTP {cls['status']} len={cls['len']} {cls['ct']} {cls['t']} kw={cls['kw']}"
    return f"TCP n={cls['n']} sig={cls['sig']} {cls['t']}"


def run_matrix(args) -> int:
    payloads: list[str] = []
    if args.payloads:
        payloads = [p for p in args.payloads.split(args.sep) if p != ""]
    if args.wordlist:
        payloads += [ln.rstrip("\n") for ln in open(args.wordlist, encoding="utf-8")
                     if ln.strip() and not ln.startswith("#")]
    if not payloads:
        print("diffuzz: 需要 --payloads 或 -w", file=sys.stderr)
        return 1
    keywords = [k for k in (args.keywords.split(",") if args.keywords else []) if k]
    results: list[tuple[str, dict]] = []

    if args.tcp:
        host, _, port = args.tcp.partition(":")
        port = int(port or 9000)
        def enc(p: str) -> bytes:
            if args.encoding == "hex":
                return bytes.fromhex(p.replace(" ", "").replace("\n", ""))
            if args.encoding == "b64":
                return base64.b64decode(p)
            return p.encode("utf-8", "replace")
        with ThreadPoolExecutor(args.threads) as ex:
            for p, cls in zip(payloads, ex.map(
                    lambda p: tcp_class(host, port, enc(p), args.timeout,
                                        args.split, args.delay), payloads)):
                results.append((p, cls))
    else:
        if requests is None:
            print("diffuzz: 缺 requests", file=sys.stderr)
            return 1
        url = args.url.replace("{P}", "{PAYLOAD}") if "{P}" in args.url else args.url
        data = (args.data or "").replace("{P}", "{PAYLOAD}")
        headers = {}
        for h in args.header or []:
            k, _, v = h.partition(":")
            headers[k.strip()] = v.strip().replace("{P}", "{PAYLOAD}")
        cfg = {"method": args.method, "timeout": args.timeout, "url": url,
               "data": data, "headers": headers}
        if "{PAYLOAD}" not in url and "{PAYLOAD}" not in data and not any(
                "{PAYLOAD}" in v for v in headers.values()):
            print("diffuzz: --url/--data/--header 至少一处含 {P} 占位符", file=sys.stderr)
            return 1
        def go(p: str):
            return http_class(cfg, p, keywords)
        with ThreadPoolExecutor(args.threads) as ex:
            for p, cls in zip(payloads, ex.map(go, payloads)):
                results.append((p, cls))

    # 聚类
    clusters: dict[str, list[str]] = {}
    for p, cls in results:
        clusters.setdefault(sig_of(cls), []).append(p)
    # 基线用中性 control(而非 payload#0):payload#0 本身是探测,拿去当基线会让
    # "整簇 500"看起来像"与基线一致",掩盖请求构造错误。
    control = getattr(args, "control", None) or "CTRL_9x_neutral"
    try:
        c_sig = sig_of(http_class(cfg, control, keywords))
    except Exception as e:  # noqa: BLE001
        c_sig = f"__ERR__ {type(e).__name__}"
    bl = getattr(args, "baseline", None)
    if bl is not None and 0 <= bl < len(results):
        baseline_sig = sig_of(results[bl][1])
        print(f"== 基线(payload#{bl}): {baseline_sig}")
    else:
        baseline_sig = c_sig
        print(f"== 基线(control={control!r}): {baseline_sig}")
    if all(sig_of(c) == c_sig for _, c in results):
        print("  [!] 所有 payload 与中性 control 完全一致:该点大概率没进 sink。")
        print("      先确认:参数名是否正确?字符串 body 是否缺 Content-Type(本工具已自动补)?")
    print(f"== 聚类({len(clusters)} 簇 / {len(payloads)} 发):")
    for sig, ps in sorted(clusters.items(), key=lambda kv: -len(kv[1])):
        mark = "  [基线簇]" if sig == baseline_sig else "  [差异!]"
        sample = "; ".join(repr(p)[:60] for p in ps[:4])
        more = f" (+{len(ps)-4})" if len(ps) > 4 else ""
        print(f"{mark} {sig}\n        {sample}{more}")
    diffs = [ (p, sig_of(c)) for p, c in results if sig_of(c) != baseline_sig ]
    print(f"== 与基线不同({len(diffs)}/{len(payloads)}):")
    for p, s in diffs[:60]:
        print(f"  {s}  <=  {repr(p)[:80]}")
    return 0


class _SelfHTTP(BaseHTTPRequestHandler):
    def log_message(self, *a):  # noqa: D102
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode(errors="replace")
        if "username=admin" in body and "bad" not in body:
            out = b'{"role":"admin"}'
            self.send_response(200)
        else:
            out = b'{"error":"denied"}'
            self.send_response(403)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def _self_tcp_server(port_box: list[int], ready: threading.Event):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port_box.append(srv.getsockname()[1])
    ready.set()
    while True:
        try:
            c, _ = srv.accept()
        except OSError:
            return
        try:
            data = c.recv(4096)
            if data.startswith(b"A"):
                # 模拟 RST:SO_LINGER=0 关闭
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                             __import__("struct").pack("ii", 1, 0))
                c.close()
            elif data.startswith(b"C"):
                c.close()  # 干净关闭不回包
            else:
                c.sendall(b"OK-" + data[:8])
                c.close()
        except Exception:
            pass


def selftest() -> int:
    # HTTP 模式:admin 与其它 payload 必须分簇
    srv = HTTPServer(("127.0.0.1", 0), _SelfHTTP)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}/login"
    cfg = {"method": "POST", "url": url, "timeout": 5, "data": "username={PAYLOAD}&password=x",
           "headers": {}}
    r_admin = http_class(cfg, "admin", ["role.{0,3}admin"])
    r_bad = http_class(cfg, "zzz", ["role.{0,3}admin"])
    assert "200" in sig_of(r_admin) and "403" in sig_of(r_bad), (sig_of(r_admin), sig_of(r_bad))
    assert r_admin["kw"] != "-" and r_bad["kw"] == "-"
    srv.shutdown()
    # TCP 模式:A 开头 → RST;其它 → 响应;空 → 0B 干净关闭
    box: list[int] = []
    ev = threading.Event()
    threading.Thread(target=_self_tcp_server, args=(box, ev), daemon=True).start()
    ev.wait(2)
    port = box[0]
    assert sig_of(tcp_class("127.0.0.1", port, b"BCDEF", 3)) .startswith("TCP n=")
    s = sig_of(tcp_class("127.0.0.1", port, b"ABCDEF", 3))
    assert s == "TCP-RST", s
    s0 = sig_of(tcp_class("127.0.0.1", port, b"CDEF", 3))
    assert "0B" in s0, s0
    print("diffuzz selftest: PASS(HTTP 差异分簇 + TCP RST/0B/响应三分类)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="通用差分 oracle 探测器(HTTP/TCP 双模式)")
    ap.add_argument("--url", default="", help="HTTP 模式 URL,可含 {P} 占位")
    ap.add_argument("--method", default="POST")
    ap.add_argument("--data", default="", help="POST 体,可含 {P}")
    ap.add_argument("--header", action="append", help="额外头 K: V,可含 {P},可重复")
    ap.add_argument("--tcp", default="", help="TCP 模式 host:port")
    ap.add_argument("--encoding", default="plain", choices=["plain", "hex", "b64"])
    ap.add_argument("--payloads", default="", help=f"payload 列表,分隔符默认 ;")
    ap.add_argument("--sep", default=";", help="payload 分隔符")
    ap.add_argument("-w", "--wordlist", default="")
    ap.add_argument("--keywords", default="", help="响应关键词正则,逗号分隔")
    ap.add_argument("--timeout", type=float, default=6)
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--split", type=int, default=0, help="TCP:分段发送字节数")
    ap.add_argument("--delay", type=float, default=0.0, help="TCP:分段间隔秒")
    ap.add_argument("--baseline", type=int, default=None,
                    help="把某个 payload 当基线(默认用中性 control)")
    ap.add_argument("--control", default=None, help="中性基线值(默认 CTRL_9x_neutral)")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.url and not a.tcp:
        print("diffuzz: 需要 --url 或 --tcp", file=sys.stderr)
        return 1
    return run_matrix(a)


if __name__ == "__main__":
    sys.exit(main())
