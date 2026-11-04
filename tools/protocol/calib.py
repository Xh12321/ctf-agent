#!/usr/bin/env python3
"""calib —— 服务题第一步:协议/输入校准,先出"行为矩阵"再开始建模。

纪律(实战复盘教训,多题实证):动手分析前必跑。输入语义(hex 解码还是
原始字符串逐字符映射)猜错一轮,等于整轮白干。本工具一次连接内发探针电池,
自动判定:定界方式 / 每探针响应(长度/回显/报错/断连) / 输入-输出长度关系
(哪个 hex 词是 payload、逐字符还是 hex 解码)。

用法:
  python3 <REPO>/tools/protocol/calib.py --tcp 10.0.0.1:1337 [--tls]
  python3 <REPO>/tools/protocol/calib.py --tcp h:p --extra 'menu,1'
  python3 <REPO>/tools/protocol/calib.py --selftest
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from protolib import ERR_WORDS, PROBES, Conn, connect, hex_words  # noqa: E402


def classify(resp: bytes, sent: str, prompt: bytes):
    """单探针响应 → 结构化行。"""
    body = resp
    if prompt and body.endswith(prompt):
        body = body[: -len(prompt)]
    body_s = body.strip(b"\r\n")
    words = hex_words(body_s)
    return {
        "in": sent,
        "in_len": len(sent),
        "echo": sent.encode() in body if sent else False,
        "err": any(w in body_s.lower() for w in ERR_WORDS),
        "words": [w.decode() for w in words],
        "word_bytes": [len(w) // 2 for w in words],
        "body_head": body_s[:60].decode("utf-8", "replace"),
    }


def length_model(rows):
    """跨探针找与输入长度相关的 hex 词(payload)并判定映射语义。"""
    cands = []
    for idx in range(8):  # 最多看前 8 个 hex 词
        pts = [(r["in_len"], r["word_bytes"][idx]) for r in rows
               if len(r["word_bytes"]) > idx]
        if len(pts) < 4:
            continue
        xs, ys = zip(*pts)
        if len(set(xs)) < 3:
            continue
        mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
        cov = sum((x - mx) * (y - my) for x, y in pts)
        vx = sum((x - mx) ** 2 for x in xs)
        if vx == 0 or abs(cov) < 0.5 * vx:
            continue  # 弱相关跳过
        slope = cov / vx
        cands.append((idx, slope))
    if not cands:
        return "未发现与输入长度相关的 hex 词(payload 可能非 hex 或响应无结构)"
    idx, slope = cands[0]
    if abs(slope - 1.0) < 0.15:
        sem = "out_bytes == in_chars → 原始字符串逐字符映射(输入 NOT hex 解码)"
    elif abs(slope - 0.5) < 0.08:
        sem = "out_bytes == in_chars/2 → 输入被 hex 解码后按字节加密"
    elif abs(slope - 2.0) < 0.3:
        sem = "out_bytes == 2*in_chars → 每 2 个输入字符出 1 字节(nibble 型?)"
    else:
        sem = f"线性关系 out ≈ {slope:.2f}×in(自判)"
    return f"payload=第 {idx + 1} 个 hex 词;{sem}"


def run(host, port, tls, timeout, extra):
    c, banner, token = connect(host, port, timeout=timeout, tls=tls)
    print(f"=== 横幅({len(banner)}B) ===")
    print(banner[:400].decode("utf-8", "replace").rstrip() or "(空)")
    print(f"\n=== 定界 ===\n提示符 token = {token!r}"
          + ("  → prompt 定界快读可用" if token else "  → 无提示符,只能静默窗口读(慢)"))
    probes = list(PROBES) + ([e for e in extra.split(",") if e] if extra else [])
    rows = []
    for p in probes:
        if not c.alive:
            print("[-] 连接已断,重连…")
            c.close()
            c, _b, token = connect(host, port, timeout=timeout, tls=tls)
        c.send_line(p.encode())
        resp = c.read_until(token, timeout=timeout) if token else c.read_quiet()
        r = classify(resp, p, token or b"")
        rows.append(r)
        print(f"  in={p[:24]!r:28} → words={r['word_bytes']} "
              f"echo={r['echo']} err={r['err']} body={r['body_head']!r}")
        if not c.alive and p != probes[-1]:
            print(f"      (对端关闭:探针 {p!r} 触发断连)")
    c.close()
    print("\n=== 行为矩阵解读 ===")
    nonhex_ok = any(not all(ch in "0123456789abcdefABCDEF" for ch in r["in"])
                    and r["word_bytes"] for r in rows)
    if nonhex_ok:
        print("· 非 hex 输入被接受且有输出 → 输入是原始字符串(每字符一个单元)")
    print("·", length_model(rows))
    err_rows = [r["in"] for r in rows if r["err"]]
    if err_rows:
        print(f"· 报错探针: {err_rows} → 存在 error oracle,可差分")
    closed = [r["in"] for r in rows if not r["word_bytes"] and not r["body_head"]]
    if closed:
        print(f"· 零输出探针: {closed}")
    return 0


# ---------------- selftest:本地 mock 服务 ----------------
def selftest():
    import threading

    def serve(sock):
        def handle(c):
            f = c.makefile("rb")
            c.sendall(b"Here's your flag: aabbccddeeff001122334455 "
                      b"deadbeefdeadbeefdeadbeef\npt> ")
            for line in f:
                pt = line.rstrip(b"\n").decode("latin1")
                nonce = "112233445566778899aabbcc"
                ct = "".join("%02x" % ((ord(ch) ^ 0x5A) & 0xFF) for ch in pt)
                c.sendall(f"ct: {nonce} {ct}\npt> ".encode())
            c.close()
        while True:
            try:
                c, _ = sock.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    import socket
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    threading.Thread(target=serve, args=(srv,), daemon=True).start()
    port = srv.getsockname()[1]
    rows_ok = token_ok = model_ok = False
    c, banner, token = connect("127.0.0.1", port, timeout=3)
    token_ok = token == b"pt>" and b"flag" in banner
    rows = []
    for p in PROBES[:8]:
        c.send_line(p.encode())
        rows.append(classify(c.read_until(token, timeout=3), p, token))
    c.close()
    rows_ok = all(r["word_bytes"][1] == r["in_len"] for r in rows
                  if len(r["word_bytes"]) > 1)  # ct 字节数 == 输入字符数
    model_ok = "原始字符串" in length_model(rows)
    srv.close()
    assert token_ok and rows_ok and model_ok, (token_ok, rows_ok, model_ok, rows)
    print("calib selftest: PASS(prompt 定界 + 逐字符映射自动判定)")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tcp", help="host:port")
    ap.add_argument("--tls", action="store_true")
    ap.add_argument("--timeout", type=float, default=6.0)
    ap.add_argument("--extra", help="逗号分隔的额外探针")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.tcp:
        ap.error("需要 --tcp host:port 或 --selftest")
    host, _, port = a.tcp.rpartition(":")
    return run(host, int(port), a.tls, a.timeout, a.extra)


if __name__ == "__main__":
    sys.exit(main())
