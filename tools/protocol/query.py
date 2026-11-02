#!/usr/bin/env python3
"""query —— 裸 TCP 批量采样器(prompt 快读 + 断点续采 + 增量落盘)。

动机(实战教训):120 样本单连接 32.8s 的前提是 recv_until(token) 快读;
数据落 /tmp 会随回合丢失被迫重采。本工具把两件事固化:快读采样 + 落盘到
~/ctf-data/(跨回合持久;flag/密文样本永不入 repo)。

用法:
  python3 <REPO>/tools/protocol/query.py --tcp h:p ask '00'
  python3 <REPO>/tools/protocol/query.py --tcp h:p sample --pt '00' --n 120 \
      --out ~/ctf-data/<题目录>/samples.jsonl [--parse 'ct: {n} {c}'] [--par 1]
  python3 <REPO>/tools/protocol/query.py --selftest

--parse 'ct: {n} {c}':响应模板,n/c 两个 hex 词抽取为 nonce/ct 字段
(默认自动:取响应中前两个 hex 词)。
"""
import argparse
import json
import os
import re
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from protolib import Conn, connect, data_dir, hex_words  # noqa: E402


def parse_resp(resp: bytes, tpl=None):
    """响应 → 记录。tpl 形如 'ct: {n} {c}';默认取前两个 hex 词。"""
    body = resp.strip()
    words = [w.decode() for w in hex_words(body)]
    rec = {"resp": body.decode("utf-8", "replace")}
    if tpl:
        pat = re.escape(tpl).replace(re.escape("{n}"), r"([0-9a-fA-F]+)") \
                            .replace(re.escape("{c}"), r"([0-9a-fA-F]+)")
        m = re.search(pat, body.decode("utf-8", "replace"))
        if m:
            rec["nonce"], rec["ct"] = m.group(1), m.group(2)
    elif len(words) >= 2:
        rec["nonce"], rec["ct"] = words[0], words[1]
    elif len(words) == 1:
        rec["ct"] = words[0]
    return rec


def sample(host, port, pt, n, out, tpl, par, timeout, tls):
    os.makedirs(os.path.dirname(os.path.abspath(out)) or ".", exist_ok=True)
    done = 0
    fresh = not os.path.exists(out)
    if not fresh:
        with open(out) as f:
            done = sum(1 for l in f if json.loads(l).get("kind") == "q")
        if done >= n:
            print(f"[ok] 已有 {done} 条 >= 目标 {n},跳过({out})")
            return 0
        print(f"[*] 断点续采:{done}/{n}")
    lock = threading.Lock()
    counter = {"i": done}

    def worker(wid):
        c, banner, token = connect(host, port, timeout=timeout, tls=tls)
        with lock:
            if fresh and wid == 0:
                with open(out, "a") as f:
                    f.write(json.dumps({
                        "kind": "banner",
                        "resp": banner.decode("utf-8", "replace")}) + "\n")
        while True:
            with lock:
                if counter["i"] >= n:
                    return
                i = counter["i"]
                counter["i"] += 1
            c.send_line(pt.encode())
            resp = c.read_until(token, timeout=timeout) if token else c.read_quiet()
            rec = parse_resp(resp, tpl)
            rec.update({"kind": "q", "i": i, "conn": wid,
                        "ts": round(time.time(), 2)})
            with lock:
                with open(out, "a") as f:
                    f.write(json.dumps(rec) + "\n")
                if counter["i"] % 20 == 0:
                    print(f"[*] {counter['i']}/{n}")
            if not c.alive:
                c.close()
                c, _b, token2 = connect(host, port, timeout=timeout, tls=tls)
                token = token or token2
        c.close()

    t0 = time.time()
    ths = [threading.Thread(target=worker, args=(w,)) for w in range(par)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    with open(out) as f:
        total = sum(1 for l in f if json.loads(l).get("kind") == "q")
    dt = time.time() - t0
    print(f"[ok] 共 {total} 条 → {out}(本轮新增 {total - done},"
          f"耗时 {dt:.1f}s,{(total - done) / max(dt, 0.01):.2f} q/s)")
    return 0


def ask_one(host, port, line, tpl, timeout, tls):
    c, banner, token = connect(host, port, timeout=timeout, tls=tls)
    if token:
        c.read_until(token, timeout=timeout)
    c.send_line(line.encode())
    resp = c.read_until(token, timeout=timeout) if token else c.read_quiet()
    c.close()
    print(resp.decode("utf-8", "replace"))
    print("→ 解析:", json.dumps(parse_resp(resp, tpl), ensure_ascii=False))
    return 0


def selftest():
    import socket
    import threading

    def handle(c):
        f = c.makefile("rb")
        c.sendall(b"banner flag deadbeef\npt> ")
        k = 0
        for line in f:
            k += 1
            c.sendall(f"ct: {k:024x} {line.rstrip(b'\\n').hex()}\npt> ".encode())
        c.close()

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    threading.Thread(target=serve, daemon=True).start()
    port = srv.getsockname()[1]
    out = os.path.join(data_dir(), "selftest_query.jsonl")
    if os.path.exists(out):
        os.unlink(out)
    rc = sample("127.0.0.1", port, "00" * 8, 6, out, None, 2, 3, False)
    recs = [json.loads(l) for l in open(out)]
    qs = [r for r in recs if r.get("kind") == "q"]
    assert rc == 0 and len(qs) == 6 and all("nonce" in r and "ct" in r for r in qs), qs
    # 断点续采:目标 8,应只新增 2
    rc = sample("127.0.0.1", port, "00" * 8, 8, out, None, 1, 3, False)
    recs = [json.loads(l) for l in open(out)]
    assert len([r for r in recs if r.get("kind") == "q"]) == 8
    os.unlink(out)
    srv.close()
    print("query selftest: PASS(采样+解析+断点续采+并行)")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tcp", required=not getattr(sys, "argv", [""])[1:] or "--selftest" not in sys.argv)
    ap.add_argument("cmd", choices=["ask", "sample"], nargs="?")
    ap.add_argument("line", nargs="?")
    ap.add_argument("--pt", default="00")
    ap.add_argument("--n", type=int, default=50)
    ap.add_argument("--out")
    ap.add_argument("--parse")
    ap.add_argument("--par", type=int, default=1)
    ap.add_argument("--timeout", type=float, default=6.0)
    ap.add_argument("--tls", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.tcp or not a.cmd:
        ap.error("需要 --tcp host:port 与命令 ask|sample")
    host, _, port = a.tcp.rpartition(":")
    if a.cmd == "ask":
        return ask_one(host, int(port), a.line or a.pt, a.parse, a.timeout, a.tls)
    out = a.out or os.path.join(data_dir(), "samples.jsonl")
    return sample(host, int(port), a.pt, a.n, out, a.parse, a.par, a.timeout, a.tls)


if __name__ == "__main__":
    sys.exit(main())
