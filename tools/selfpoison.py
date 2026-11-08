#!/usr/bin/env python3
"""selfpoison.py —— 自污染检测：区分"没到 sink"和"我把环境搞坏了"。

动机（复盘）：一次日志投毒里，我用的载荷被通道转义改坏，把被包含的日志文件
写进了语法错误。此后**该文件永远返回 0 字节**，而我以为"没写进去"，
于是继续换 payload —— 试了三种补救写法全无效，最后靠**重开容器**才恢复。
问题不在技术上：坏状态是**我自己造成的**，而且它有一个非常明显的特征。

两种可自动识别的自污染形态：

  drift  同一个请求连发 N 次，响应指纹**在变**（尤其单调增大）
         → 我的探测在**改服务端状态**（日志追加、计数器、缓存、任务队列）
         → 此时看到的"差异"可能是自己造成的，不能当漏洞证据

  stuck  用 N 个**语义不同**的值去打同一个参数，响应指纹**完全相同**
         → 输入对响应毫无影响。两种解释必须分开：
             (a) 没到 sink（参数没进那段逻辑 / 被前置拦截）
             (b) 环境已被我污染（目标文件被写坏、会话被改脏）
         → 判据：如果你**曾经**用一个值看到过不同响应，现在全一样 → 就是 (b)

用法:
  selfpoison.py drift --url 'http://h/p?f={P}' --value /etc/hostname --n 5
  selfpoison.py stuck --url 'http://h/p?f={P}' --values '/etc/hostname,/etc/passwd,/nope'
  selfpoison.py stuck --url .. --values .. --was-distinct     # 声明"曾经不一样"
  selfpoison.py --selftest
退出码: 0=未见自污染 / 3=疑似自污染(先重置环境,别再调 payload) / 1=输入错误
"""
from __future__ import annotations

import argparse
import hashlib
import sys
import urllib.error
import urllib.parse
import urllib.request

RESET_HINT = """\
处置顺序（别继续调 payload）：
  1. 重开目标环境（重开容器 / 重建实例）——这是最快的一条；
  2. 换一个**独立**会话/账户，确认是否只有我这个会话坏了；
  3. 换一个**等价但未被写过**的观察点（另一份同类文件、另一个读接口）；
  4. 只有在上面三条都排除后，才把这个点判成"没到 sink"并换攻击面。
记录：如果确实是自己写坏的，把"用了什么写法 + 怎么坏的"写进卡片，
     下次开题先跑 tools/escapechain.py 预演落地字节。"""


def fetch(url: str, timeout: int = 20) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": "selfpoison/1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.getcode(), r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, f"__ERR__ {e}".encode()


def fp(status: int, body: bytes) -> tuple:
    return (status, len(body), hashlib.sha256(body).hexdigest()[:12])


def build(tpl: str, value: str) -> str:
    return tpl.replace("{P}", urllib.parse.quote(value, safe="/"))


# ---- 两种探测 ---------------------------------------------------------------


def detect_drift(seq: list[tuple]) -> tuple[bool, str]:
    """同一请求重复 N 次，指纹是否在变。"""
    if len(seq) < 2:
        return False, "样本不足"
    if len(set(seq)) == 1:
        return False, "N 次完全一致（探测未改状态）"
    sizes = [s[1] for s in seq]
    if all(b >= a for a, b in zip(sizes, sizes[1:])) and sizes[-1] > sizes[0]:
        return True, f"尺寸单调增大 {sizes[0]} -> {sizes[-1]}：典型的'我在往里追加东西'"
    return True, f"尺寸序列 {sizes} 在变：服务端状态被我的请求改动"


def detect_stuck(seq: list[tuple], was_distinct: bool = False) -> tuple[bool, str]:
    """不同取值是否给出同一指纹。"""
    if len(seq) < 2:
        return False, "样本不足"
    if len(set(seq)) > 1:
        return False, f"不同取值给出 {len(set(seq))} 种响应（输入有影响，正常）"
    if was_distinct:
        return True, "不同取值响应完全相同，且你声明它**曾经**不同 -> 环境已被污染"
    return True, ("不同取值响应完全相同 -> 两种可能："
                  "(a) 没到 sink；(b) 环境被我污染（若曾经不同，就是 b）")


# ---- CLI --------------------------------------------------------------------


def cmd_drift(a) -> int:
    seq = []
    for i in range(a.n):
        st, body = fetch(build(a.url, a.value), a.timeout)
        f = fp(st, body)
        seq.append(f)
        print(f"  #{i + 1} status={f[0]} size={f[1]:>7} sha={f[2]}")
    bad, why = detect_drift(seq)
    print()
    print(f"判定: {'疑似自污染' if bad else '未见异常'} — {why}")
    if bad:
        print()
        print(RESET_HINT)
        return 3
    return 0


def cmd_stuck(a) -> int:
    vals = [v for v in a.values.split(",") if v]
    if len(vals) < 2:
        print("[!] --values 至少两个（要能证明'不同取值'）", file=sys.stderr)
        return 1
    seq = []
    for v in vals:
        st, body = fetch(build(a.url, v), a.timeout)
        f = fp(st, body)
        seq.append(f)
        print(f"  {v:28} status={f[0]} size={f[1]:>7} sha={f[2]}")
    bad, why = detect_stuck(seq, a.was_distinct)
    print()
    print(f"判定: {'疑似自污染/未到 sink' if bad else '未见异常'} — {why}")
    if bad:
        print()
        print(RESET_HINT)
        return 3
    return 0


# ---- selftest（本地起一个模拟服务器，覆盖三种行为）--------------------------


def selftest() -> int:
    import http.server
    import threading

    fails = []

    def ck(name, cond):
        print(f"  {'ok  ' if cond else 'FAIL'} {name}")
        if not cond:
            fails.append(name)

    state = {"drift": 0}

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            p = urllib.parse.urlparse(self.path)
            path, q = p.path, urllib.parse.parse_qs(p.query)
            v = (q.get("f") or [""])[0]
            if path == "/drift":
                state["drift"] += 1
                body = b"line\n" * state["drift"]        # 每次追加 -> 单调增大
            elif path == "/stuck":
                body = b"constant response"              # 与取值无关
            elif path == "/distinct":
                body = ("value=" + v).encode()           # 与取值相关
            else:
                body = b"?"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"

    print("[selfpoison] selftest")

    # 1. 纯逻辑：drift 判据
    ok, why = detect_drift([(200, 5, "a"), (200, 10, "b"), (200, 15, "c")])
    ck("单调增大的序列判为 drift", ok and "单调" in why)
    ok2, _ = detect_drift([(200, 5, "a"), (200, 5, "a")])
    ck("完全一致不判 drift", not ok2)
    ok3, _ = detect_drift([(200, 5, "a"), (200, 7, "a")])
    ck("非单调变化也判 drift", ok3)

    # 2. 纯逻辑：stuck 判据
    ok4, _ = detect_stuck([(200, 9, "x"), (200, 9, "x")])
    ck("不同取值同一指纹判 stuck", ok4)
    ok5, why5 = detect_stuck([(200, 9, "x"), (200, 9, "x")], was_distinct=True)
    ck("声明曾不同时点明'被污染'", ok5 and "污染" in why5)
    ok6, _ = detect_stuck([(200, 9, "x"), (200, 4, "y")])
    ck("不同取值不同指纹不判 stuck", not ok6)

    # 3. 端到端：真的打一遍本地服务器
    seq = [fp(*fetch(f"{base}/drift?f=a")) for _ in range(4)]
    ck("端到端 drift 被检出", detect_drift(seq)[0])

    seq2 = [fp(*fetch(f"{base}/stuck?f={v}")) for v in ("a", "b", "c")]
    ck("端到端 stuck 被检出", detect_stuck(seq2)[0])

    seq3 = [fp(*fetch(f"{base}/distinct?f={v}")) for v in ("a", "b", "c")]
    ck("端到端 distinct 不误报", not detect_stuck(seq3)[0])

    # 4. 退出码语义
    rc_drift = cmd_drift(argparse.Namespace(url=f"{base}/drift?f={{P}}", value="a",
                                            n=3, timeout=10))
    ck("drift 命中时 rc=3", rc_drift == 3)
    rc_distinct = cmd_stuck(argparse.Namespace(url=f"{base}/distinct?f={{P}}",
                                               values="a,b,c", was_distinct=False,
                                               timeout=10))
    ck("正常时 rc=0", rc_distinct == 0)

    # 5. 处置建议必须出现（否则模型不知道该重置）
    ck("重置建议非空", "重开" in RESET_HINT and "escapechain" in RESET_HINT)

    srv.shutdown()
    print()
    if fails:
        print(f"selftest FAILED ({len(fails)}): {', '.join(fails)}")
        return 1
    print(f"selftest OK ({13 - len(fails)}/13)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="自污染检测")
    sub = ap.add_subparsers(dest="cmd")

    d = sub.add_parser("drift")
    d.add_argument("--url", required=True, help="含 {P}")
    d.add_argument("--value", default="probe")
    d.add_argument("--n", type=int, default=5)
    d.add_argument("--timeout", type=int, default=20)

    s = sub.add_parser("stuck")
    s.add_argument("--url", required=True, help="含 {P}")
    s.add_argument("--values", required=True, help="逗号分隔的多个**语义不同**取值")
    s.add_argument("--was-distinct", action="store_true",
                   help="声明该点曾经对不同取值给过不同响应")
    s.add_argument("--timeout", type=int, default=20)

    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.cmd == "drift":
        return cmd_drift(a)
    if a.cmd == "stuck":
        return cmd_stuck(a)
    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
