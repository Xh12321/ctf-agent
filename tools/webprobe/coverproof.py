#!/usr/bin/env python3
"""coverproof.py —— 把「这个面是死路」变成一份可核对的覆盖证明。

【触发条件（只看你正要做的动作）】
  · 你准备往 `FINDINGS.md` 写 `[REJECTED]`，想冻结一整面（备份/导出/actuator/邮箱枚举/字段猜名…）；
  · 参照解里每一句"这条不通"背后都跟着一个数：**39 条 actuator 全 404**、
    **1890 条 key 猜名**、**900 个邮箱候选全未注册**；
  · 我们这边常见的是一句"已否证"配一次请求（`6059225#2`、`6064912#2`），
    于是同一个面在 40 分钟里被三次"重新否证"，谁也没真把它打完。

【核心判据】
  · **覆盖不足 ≠ 打不通**：条数没到阈值、或有漏项（超时/连接错）时，只能说
    "低置信"，禁止据此冻结整面。`check` 会对这种情况非零退出。
  · **有条目不是缺席状态** → 反而说明这一面很可能没死（`run` 退出码 4 并列出那几条）。
  · 输出一行可粘进台账的措辞：`- [REJECTED] actuator×39 全 404（proof: proof.json）`。
  · **口令面要认「送达率」**：`ssh_brute.py`/`http_brute.py --proof` 落的 JSON
    （`kind=brute`）同样交给 `check`：送达率 <95% 或有未送达组数，一律判
    `[LOW-CONF]` —— 通道故障不是口令不对（实测 743 组里 243 组从未送达）。

用法:
  coverproof.py run --url http://h:8080 --preset actuator --out proof.json
  coverproof.py run --url 'http://h/api/{item}' --items-file keys.txt --label key --absent 404
  coverproof.py check proof.json --min-items 20
  coverproof.py check brute-proof.json    # 口令面的证明：认「候选/送达/未送达/命中」
  coverproof.py --selftest
退出码: run: 0 覆盖完整且全缺席 / 4 覆盖完整但有例外（这面没死）/ 1 覆盖不足 / 2 连通失败
        check: 0 合格 / 1 不合格
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_ABSENT = "404"
MIN_ITEMS_DEFAULT = 8          # 少于这个数只能叫"试了一下"
UA = "coverproof/1.0"

# 参照解里打过的那一组：39 条路径全 404 才允许写"actuator 面已否证"
ACTUATOR_PRESET = [
    "/actuator", "/actuator/", "/actuator/health", "/actuator/info", "/actuator/env",
    "/actuator/configprops", "/actuator/beans", "/actuator/mappings", "/actuator/heapdump",
    "/actuator/threaddump", "/actuator/loggers", "/actuator/metrics", "/actuator/gateway/routes",
    "/actuator/jolokia", "/actuator/jolokia/list", "/actuator/shutdown", "/actuator/refresh",
    "/manage", "/manage/health", "/management", "/management/health", "/management/env",
    "/env", "/heapdump", "/jolokia", "/jolokia/list", "/mappings", "/beans", "/configprops",
    "/trace", "/auditevents", "/scheduledtasks", "/caches", "/conditions", "/httptrace",
    "/prometheus", "/metrics", "/logfile", "/dump",
]


# ---------------------------------------------------------------- 纯逻辑

def parse_absent(spec: str) -> set[int]:
    """`--absent 404,403` → {404, 403}。空串用默认值。"""
    out: set[int] = set()
    for tok in str(spec or DEFAULT_ABSENT).replace(" ", ",").split(","):
        tok = tok.strip()
        if tok.isdigit():
            out.add(int(tok))
    return out or {404}


def build_url(base: str, item: str) -> str:
    """URL 模板里有 `{item}` 就替换，否则把 item 当路径拼到 base 后。"""
    if "{item}" in base:
        return base.replace("{item}", urllib.parse.quote(item.lstrip("/"), safe="/?=&%"))
    return base.rstrip("/") + "/" + item.lstrip("/")


def classify_item(status: int, length: int, absent: set[int]) -> str:
    """单条判定：absent（缺席=符合"死路"）、present（有东西，这面没死）、error（没测到）。"""
    if status <= 0:
        return "error"
    if status in absent:
        return "absent"
    if 300 <= status < 400:
        return "present"          # 跳转说明路由存在
    if 200 <= status < 300:
        return "present"
    return "present" if status not in absent else "absent"


def summarize(rows: list[dict], *, label: str, absent: set[int],
              min_items: int = MIN_ITEMS_DEFAULT, proof_path: str = "") -> dict:
    """汇总成一份可核对的证明（纯函数，给 run/check/测试共用）。"""
    counts = {"absent": 0, "present": 0, "error": 0}
    exceptions: list[str] = []
    for row in rows:
        kind = str(row.get("kind") or "error")
        counts[kind] = counts.get(kind, 0) + 1
        if kind == "present":
            exceptions.append(f"{row.get('item')} → {row.get('status')} ({row.get('length')}B)")
        elif kind == "error":
            exceptions.append(f"{row.get('item')} → 未测到（{row.get('error') or '连接失败'}）")
    total = len(rows)
    complete = counts["error"] == 0 and total >= min_items
    all_absent = complete and counts["present"] == 0
    absent_txt = "/".join(str(s) for s in sorted(absent))
    if total == 0:
        claim = f"- [LOW-CONF] {label}：没跑出任何一条，什么都没证明。"
    elif all_absent:
        claim = f"- [REJECTED] {label}×{total} 全 {absent_txt}（proof: {proof_path or 'proof.json'}）"
    elif complete:
        claim = (f"- [LOW-CONF] {label}：{total} 条里 {counts['present']} 条不是 {absent_txt}，"
                 f"这面很可能没死，先看这几条：{'；'.join(exceptions[:5])}")
    else:
        claim = (f"- [LOW-CONF] {label}：只覆盖 {total}/{min_items} 条"
                 f"（未测到 {counts['error']}），覆盖不足不能判死；补跑后再写 [REJECTED]。")
    return {"label": label, "total": total, "counts": counts, "exceptions": exceptions,
            "min_items": min_items, "complete": complete, "all_absent": all_absent,
            "absent": sorted(absent), "claim": claim}


MIN_DELIVERED_RATIO = 0.95


def deliver_ratio(proof: dict) -> float:
    cand = int(proof.get("candidates") or 0)
    return (int(proof.get("delivered") or 0) / cand) if cand > 0 else 0.0


def check_brute(proof: dict, *, min_items: int | None = None) -> tuple[bool, str]:
    """核一份口令面的 proof：条数够 + 送达率够 + 没命中，才算"打完且全拒"。"""
    label = f"{proof.get('tool') or 'brute'} {proof.get('target') or '?'}"
    cand = int(proof.get("candidates") or 0)
    dlv = int(proof.get("delivered") or 0)
    und = int(proof.get("undelivered") or max(0, cand - dlv))
    hits = proof.get("hits") or []
    need = int(min_items if min_items is not None
               else proof.get("min_candidates") or MIN_ITEMS_DEFAULT)
    ratio_need = float(proof.get("min_delivered_ratio") or MIN_DELIVERED_RATIO)
    if hits:
        head = "；".join(":".join(str(x) for x in h[:2]) for h in hits[:3])
        return False, f"有命中 {len(hits)} 组（{head}）：这不是死路，先去登机"
    if cand <= 0:
        return False, "空 proof：一组口令都没试"
    if cand < need:
        return False, f"只试了 {cand} 组，未到阈值 {need}；覆盖不足 ≠ 打不通"
    if deliver_ratio(proof) < ratio_need:
        return False, (f"口令×{cand} 只送达 {dlv}（{deliver_ratio(proof) * 100:.0f}%，"
                       f"未送达 {und}）：通道故障不是口令不对，降并发/回队重试后再判")
    return True, f"- [REJECTED] {label} 口令×{cand} 送达 {dlv}/{cand} 全拒"


def check_proof(proof: dict, *, min_items: int | None = None) -> tuple[bool, str]:
    """核一份已落盘的 proof：够不够格当"死路证明"。返回 (合格, 一句人话)。"""
    if str(proof.get("kind") or "") == "brute":
        return check_brute(proof, min_items=min_items)
    rows = proof.get("rows") or []
    if not isinstance(rows, list) or not rows:
        return False, "空 proof：一条都没有"
    absent = parse_absent(",".join(str(x) for x in proof.get("absent") or []))
    need = int(min_items if min_items is not None else proof.get("min_items") or MIN_ITEMS_DEFAULT)
    s = summarize(rows, label=str(proof.get("label") or "面"), absent=absent,
                  min_items=need, proof_path=str(proof.get("out") or "proof.json"))
    if s["counts"]["error"]:
        return False, f"有 {s['counts']['error']} 条没测到（超时/连接失败），不算覆盖"
    if s["total"] < need:
        return False, f"只覆盖 {s['total']} 条，未到阈值 {need}；覆盖不足 ≠ 打不通"
    if s["counts"]["present"]:
        return False, f"{s['counts']['present']} 条不是缺席状态：{'；'.join(s['exceptions'][:5])}"
    return True, s["claim"]


# ---------------------------------------------------------------- HTTP

def probe(url: str, *, method: str = "GET", data: str = "", headers: list[str] | None = None,
          timeout: float = 5.0) -> tuple[int, int, str]:
    """一条请求 → (status, body 长度, 错误)。错误时 status=0。"""
    body = data.encode() if data else None
    req = urllib.request.Request(url, data=body, method=method.upper())
    for h in headers or []:
        if ":" in h:
            k, v = h.split(":", 1)
            req.add_header(k.strip(), v.strip())
    if not req.has_header("User-agent"):
        req.add_header("User-agent", UA)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = resp.read(200000)
            return resp.status, len(payload), ""
    except urllib.error.HTTPError as e:
        try:
            payload = e.read(200000)
        except Exception:
            payload = b""
        return int(e.code), len(payload), ""
    except urllib.error.URLError as e:
        return 0, 0, str(getattr(e, "reason", e))[:80]
    except Exception as e:                              # noqa: BLE001
        return 0, 0, str(e)[:80]


def cmd_run(args: argparse.Namespace) -> int:
    items = load_items(args)
    if not items:
        print("[-] 没有条目：--items-file 为空且 --preset 未给", file=sys.stderr)
        return 2
    absent = parse_absent(args.absent)
    rows: list[dict] = []
    # 先做一次连通性探针：base 本身连不上就别把 39 条全跑成"未测到"
    if not args.no_ping:
        st, _ln, err = probe(args.url.replace("{item}", ""), timeout=args.timeout)
        if st == 0 and err:
            print(f"[!] 连不上 {args.url}（{err}）——先确认目标活着，本命令不算覆盖证明。",
                  file=sys.stderr)
            return 2
    for item in items:
        url = build_url(args.url, item)
        status, length, err = probe(url, method=args.method, data=args.data,
                                    headers=args.header, timeout=args.timeout)
        kind = classify_item(status, length, absent)
        rows.append({"item": item, "url": url, "status": status, "length": length,
                     "kind": kind, "error": err})
        if args.verbose:
            print(f"  {status or 'ERR':>4} {length:>7}B {kind:<7} {url}")
    s = summarize(rows, label=args.label or "面", absent=absent,
                  min_items=args.min_items, proof_path=args.out)
    proof = {"label": s["label"], "url": args.url, "method": args.method.upper(),
             "absent": s["absent"], "min_items": args.min_items, "out": args.out,
             "counts": s["counts"], "rows": rows}
    try:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(proof, fh, ensure_ascii=False, indent=1)
        print(f"[+] proof 落盘 {args.out}（{s['total']} 条）")
    except OSError as e:
        print(f"[-] proof 落盘失败 {args.out}: {e}", file=sys.stderr)
    print(s["claim"])
    if not s["complete"]:
        print("[!] 覆盖不足：补跑缺的条目后再说这个面不通。", file=sys.stderr)
        return 1
    if s["counts"]["present"]:
        print("[!] 有非缺席状态：这面很可能没死，先看上面列出的那几条。", file=sys.stderr)
        return 4
    print(f"[+] {args.method.upper()} {s['label']}×{s['total']} 全 "
          f"{'/'.join(str(x) for x in s['absent'])}：可以写 [REJECTED] 了。")
    return 0


def load_items(args: argparse.Namespace) -> list[str]:
    items: list[str] = []
    if args.preset == "actuator":
        items.extend(ACTUATOR_PRESET)
    if args.items_file:
        try:
            if args.items_file == "-":
                raw = sys.stdin.read()
            else:
                with open(args.items_file, encoding="utf-8", errors="replace") as fh:
                    raw = fh.read()
        except OSError as e:
            print(f"[-] 读不到条目文件 {args.items_file}: {e}", file=sys.stderr)
            return []
        items.extend(t.strip() for t in raw.splitlines() if t.strip()
                     and not t.strip().startswith("#"))
    if args.items:
        items.extend(t.strip() for t in args.items.split(",") if t.strip())
    seen: set[str] = set()
    out: list[str] = []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out


# ---------------------------------------------------------------- 自检

def _serve_stub() -> tuple[str, ThreadingHTTPServer]:
    class H(BaseHTTPRequestHandler):
        def do_GET(self) -> None:                       # noqa: N802
            path = self.path.split("?")[0]
            if path == "/alive":
                body = b"ok"
            elif path == "/real/actuator/env":
                body = b'{"secret":"leak"}'
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a) -> None:
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{srv.server_port}", srv


def selftest() -> int:
    checks: list[tuple[str, bool, str]] = []
    base, srv = _serve_stub()
    try:
        # 1) 39 条全 404 → 覆盖完整、全缺席、可写 [REJECTED]
        rows = []
        absent = parse_absent("404")
        for it in ACTUATOR_PRESET:
            st, ln, err = probe(build_url(f"{base}/hollow", it), timeout=3)
            rows.append({"item": it, "status": st, "length": ln, "kind": classify_item(st, ln, absent),
                         "error": err})
        s = summarize(rows, label="actuator", absent=absent, min_items=8, proof_path="p.json")
        checks.append(("39 条全 404 → 判为可写 [REJECTED]",
                       s["complete"] and s["all_absent"] and "[REJECTED] actuator×39" in s["claim"],
                       s["claim"][:80]))
        ok, why = check_proof({"label": "actuator", "absent": [404], "min_items": 8, "rows": rows})
        checks.append(("check 认定这份 proof 合格", ok, why[:80]))

        # 2) 只有 3 条 → 覆盖不足（非零退出，不能判死）
        s2 = summarize(rows[:3], label="actuator", absent=absent, min_items=8)
        checks.append(("3 条 → 覆盖不足，措辞降为 [LOW-CONF]",
                       (not s2["complete"]) and "[LOW-CONF]" in s2["claim"],
                       s2["claim"][:80]))
        ok2, why2 = check_proof({"label": "actuator", "absent": [404], "min_items": 8, "rows": rows[:3]})
        checks.append(("check 拒绝 3 条的 proof", (not ok2) and "覆盖" in why2, why2[:80]))

        # 3) 有例外 → "这面没死"，退出码 4
        st, ln, _e = probe(f"{base}/real/actuator/env", timeout=3)
        rows3 = rows[:] + [{"item": "/actuator/env(live)", "status": st, "length": ln,
                            "kind": classify_item(st, ln, absent), "error": ""}]
        s3 = summarize(rows3, label="actuator", absent=absent, min_items=8)
        checks.append(("出现 2xx → 不算死路，点名例外",
                       (s3["complete"] and not s3["all_absent"]
                        and any("live" in x for x in s3["exceptions"])),
                       s3["claim"][:80]))

        # 4) 连不上 → 退出码 2（不能把"没测到"当覆盖）
        bad_st, _l, bad_err = probe("http://127.0.0.1:1/none", timeout=2)
        checks.append(("连不上 → status=0 且带错误串", bad_st == 0 and bool(bad_err), bad_err[:60]))

        # 4.5) 口令面：送达率不够就不许判死（hideonbush 743 组里 243 组未送达）
        okb, whyb = check_proof({"kind": "brute", "tool": "ssh_brute", "target": "h:22",
                                 "candidates": 183, "delivered": 183, "undelivered": 0,
                                 "hits": [], "min_candidates": 8})
        checks.append(("口令面 183/183 全送达全拒 → 判可写 [REJECTED]",
                       okb and "送达 183/183" in whyb, whyb[:80]))
        badb, whybad = check_proof({"kind": "brute", "tool": "ssh_brute", "target": "h:22",
                                    "candidates": 183, "delivered": 150, "undelivered": 33,
                                    "hits": [], "min_candidates": 8})
        checks.append(("送达率 82% → 判 LOW-CONF（通道故障≠口令不对）",
                       (not badb) and "未送达 33" in whybad, whybad[:80]))
        hitb, whyhit = check_proof({"kind": "brute", "tool": "ssh_brute", "target": "h:22",
                                    "candidates": 183, "delivered": 183, "undelivered": 0,
                                    "hits": [["player", "12345"]]})
        checks.append(("有命中 → 这不是死路", (not hitb) and "命中" in whyhit, whyhit[:80]))

        # 5) 命令行端到端：真的落盘一份 proof
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            out = str(Path(tmp) / "proof.json")
            rc = cmd_run(argparse.Namespace(
                url=f"{base}/hollow", preset="actuator", items_file="", items="", label="actuator",
                absent="404", method="GET", data="", header=None, timeout=3, verbose=False,
                out=out, min_items=8, no_ping=True))
            saved = json.loads(Path(out).read_text(encoding="utf-8")) if Path(out).is_file() else {}
            checks.append(("run 端到端：rc=0 且 proof 落盘 39 条",
                           rc == 0 and len(saved.get("rows") or []) == 39, f"rc={rc}"))
            rc2 = cmd_run(argparse.Namespace(
                url=f"{base}/hollow", preset="", items_file="", items="a,b,c", label="key",
                absent="404", method="GET", data="", header=None, timeout=3, verbose=False,
                out=out, min_items=8, no_ping=True))
            checks.append(("run 只有 3 条 → rc=1（覆盖不足）", rc2 == 1, f"rc={rc2}"))
    finally:
        srv.shutdown()

    fails = 0
    for name, cond, extra in checks:
        print(("  ✅ " if cond else "  ❌ ") + name + ("" if cond else f"  ← {extra}"))
        if not cond:
            fails += 1
    print("selftest OK" if not fails else f"selftest FAILED（{fails} 项）")
    return 0 if not fails else 1


# ---------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="覆盖证明：把\"这面是死路\"变成可核对的数")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")

    r = sub.add_parser("run", help="逐条探测并落一份 proof.json")
    r.add_argument("--url", required=True, help="基址；含 {item} 时按模板替换")
    r.add_argument("--preset", default="", choices=["", "actuator"])
    r.add_argument("--items-file", default="", help="一行一条；- 表示 stdin")
    r.add_argument("--items", default="", help="逗号分隔的条目（少量时用）")
    r.add_argument("--label", default="", help="面名，写进台账那一行")
    r.add_argument("--absent", default=DEFAULT_ABSENT, help="缺席状态码，默认 404（逗号分隔）")
    r.add_argument("--method", default="GET")
    r.add_argument("--data", default="")
    r.add_argument("--header", action="append", help="'K: V'，可重复")
    r.add_argument("--timeout", type=float, default=5.0)
    r.add_argument("--min-items", type=int, default=MIN_ITEMS_DEFAULT)
    r.add_argument("--out", default="proof.json")
    r.add_argument("--no-ping", action="store_true")
    r.add_argument("-v", "--verbose", action="store_true")

    c = sub.add_parser("check", help="核一份 proof.json 够不够格当死路证明")
    c.add_argument("proof")
    c.add_argument("--min-items", type=int, default=None)

    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if args.cmd == "run":
        return cmd_run(args)
    if args.cmd == "check":
        try:
            with open(args.proof, encoding="utf-8") as fh:
                proof = json.load(fh)
        except (OSError, ValueError) as e:
            print(f"[-] 读不了 proof：{e}", file=sys.stderr)
            return 1
        ok, why = check_proof(proof, min_items=args.min_items)
        print(("[+] 合格： " if ok else "[-] 不合格： ") + why)
        return 0 if ok else 1
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
