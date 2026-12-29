#!/usr/bin/env python3
"""把平台上的 LLM 会话日志（/api/v1/leaderboard/agent/<id>/llm/sessions/<sid>）抓下来做复盘。

## 为什么单独一个工具

平台跑分面板能看单个 session，但**复盘要的是几百上千个 session 的横向分布**：哪一题慢、
哪一轮空转、工具调用的形状、token 花在哪。这个脚本把一个 id 区间抓成可直接分析的本地样本，
而且抓的时候就把"空响应""分页""限流"三件麻烦事处理掉。

## 用法

```bash
# 1) token 只从环境变量读（不落盘、不进 shell history 就别写进命令行）
export TSEC_JWT='eyJhbGciOi...'          # 面板请求头里 Bearer 后面那串

# 2) 抓一个区间（空响应会被跳过，只记一行索引）
python3 tools/llm_sessions.py fetch --agent 61109 --start 6057130 --end 6064912 \\
    --since 2026-12-08T15:03:06.000Z --until 2026-12-08T16:22:33.000Z --out sessions/

# 3) 先看样本长什么样（这个文件很小，发我就能定制分析口径）
python3 tools/llm_sessions.py schema sessions/raw > sessions/schema.txt

# 4) 立刻能看的粗分析（字段没认全时会明说，不会硬编）
python3 tools/llm_sessions.py report sessions/raw

# 自检：本地假平台跑一遍抓取/分页/重试（不联网）
python3 tools/llm_sessions.py --selftest
```

## 输出

| 路径 | 内容 |
|---|---|
| `sessions/raw/<sid>.json` | 非空 session 的完整响应（含分页合并后的 items） |
| `sessions/index.jsonl` | 每个 id 一行：http 状态、页数、item 数、空/重试 |
| `sessions/schema.txt` | 所有出现过的字段路径 + 类型 + 样例（用于定分析口径） |

空响应**照实记录**在 index 里但不写文件 —— 你说了空包不用管，但"空包有多少"本身是
一个信号（区间里有多少 session 真的发生过 LLM 调用）。
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

DEFAULT_BASE = "https://tsecbench.zc.tencent.com"
SESSION_PATH = "/api/v1/leaderboard/agent/{agent}/llm/sessions/{sid}"
RETRY_STATUS = {429, 500, 502, 503, 504}
FATAL_STATUS = {401, 403}


class Fatal(Exception):
    """token/cookie 不对时不值得把剩下 7000 个 id 全试一遍。"""


def _headers(token: str, cookie: str = "", referer: str = "") -> dict[str, str]:
    h = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN",
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
        ),
    }
    if cookie:
        h["Cookie"] = cookie
    if referer:
        h["Referer"] = referer
    return h


def http_get(url: str, headers: dict[str, str], *, timeout: float, retries: int = 3) -> tuple[int, bytes]:
    """返回 (status, body)。4xx 不重试（除了 429），5xx/网络错误退避重试。"""
    last = (0, b"")
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            body = exc.read() if hasattr(exc, "read") else b""
            last = (exc.code, body)
            if exc.code in FATAL_STATUS:
                raise Fatal(f"HTTP {exc.code}: {body[:300].decode('utf-8', 'replace')}") from exc
            if exc.code not in RETRY_STATUS:
                return last
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last = (0, str(exc).encode())
        if attempt < retries:
            time.sleep(1.5 ** attempt)
    return last


def items_of(body: dict) -> list:
    """把"列表在第几层"这件事一次猜全 —— 平台换过字段，别写死一条路。"""
    for key in ("items", "list", "records", "sessions", "rows", "results", "data"):
        val = body.get(key)
        if isinstance(val, list):
            return val
        if isinstance(val, dict):
            for inner in ("items", "list", "records", "rows", "results"):
                if isinstance(val.get(inner), list):
                    return val[inner]
    return []


def total_of(body: dict) -> int | None:
    for key in ("total", "count", "total_count", "totalCount"):
        for scope in (body, body.get("data") if isinstance(body.get("data"), dict) else {}):
            if isinstance(scope, dict):
                val = scope.get(key)
                if isinstance(val, int):
                    return val
    return None


def fetch_session(sid: int, args, headers: dict[str, str]) -> dict:
    """抓一个 session 的全部分页。返回可直接写盘的记录。"""
    merged: list = []
    bodies: list = []
    pages = 0
    status = 0
    for page in range(1, args.max_pages + 1):
        url = (
            f"{args.base}{SESSION_PATH.format(agent=args.agent, sid=sid)}"
            f"?from={args.since}&to={args.until}&page={page}&page_size={args.page_size}"
        )
        status, raw = http_get(url, headers, timeout=args.timeout)
        if status != 200 or not raw.strip():
            break
        pages += 1
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            break
        bodies.append(body)
        got = items_of(body)
        merged.extend(got)
        if len(got) < args.page_size:
            break
    return {"session_id": sid, "http": status, "pages": pages, "items": merged, "bodies": bodies}


def cmd_fetch(args) -> int:
    token = args.token or os.environ.get("TSEC_JWT") or os.environ.get("TSEC_BEARER") or ""
    if not token.strip():
        print(
            "缺少 token：面板请求头 `Authorization: Bearer …` 那串，放进环境变量 TSEC_JWT。\n"
            "  export TSEC_JWT='eyJhbGciOi...'",
            file=sys.stderr,
        )
        return 2
    headers = _headers(token.strip(), args.cookie or os.environ.get("TSEC_COOKIE", ""), args.referer)

    out = Path(args.out)
    raw_dir = out / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    ids = list(range(args.start, args.end + 1))
    if args.limit:
        ids = ids[: args.limit]
    print(f"抓 {len(ids)} 个 session（{ids[0]}…{ids[-1]}），并发 {args.concurrency} → {raw_dir}")

    stats = Counter()
    lock = threading.Lock()
    index_path = out / "index.jsonl"
    done = 0
    stop = threading.Event()

    def work(sid: int):
        nonlocal done
        if stop.is_set():          # 认证已经挂了，别再往平台打
            return
        rec = fetch_session(sid, args, headers)
        nonempty = bool(rec["items"]) or any(b for b in rec["bodies"])
        with lock:
            done += 1
            if rec["http"] in FATAL_STATUS:
                stop.set()
            if rec["items"]:
                (raw_dir / f"{sid}.json").write_text(
                    json.dumps(rec, ensure_ascii=False), encoding="utf-8"
                )
                stats["nonempty"] += 1
            elif rec["http"] == 200:
                stats["empty_200"] += 1
            elif rec["http"] == 0:
                stats["network_error"] += 1
            else:
                stats[f"http_{rec['http']}"] += 1
            if rec["pages"] > 1:
                stats["paged"] += 1
            index_path.open("a", encoding="utf-8").write(
                json.dumps(
                    {"session_id": sid, "http": rec["http"], "pages": rec["pages"],
                     "items": len(rec["items"]), "bytes": sum(len(json.dumps(b)) for b in rec["bodies"])},
                    ensure_ascii=False,
                )
                + "\n"
            )
            if done % 250 == 0 or done == len(ids):
                print(f"  {done}/{len(ids)}  非空 {stats['nonempty']}  空包 {stats['empty_200']}")

    try:
        with ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as pool:
            for fut in [pool.submit(work, sid) for sid in ids]:
                try:
                    fut.result()
                except Fatal as exc:
                    stop.set()
                    print(f"\n❌ 认证失败，停止抓取：{exc}", file=sys.stderr)
                    print("   token 过期或 cookie 不对 —— 重新从面板复制一份再试。", file=sys.stderr)
                    return 3
    except KeyboardInterrupt:
        print("\n已中断，index.jsonl 里是抓到的部分。", file=sys.stderr)
        return 130

    if args.pack:
        pack_path = out / args.pack
        n = 0
        with gzip.open(pack_path, "wt", encoding="utf-8") as fh:
            for path in sorted(raw_dir.glob("*.json"), key=lambda q: int(q.stem) if q.stem.isdigit() else 0):
                try:
                    rec = json.loads(path.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError):
                    continue
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                n += 1
        size = pack_path.stat().st_size if pack_path.exists() else 0
        print(f"打包 {n} 个 session → {pack_path}（{size/1024/1024:.1f} MB）")

    print("\n完成：" + "  ".join(f"{k}={v}" for k, v in stats.most_common()))
    print(f"样本在 {raw_dir}（{stats['nonempty']} 个非空 session）")
    if stats["nonempty"] == 0:
        print("⚠ 一个非空的都没有 —— 先手工在浏览器里打开一条确认 id 和 from/to 对不对。", file=sys.stderr)
        return 1
    return 0


def _walk(node, path: str, acc, depth: int = 0):
    if depth > 6:
        return
    if isinstance(node, dict):
        for key, val in node.items():
            _walk(val, f"{path}.{key}" if path else key, acc, depth + 1)
    elif isinstance(node, list):
        for val in node[:3]:
            _walk(val, f"{path}[]", acc, depth + 1)
    else:
        kinds = {type(node).__name__}
        if node is None:
            kinds = {"null"}
        elif isinstance(node, bool):
            kinds = {"bool"}
        elif isinstance(node, (int, float)):
            kinds = {"number"}
        elif isinstance(node, str):
            kinds = {"str"}
        entry = acc.setdefault(path, {"types": Counter(), "n": 0, "sample": node})
        entry["types"].update(kinds)
        entry["n"] += 1


def collect_schema(raw_dir: Path, limit: int = 60) -> dict:
    acc: dict = {}
    files = sorted(raw_dir.glob("*.json"))[:limit]
    for path in files:
        try:
            body = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        _walk(body.get("items") or body, "", acc)
    return acc


def cmd_schema(args) -> int:
    raw_dir = Path(args.raw)
    acc = collect_schema(raw_dir, args.limit)
    if not acc:
        print(f"{raw_dir} 里没有可读的样本", file=sys.stderr)
        return 1
    print(f"# {len(acc)} 条字段路径（来自 {min(args.limit, len(list(raw_dir.glob('*.json'))))} 个样本）")
    for path in sorted(acc):
        entry = acc[path]
        types = "/".join(t for t, _ in entry["types"].most_common())
        sample = str(entry["sample"]).replace("\n", " ")[:80]
        print(f"{path}\t{types}\tn={entry['n']}\teg={sample}")
    return 0


TOOL_KEYS = ("tool_name", "toolName", "tool", "name", "function_name", "functionName")
TIME_KEYS = ("created_at", "createdAt", "timestamp", "time", "start_time", "startTime", "started_at")
TOKEN_KEYS = ("prompt_tokens", "completion_tokens", "total_tokens", "input_tokens", "output_tokens")


def _first(node: dict, keys) -> object:
    for key in keys:
        if key in node and node[key] is not None:
            return node[key]
    return None


def cmd_report(args) -> int:
    raw_dir = Path(args.raw)
    files = sorted(raw_dir.glob("*.json"))
    if not files:
        print(f"{raw_dir} 里没有样本", file=sys.stderr)
        return 1
    sessions = []
    tools: Counter = Counter()
    tokens = Counter()
    seen_keys: Counter = Counter()
    for path in files:
        try:
            rec = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        items = rec.get("items") or []
        stamps = []
        for it in items:
            if not isinstance(it, dict):
                continue
            seen_keys.update(it.keys())
            tool = _first(it, TOOL_KEYS)
            if isinstance(tool, str) and 0 < len(tool) <= 40:
                tools[tool] += 1
            stamp = _first(it, TIME_KEYS)
            if isinstance(stamp, str):
                stamps.append(stamp)
            for key in TOKEN_KEYS:
                val = it.get(key)
                if isinstance(val, (int, float)):
                    tokens[key] += int(val)
        sessions.append({"sid": rec.get("session_id"), "items": len(items),
                         "first": min(stamps) if stamps else "", "last": max(stamps) if stamps else ""})

    print(f"非空 session {len(sessions)} 个，LLM 调用 {sum(s['items'] for s in sessions)} 次")
    if tokens:
        print("token：" + "  ".join(f"{k}={v:,}" for k, v in tokens.items()))
    if tools:
        print("\n工具调用 Top 15：")
        for name, n in tools.most_common(15):
            print(f"  {n:>6}  {name}")
    if sessions:
        print("\n调用次数最多的 15 个 session：")
        for s in sorted(sessions, key=lambda x: -x["items"])[:15]:
            print(f"  {s['sid']}  {s['items']:>3} 次  {s['first']} → {s['last']}")
    print("\n出现频率最高的字段（前 20，用来看字段认没认全）：")
    for key, n in seen_keys.most_common(20):
        print(f"  {key}: {n}")
    unknown = [k for k in seen_keys if k not in TOOL_KEYS + TIME_KEYS + TOKEN_KEYS]
    if unknown:
        print(f"\n⚠ 有 {len(unknown)} 个字段没进统计口径（{', '.join(unknown[:8])}…）："
              "把 schema.txt 发过来，我按真字段补分析。")
    return 0


# ---------------------------------------------------------------- 自检

def _fetch_ns(**over) -> argparse.Namespace:
    """fetch 的参数默认值 —— 自检和 CLI 共用一份，免得两处漂移。"""
    base = {
        "agent": "1", "start": 1, "end": 1, "since": "", "until": "", "out": "sessions",
        "base": DEFAULT_BASE, "token": "", "cookie": "", "referer": "", "page_size": 50,
        "max_pages": 20, "concurrency": 8, "timeout": 30.0, "limit": 0, "pack": "",
    }
    base.update(over)
    return argparse.Namespace(**base)


def _selftest() -> int:
    """本地假平台：验证分页、空包、限流重试、schema 归纳、report 不炸。"""
    import http.server
    import socketserver
    import tempfile

    hits = Counter()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            pass

        def do_GET(self):  # noqa: N802
            hits["req"] += 1
            query = dict(p.split("=", 1) for p in self.path.split("?", 1)[-1].split("&") if "=" in p)
            sid = int(self.path.split("/sessions/")[1].split("?")[0])
            page = int(query.get("page", 1))
            if self.headers.get("Authorization") != "Bearer good":
                self.send_response(401)
                self.end_headers()
                return
            if sid % 7 == 0:                      # 空包
                payload = {"total": 0, "items": []}
            elif sid % 50 == 0 and page == 1:     # 限流一次，要求客户端重试
                hits["429"] += 1
                if hits["429"] <= 2:
                    self.send_response(429)
                    self.end_headers()
                    return
                payload = {"total": 2, "items": [{"tool_name": "bash"}] * args.page_size}
            elif sid % 5 == 0:                    # 两页
                if page == 1:
                    payload = {"items": [{"tool_name": "bash", "prompt_tokens": 10}] * args.page_size,
                               "total": args.page_size + 1}
                else:
                    payload = {"items": [{"tool_name": "http_request", "prompt_tokens": 5}], "total": 1}
            else:
                payload = {"items": [{"tool_name": "bash", "prompt_tokens": 3}], "total": 1}
            data = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    with Server(("127.0.0.1", 0), Handler) as srv:
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        tmp = Path(tempfile.mkdtemp())
        args = _fetch_ns(base=f"http://127.0.0.1:{port}", page_size=4, token="good",
                         limit=100, timeout=5, start=1, end=100, out=str(tmp))

        ok = True

        def check(name, cond, extra=""):
            nonlocal ok
            ok = ok and bool(cond)
            print(f"  {'✅' if cond else '❌'} {name}{'' if cond else '  ' + extra}")

        code = cmd_fetch(args)
        serial = (tmp / "raw" / "1.json")
        check("抓取成功退出", code == 0, f"exit={code}")
        check("非空样本落盘", serial.is_file())
        rec = json.loads(serial.read_text()) if serial.is_file() else {}
        check("单页 session 正常", rec.get("items") and len(rec["items"]) == 1, str(rec.get("items"))[:80])
        rec5 = json.loads((tmp / "raw" / "5.json").read_text())
        check("分页被合并", len(rec5["items"]) == args.page_size + 1, f"items={len(rec5['items'])}")
        check("空包不落盘", not (tmp / "raw" / "7.json").exists())
        check("429 被重试", hits["429"] >= 1 and (tmp / "raw" / "50.json").is_file())
        index = [json.loads(x) for x in (tmp / "index.jsonl").read_text().splitlines()]
        check("index 覆盖全部 id", len(index) == 100, f"{len(index)}")

        args.raw = str(tmp / "raw")
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cmd_schema(args)
            code |= cmd_report(args)
        out = buf.getvalue()
        check("schema 归出 tool_name", "tool_name" in out)
        check("report 认到 token 字段", "prompt_tokens" in out)
        check("report 无异常", code == 0)

        packed = tmp / "all.jsonl.gz"
        args.pack = "all.jsonl.gz"
        cmd_fetch(args)
        check("--pack 生成单个文件", packed.is_file() and packed.stat().st_size > 0)
        with gzip.open(packed, "rt", encoding="utf-8") as fh:
            rows = [json.loads(x) for x in fh if x.strip()]
        check("pack 内容与非空样本一致", len(rows) == len(list((tmp / "raw").glob("*.json"))))

        bad = _fetch_ns(**{**vars(args), "token": "nope"})
        check("坏 token 直接退出", cmd_fetch(bad) == 3)

    print("✅ 自检通过" if ok else "❌ 自检失败")
    return 0 if ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="抓平台 LLM 会话日志做复盘")
    ap.add_argument("--selftest", action="store_true", help="本地假平台自检（不联网）")
    sub = ap.add_subparsers(dest="cmd")

    f = sub.add_parser("fetch", help="抓 id 区间")
    f.add_argument("--agent", default="61109", help="agent id（URL 里的那个）")
    f.add_argument("--start", type=int, required=True, help="起始 session id")
    f.add_argument("--end", type=int, required=True, help="结束 session id（含）")
    f.add_argument("--since", default="2026-12-08T15:03:06.000Z", help="from")
    f.add_argument("--until", default="2026-12-08T16:22:33.000Z", help="to")
    f.add_argument("--out", default="sessions", help="输出目录")
    f.add_argument("--base", default=os.environ.get("TSEC_ORIGIN", DEFAULT_BASE))
    f.add_argument("--token", default="", help="JWT（默认读 TSEC_JWT）")
    f.add_argument("--cookie", default="")
    f.add_argument("--referer", default="")
    f.add_argument("--page-size", type=int, default=50)
    f.add_argument("--max-pages", type=int, default=20)
    f.add_argument("--concurrency", type=int, default=8)
    f.add_argument("--timeout", type=float, default=30.0)
    f.add_argument("--limit", type=int, default=0, help="只抓前 N 个（先试水）")
    f.add_argument("--pack", default="", help="额外打包成一个 jsonl.gz（给 agent 分析用）")

    s = sub.add_parser("schema", help="归纳字段路径")
    s.add_argument("raw")
    s.add_argument("--limit", type=int, default=60)

    r = sub.add_parser("report", help="粗分析")
    r.add_argument("raw")

    args = ap.parse_args(argv)
    if args.selftest:
        return _selftest()
    if args.cmd == "fetch":
        return cmd_fetch(args)
    if args.cmd == "schema":
        return cmd_schema(args)
    if args.cmd == "report":
        return cmd_report(args)
    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
