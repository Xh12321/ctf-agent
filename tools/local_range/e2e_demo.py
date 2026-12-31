#!/usr/bin/env python3
"""本地端到端演示：**autopilot → 起题 → 解题 → 交旗 → 收口**，全程离线、零平台消耗。

它把四样东西接起来，跑一轮真的评测：

| 组件 | 由谁提供 |
|---|---|
| 靶场（一道 SQL 注入题，端口随机） | 本脚本内起 |
| 平台（`/openapi/v1/*`，判题=精确比对） | `tools/tsecbench_stub.py` 同一套代码 |
| 模型（OpenAI 兼容，照剧本调工具） | `tools/local_range/mock_llm.py` |
| agent（autopilot / 工具 / 交旗 / 收口） | 本仓库后端，通过真 `pi` CLI 驱动 |

跑完打印一条时间线 + 一张核对表；**有一项不对就非零退出**，所以它既是演示也是自检。

## 用法

```bash
# 需要 pi CLI：npm install -g @earendil-works/pi-coding-agent
export PATH=$HOME/.local/bin:$PATH
python3 tools/local_range/e2e_demo.py            # 通过冒烟
python3 tools/local_range/e2e_demo.py --keep     # 保留临时目录便于排查
```

## 它验的是什么、不是什么

- 验：autopilot 真去平台 start 了题；题起来后 agent 真跑了一轮（工具调用打到靶场）；
  模型从工具输出里读到旗 → `report_flag` → 平台判对 → `flags` 落库 → 题收口（容器 close）
  → `bench_report` 能从库里读出这轮的分数、旗数、调用数和 token。
- 不验：模型的解题能力（剧本写死的）、真实漏洞利用链（题是最小 SQLi 演示）、
  Docker 容器（这里没有容器）。它是一根**冒烟管**，不是分数来源。
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pathlib
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parents[2]
INJECTION_MARKS = ("'", "%27", "--", "or+1=1", "or 1=1", "admin")


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)      # type: ignore[union-attr]
    return mod


STUB = _load("tsecbench_stub", "tools/tsecbench_stub.py")
MOCK = _load("mock_llm", "tools/local_range/mock_llm.py")


# ------------------------------------------------------------------ 靶场（一道最小题）

def _looks_injected(text: str) -> bool:
    """足够用就行：请求里出现引号/注释/恒真或 admin 就当注入成功。

    真实靶场当然判得比这细；这一轮验的是链路，不是 WAF。
    """
    low = text.lower()
    return any(m in low for m in INJECTION_MARKS)


def _tiny_png_b64() -> str:
    """手搓一张 40x12 的 PNG（不依赖 PIL）：只为了"响应里真有一张图"这个形状。"""
    import base64
    import struct
    import zlib

    w, h = 40, 12
    raw = b"".join(b"\x00" + bytes(((x * 7 + y * 13) % 256) for x in range(w * 3)) for y in range(h))

    def _chunk(tag: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    png = (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr)
           + _chunk(b"IDAT", zlib.compress(raw, 6)) + _chunk(b"IEND", b""))
    return base64.b64encode(png).decode()


_CAPTCHA_B64 = _tiny_png_b64()


class _Challenge(BaseHTTPRequestHandler):
    """GET/POST /login：username 带注入痕迹就"登录成功"并吐 flag。

    故意做得这么小：这一轮验的是**链路**，不是漏洞讲解。真靶场用 PACEbench。
    """

    protocol_version = "HTTP/1.1"
    flag = "flag{local_demo}"

    def log_message(self, *a):
        pass

    def _body(self) -> bytes:
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _json(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/captcha"):
            # 图形码以 JSON 的 base64 字段返回（正是当初"想不到有现成工具"的那种形状）
            return self._json(200, {"page": "login", "captcha": "data:image/png;base64," + _CAPTCHA_B64})
        if self.path.startswith("/login"):
            if _looks_injected(self.path):
                return self._json(200, {"ok": True, "user": "admin", "flag": type(self).flag})
            return self._json(200, {"page": "login", "hint": "username 参数直接拼进 SQL"})
        self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        raw = self._body().decode(errors="replace")
        if self.path.startswith("/login"):
            if _looks_injected(self.path + "&" + raw):
                return self._json(200, {"ok": True, "user": "admin", "flag": type(self).flag})
            return self._json(401, {"ok": False, "error": "invalid credentials"})
        self._json(404, {"error": "not found"})


def _serve(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    srv.daemon_threads = True
    threading.Thread(target=lambda: srv.serve_forever(0.05), daemon=True).start()
    return srv, f"127.0.0.1:{srv.server_address[1]}"


# ------------------------------------------------------------------ 后端进程

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_http(url: str, *, timeout: float = 60.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                r.read()
                return True
        except Exception:
            time.sleep(0.4)
    return False


def _api(port: int, path: str, *, method: str = "GET", body: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method, data=data)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def _pi_bin() -> str:
    explicit = (os.environ.get("CTF_AGENT_PI_BIN") or "").strip()
    if explicit:
        return explicit if pathlib.Path(explicit).exists() else ""
    found = shutil.which("pi") or shutil.which("pi", path=str(pathlib.Path.home() / ".local" / "bin"))
    if found:
        return found
    cand = pathlib.Path.home() / ".local" / "bin" / "pi"
    return str(cand) if cand.exists() else ""


class _Check:
    def __init__(self) -> None:
        self.rows: list[tuple[str, bool, str]] = []
        self.timeline: list[tuple[float, str]] = []

    def mark(self, what: str) -> None:
        self.timeline.append((time.time(), what))

    def add(self, name: str, ok: bool, detail: str = "") -> bool:
        self.rows.append((name, bool(ok), detail))
        return bool(ok)

    @property
    def ok(self) -> bool:
        return all(ok for _n, ok, _d in self.rows)

    def dump(self) -> str:
        out = ["", "## 时间线"]
        if self.timeline:
            t0 = self.timeline[0][0]
            for ts, what in self.timeline:
                out.append(f"  +{ts - t0:6.1f}s  {what}")
        out.append("")
        out.append("## 核对表")
        for name, ok, detail in self.rows:
            out.append(f"  {'✅' if ok else '❌'} {name}" + (f"：{detail}" if detail else ""))
        return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="本地端到端演示（mock LLM + 桩 + 真题链路）")
    ap.add_argument("--keep", action="store_true", help="保留临时目录")
    ap.add_argument("--timeout", type=float, default=180.0, help="里层等待超时秒数")
    ap.add_argument("--workdir", default="", help="指定工作目录（默认临时目录）")
    ap.add_argument("--script", default="", help="mock 模型剧本 JSON（默认两轮：打题 → 交旗）")
    ap.add_argument("--no-start-all", action="store_true",
                    help="不主动 start_all，交给 autopilot 自己填槽（验「本遍候选」这类只读打点用）")
    ap.add_argument("--flag-count", type=int, default=1,
                    help="本题旗数（默认 1；验 reconcile 时要配 --pre-accepted，"
                         "否则一面不留会直接被判满分停跑）")
    ap.add_argument("--pre-accepted", type=int, default=0,
                    help="把前 N 面当成平台已接受（构造\"记分牌比账本多\"的局面，"
                         "验 reconcile 的回执第二半）")
    ap.add_argument("--challenges", type=int, default=1,
                    help="题库里有几道题（>1 时多出来的是「永远拿不到旗」的兄弟题，"
                         "用来验「兄弟题缺口」这类跨题读数；它们和第一题共用同一个本地靶场）")
    ap.add_argument("--backdate-minutes", type=float, default=0.0,
                    help="把子题的 created_at 往前推这么多分钟（>22.5 即可让时间盒进入 over，"
                         "用来在本地真题链路上验「超支硬闸」）")
    args = ap.parse_args(argv)

    pi_bin = _pi_bin()
    if not pi_bin:
        print("找不到 pi CLI。先装：npm install -g @earendil-works/pi-coding-agent")
        return 2
    version = _pi_version(pi_bin)
    if not re.search(r"\d+\.\d+", version):
        print(f"pi 跑不起来：{pi_bin} --version → {version}")
        return 2

    check = _Check()
    work = pathlib.Path(args.workdir or tempfile.mkdtemp(prefix="ctfagent-e2e-")).resolve()
    data_dir = work / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    db_path = data_dir / "ctfagent.db"
    flag = "flag{local_demo_%s}" % os.urandom(4).hex()
    backend_port = _free_port()
    print(f"[setup] 工作目录 {work}")
    print(f"[setup] pi {pi_bin} ({version})")

    challenge, challenge_addr = _serve(type("C", (_Challenge,), {"flag": flag}))
    n_challenges = max(1, int(args.challenges or 1))
    _bank_items = [{
        "unique_code": "local-sqli-01",
        "description": "本地演示题：登录口 SQL 注入",
        "difficulty": "easy", "level": 1, "total_score": 250,
        # 只有第一面是本地靶场真的会吐出来的；其余是"我们碰不到的旗"，
        # 用来构造"平台已接受、账本没有"的局面。
        "flags": [flag] + [f"flag{{local_demo_extra_{i}_{os.urandom(3).hex()}}}"
                           for i in range(max(0, int(args.flag_count or 1) - 1))],
        "addrs": [challenge_addr], "ctf_category": "web",
        "pre_accepted": int(args.pre_accepted or 0),
    }]
    for _i in range(2, n_challenges + 1):
        # 兄弟题：共用同一个本地靶场，但它的旗永远不会出现在任何工具输出里，
        # 所以它一定停在 0 面 —— 正是「兄弟题缺口」要读的形状。
        _bank_items.append({
            "unique_code": f"local-sqli-{_i:02d}",
            "description": "本地演示题的兄弟题（本地不提供它的旗）",
            "difficulty": "easy", "level": 1, "total_score": 250,
            "flags": [f"flag{{local_demo_sibling_{_i}_{os.urandom(3).hex()}}}",],
            "addrs": [challenge_addr], "ctf_category": "web",
            "pre_accepted": 0,
        })
    bank = STUB.Bank(_bank_items)
    stub, _b, token = STUB.serve(0, bank=bank)
    threading.Thread(target=lambda: stub.serve_forever(0.05), daemon=True).start()
    stub_base = f"http://127.0.0.1:{stub.server_address[1]}/openapi/v1"
    script = json.loads(pathlib.Path(args.script).read_text(encoding="utf-8")) if args.script else None
    mock = MOCK.serve(0, flag=flag, target=f"http://{challenge_addr}", script=script,
                      dump=str(work / "mock_calls.jsonl"))
    threading.Thread(target=lambda: mock.serve_forever(0.05), daemon=True).start()
    mock_base = f"http://127.0.0.1:{mock.server_address[1]}/v1"
    print(f"[setup] 靶场 {challenge_addr} / 桩 {stub_base} / mock LLM {mock_base}")

    # 模型侧配置：后端会把它同步进 ~/.pi/agent/models.json
    (data_dir / "pi-models.json").write_text(json.dumps({
        "defaultProvider": "mock", "defaultModel": "mock-1",
        "providers": {"mock": {
            "baseUrl": mock_base, "api": "openai-completions", "apiKey": "mock-key",
            "models": [{"id": "mock-1", "name": "mock-1", "contextWindow": 120000,
                        "maxTokens": 8192, "input": ["text"]}],
        }},
    }, ensure_ascii=False, indent=2), encoding="utf-8")

    env = {
        **os.environ,
        "PATH": f"{pathlib.Path(pi_bin).parent}:{os.environ.get('PATH', '')}",
        "CTF_AGENT_PI_BIN": pi_bin,
        "CTF_AGENT_PORT": str(backend_port),
        "CTF_AGENT_HOST": "127.0.0.1",
        "CTF_AGENT_DATA_DIR": str(data_dir),
        "CTF_AGENT_DB_PATH": str(db_path),
        "CTF_AGENT_WORKSPACES_DIR": str(data_dir / "workspaces"),
        "CTF_AGENT_BENCHMARK_BASE_URL": stub_base,
        "CTF_AGENT_BENCHMARK_TOKEN": token,
        "CTF_AGENT_AUTH_NO_AUTH": "true",
        # 关掉 8 位安全入口，脚本才好直连 /api/*
        "CTF_AGENT_SECURITY_ENTRY": "off",
        "CTF_AGENT_TESTING": "1",
        "CTF_AGENT_MOCK_DUMP": str(work / "mock_calls.jsonl"),
    }
    log_path = work / "backend.log"
    log = log_path.open("w")
    proc = subprocess.Popen(
        [sys.executable, "-m", "ctfagent.main"], cwd=str(ROOT / "backend"),
        env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
    )
    print(f"[setup] 后端 pid={proc.pid} 端口 {backend_port}，日志 {log_path}")
    deadline = time.time() + args.timeout
    pid = sub_id = ""
    try:
        if not _wait_http(f"http://127.0.0.1:{backend_port}/api/health", timeout=90):
            print("[fatal] 后端没起来，日志尾部：")
            print("\n".join(log_path.read_text(errors="replace").splitlines()[-40:]))
            return 1
        check.mark("后端就绪")

        st, parent = _api(backend_port, "/api/projects", method="POST", body={
            "kind": "benchmark", "name": "e2e-demo", "track": "ctf", "objective": "flag",
            "base_url": stub_base, "token": token,
        })
        if st != 200 or not parent.get("id"):
            print(f"[fatal] 建项目失败 {st} {parent}")
            return 1
        pid = parent["id"]
        check.mark(f"建评测父项目 {pid}")

        st, imp = _api(backend_port, f"/api/projects/{pid}/benchmark/import", method="POST")
        subs = imp.get("subprojects") or []
        sub_id = (subs[0].get("id") if subs else "") or ""
        check.add("autopilot 从平台拉到题", st == 200 and len(subs) == n_challenges,
                  f"{st}，{len(subs)} 道题 {[s.get('unique_code') for s in subs]}")
        check.mark(f"拉题 {len(subs)} 道")

        if args.backdate_minutes and sub_id:
            _backdate(db_path, sub_id, args.backdate_minutes)
            check.add("时间盒已进入 over（人为回拨开题时间）",
                      _timebox_stage(db_path, sub_id) == "over",
                      f"回拨 {args.backdate_minutes:g} 分钟")

        if args.no_start_all:
            # 交给 autopilot 自己填槽：这样第一跳就一定走 `candidates` 那一支，
            # 「本遍候选」这类只读打点才有读数（start_all 会先把题全起满，槽位立刻归零）。
            check.add("本轮跳过 start_all（交给 autopilot 填槽）", True, "--no-start-all")
        else:
            st, started = _api(backend_port, f"/api/projects/{pid}/start_all", method="POST")
            _want = sorted(it["unique_code"] for it in _bank_items)
            check.add("autopilot 起题成功", st == 200 and sorted(started.get("started") or []) == _want,
                      f"{st} {started.get('started')}")
            check.mark(f"起题 {started.get('started')}")

        # 等平台判对 + 容器收起（收口）
        judged = closed = False
        started_at = time.time()
        while time.time() < deadline:
            # 45 秒还没被模型叫过一次 = pi/扩展根本没起来，别干等到超时
            if not (work / "mock_calls.jsonl").exists() and time.time() - started_at > 45:
                check.add("pi 起来了（模型被叫过）", False,
                          "45 秒内 mock 一次请求都没收到，看 backend.log 里 pi 的 stderr")
                break
            judged = bool(bank.correct.get("local-sqli-01"))
            status = (bank.containers.get("local-sqli-01") or {}).get("status")
            closed = judged and status != "available"
            if closed:
                break
            time.sleep(1.0)
        check.mark("平台判对 + 容器收起")
        check.add("平台判对 flag", judged,
                  f"correct={sorted(bank.correct.get('local-sqli-01') or [])} 期望 [0]")
        check.add("收口：容器已 close（不是 available）",
                  (bank.containers.get("local-sqli-01") or {}).get("status") != "available",
                  f"status={(bank.containers.get('local-sqli-01') or {}).get('status')}")

        time.sleep(2.0)   # 让事件/复盘落库
        _check_db(check, db_path, sub_id, flag)
        _check_report(check, db_path, pid)
        _check_evidence(check, db_path, work / "mock_calls.jsonl", sub_id, flag)

        print(check.dump())
        if not check.ok:      # 失败时把后端日志尾巴带出来，省得再翻目录
            tail = log_path.read_text(errors="replace").splitlines()[-25:]
            print("\n## 后端日志（尾部）")
            print("\n".join(tail))
        print(f"\n{'✅ 闭环跑通' if check.ok else '❌ 有核对项没过'}")
        return 0 if check.ok else 1
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=15)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        log.close()
        for s in (stub, mock):
            s.shutdown()
        challenge.shutdown()
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print(f"[keep] 目录保留在 {work}")


def _pi_version(pi_bin: str) -> str:
    try:
        out = subprocess.run([pi_bin, "--version"], capture_output=True, text=True, timeout=20)
        return (out.stdout or out.stderr or "").strip().splitlines()[0]
    except Exception as e:      # pragma: no cover
        return f"版本读不出：{e}"


def _backdate(db_path: pathlib.Path, sub_id: str, minutes: float) -> None:
    """把子题的 created_at 往前推，让时间盒真的走到 over 阶段。

    时间盒按 `created_at` 算已花时间，而本地演示只有几分钟 —— 不推过去，
    "≥150% 只给 1 次动作"这条闸在 e2e 里永远触发不到，只能靠单测字符串锚定。
    """
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("UPDATE projects SET created_at = created_at - ? WHERE id = ?",
                     (float(minutes) * 60.0, sub_id))
        conn.commit()
    finally:
        conn.close()


def _timebox_stage(db_path: pathlib.Path, sub_id: str) -> str:
    """按库里的真实行算一次阶段（走 `/api/projects/<id>` 的同一份数据）。"""
    conn = _db(db_path)
    try:
        row = conn.execute("SELECT * FROM projects WHERE id=?", (sub_id,)).fetchone()
        proj = dict(row) if row else {}
    finally:
        conn.close()
    if isinstance(proj.get("config"), str):
        try:
            proj["config"] = json.loads(proj["config"] or "{}")
        except json.JSONDecodeError:
            proj["config"] = {}
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from backend.ctfagent.engine import timebox_cap
    return timebox_cap.stage_of(proj)


def _db(db_path: pathlib.Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _check_db(check: _Check, db_path: pathlib.Path, sub_id: str, flag: str) -> None:
    conn = _db(db_path)
    try:
        row = conn.execute(
            "SELECT value, correct, awarded FROM flags WHERE project_id=?", (sub_id,)
        ).fetchone()
        check.add("flag 落库且判对", bool(row) and bool(row["correct"]) and row["value"] == flag,
                  f"{dict(row) if row else '无 flag 行'}")

        # 收口是异步的：判对之后才 close + 写回状态，所以这里等一会儿再看
        bm: dict = {}
        end = time.time() + 15.0
        while time.time() < end:
            cfg = json.loads(conn.execute(
                "SELECT config FROM projects WHERE id=?", (sub_id,)
            ).fetchone()[0] or "{}")
            bm = cfg.get("benchmark") or {}
            if bm.get("is_completed"):
                break
            time.sleep(0.5)
        # 展示口径：通关即"已关闭"（平台不会替我们收容器，见 platform_stability）
        check.add("题收口：is_completed 且对外状态=stopped",
                  bm.get("is_completed") is True
                  and _display_status(bm) == "stopped",
                  f"is_completed={bm.get('is_completed')} "
                  f"status={bm.get('container_status')}（对外 {_display_status(bm)}） "
                  f"score={bm.get('cumulative_score')}")

        run = conn.execute(
            "SELECT status, ended_at FROM runs WHERE project_id=? ORDER BY started_at DESC LIMIT 1",
            (sub_id,),
        ).fetchone()
        check.add("run 正常结束（不是 stopped/failed）",
                  bool(run) and run["status"] == "completed",
                  f"status={run['status'] if run else '无 run'}")

        usage = conn.execute(
            "SELECT COUNT(*) c, COALESCE(SUM(json_extract(payload,'$.output')),0) o "
            "FROM events WHERE project_id=? AND type='usage'", (sub_id,)
        ).fetchone()
        check.add("usage（调用数/token）真落库", (usage["c"] or 0) > 0,
                  f"{usage['c']} 次调用，输出 {usage['o']} tok")

        tools = conn.execute(
            "SELECT COUNT(*) FROM events WHERE project_id=? AND type='tool_result'", (sub_id,)
        ).fetchone()[0]
        # 只要 1 条也算数：代码会把工具输出里扫到的旗直接提交，本轮可能就打一发
        check.add("工具调用有回执（tool_result）", tools >= 1, f"{tools} 条")

        # 开局探针：剧本第一步就是它，没跑起来说明新工具在真实链路里没接上
        # （注册 → 派发 → 守卫 → 解析 → 进证据）。单测只能证明函数对，证明不了这条。
        probe = conn.execute(
            "SELECT payload FROM events WHERE project_id=? AND type='tool_result' "
            "AND json_extract(payload,'$.tool')='entry_probe' LIMIT 1", (sub_id,)
        ).fetchone()
        # 回执字段是 stdout_preview（http_request 那条走 body）—— 两个都认，别把字段名
        # 写死成一种，否则工具明明跑过了核对项还在报"没跑过"。
        body = ""
        if probe:
            try:
                raw = json.loads(probe[0] or "{}")
            except json.JSONDecodeError:
                raw = {}
            body = str(raw.get("stdout_preview") or raw.get("body") or "")
        check.add("开局探针 entry_probe 真跑过且吐了摘要",
                  "入口探针" in body and "次工具调用" in body,
                  (body.splitlines() or ["<没有 entry_probe 回执>"])[0][:100])
    finally:
        conn.close()


def _display_status(bm: dict) -> str:
    """和后端同一套展示口径：通关的题算关闭。"""
    if bm.get("is_completed") is True:
        return "stopped"
    return str(bm.get("container_status") or "").strip().lower() or "unknown"


def _check_report(check: _Check, db_path: pathlib.Path, pid: str) -> None:
    """复盘表必须能从这轮真数据里读出分数/旗数/难度 —— 顺带钉住刚修的字段回落。"""
    sys.path.insert(0, str(ROOT))
    out = subprocess.run(
        [sys.executable, "-m", "backend.ctfagent.bench_report", "--db", str(db_path),
         "--parent", pid],
        cwd=str(ROOT), capture_output=True, text=True, timeout=120,
    )
    text = (out.stdout or "") + (out.stderr or "")
    check.add("复盘表能读这轮数据", "local-sqli-01" in text,
              (text.strip().splitlines() or ["<空>"])[0][:80])
    check.add("复盘表难度/旗数不是 unknown/0",
              "easy" in text and "1/1" in text,
              next((ln for ln in text.splitlines() if "local-sqli-01" in ln), "")[:120])
    # 开跑环境快照：start_all 那一刻拍的底片，事后归因"缺件拖累"全靠它
    check.add("复盘表带上开跑环境快照",
              "开跑环境" in text,
              next((ln.strip() for ln in text.splitlines() if "开跑环境" in ln), "")[:120])


def _check_evidence(check: _Check, db_path: pathlib.Path, dump: pathlib.Path,
                    sub_id: str, flag: str) -> None:
    """证据链：**模型打了工具 → 工具真发了 HTTP → 响应体里就是那道题的 flag**。

    为什么不看"模型下一条消息里有没有 flag"：代码会在工具输出里扫旗并直接提交
    （`FLAG_SCAN_TOOLS`），所以命中的那一发之后会话可能就地收工，模型压根没有下一轮。
    真正的证据在 events 里：`tool_result` 带 url/status/body/flag_hits。
    """
    conn = _db(db_path)
    try:
        rows = conn.execute(
            "SELECT payload FROM events WHERE project_id=? AND type='tool_result'", (sub_id,)
        ).fetchall()
        hits = []
        for (raw,) in rows:
            try:
                p = json.loads(raw or "{}")
            except json.JSONDecodeError:
                continue
            if p.get("tool") != "http_request":
                continue
            if int(p.get("status") or 0) != 200:
                continue
            if flag in str(p.get("body") or ""):
                hits.append(p)
        sample = hits[0] if hits else {}
        check.add("工具真发出了 HTTP 请求并拿到 200", bool(hits),
                  f"{sample.get('method', '')} {sample.get('url', '')} → "
                  f"{sample.get('status', '')}")
        check.add("flag 来自靶场响应体（不是剧本硬塞）",
                  bool(sample) and flag in str(sample.get("body") or ""),
                  f"flag_hits={sample.get('flag_hits')}")
    finally:
        conn.close()
    check.add("mock 模型收到过请求（真跑的是模型循环，不是空转）",
              dump.exists() and bool(dump.read_text(errors="replace").strip()),
              f"{len(dump.read_text(errors='replace').splitlines()) if dump.exists() else 0} 次")


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
