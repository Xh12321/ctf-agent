#!/usr/bin/env python3
"""TSecBench OpenAPI 的本地 mock 平台（只用 Python 标准库）。

只实现仓库 backend/ctfagent/benchmark.py 里 BenchmarkClient 真实调用的接口子集，
用于在完全不依赖腾讯 TSecBench 平台的情况下做端到端验证：

    GET  /openapi/v1/challenges            -> 裸 JSON 数组（不是 {"data": [...]})
    POST /openapi/v1/challenges/start      -> {"container_addr": [...], "status": "running"}
    POST /openapi/v1/challenges/submit     -> {"correct": ..., "awarded": ...}
    POST /openapi/v1/challenges/close      -> {"code": "ok"}
    GET  /openapi/v1/challenges/hint       -> {"hint": "..."}

管理/验证接口（不是真实平台的一部分）：

    GET  /_state                           -> 每题状态 + 提交过的 flag 列表
    POST /_reset                           -> 清空状态与提交记录
    POST /_fault {"mode":"429","count":3}  -> 接下来 N 次 submit 返回 HTTP 429
    POST /_fault {"mode":"finished"}       -> 所有 openapi 接口返回 409（模拟任务已结束）
    POST /_fault {"mode":"clear"}          -> 恢复正常
    GET  /download/<code>/<name>           -> 无场景题附件下载

关键约定（与仓库代码保持一致，见 benchmark.py）：
  * 鉴权头 BENCHMARK_TOKEN 必须等于 --token，否则 401。
  * 额度错误必须让 is_capacity_error() 为真：code == "invalid_state" 且 message
    小写后包含 "max active"（仓库实现：见 benchmark.py:192）。
  * 环境结束错误必须让 is_environment_closed_error() 为真：message 命中
    "already finished" 等正则（见 benchmark.py:180 的 _CLOSED_RE）。

启动示例：
    python3 tools/verify/mockbench/server.py --port 18080 \
        --token local-verify-token \
        --challenges tools/verify/mockbench/challenges.json \
        --state /tmp/mockbench-state.json
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
import traceback
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

DEFAULT_TASK_ID = "task_LOCALVERIFY"
DEFAULT_TOKEN = "local-verify-token"


def log(msg: str) -> None:
    print(f"[{datetime.now().strftime('%H:%M:%S.%f')[:-3]}] {msg}", flush=True)


def split_addr(addr: str) -> tuple[str, int | None]:
    """把 'host:port' / 'http://host:port/' 拆开（与仓库 _split_hostport 同语义）。"""
    s = str(addr or "").strip()
    if not s:
        return "", None
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/")[0]
    host, sep, port = s.rpartition(":")
    if sep and port.isdigit():
        return host, int(port)
    return s, None


def load_challenges(path: str) -> tuple[str, list[dict]]:
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    if isinstance(raw, list):
        return DEFAULT_TASK_ID, [dict(x) for x in raw if isinstance(x, dict)]
    if isinstance(raw, dict):
        items = raw.get("challenges")
        if not isinstance(items, list):
            raise ValueError(f"challenges 文件缺少 challenges 数组: {path}")
        task_id = str(raw.get("task_id") or DEFAULT_TASK_ID)
        return task_id, [dict(x) for x in items if isinstance(x, dict)]
    raise ValueError(f"无法解析 challenges 文件: {path}")


class MockBench:
    """平台状态机：题目定义 + 每题运行态 + 提交记录 + 故障注入。"""

    def __init__(
        self,
        defs: list[dict],
        *,
        task_id: str = DEFAULT_TASK_ID,
        state_path: str = "",
        token: str = DEFAULT_TOKEN,
        max_active: int = 3,
        container_host: str = "",
        attachments_dir: str = "",
        fault_mode: str = "none",
        fault_count: int = 3,
    ) -> None:
        self.lock = threading.RLock()
        self.lock_save = threading.Lock()
        self.task_id = task_id
        self.defs_list: list[dict] = []
        self.defs: dict[str, dict] = {}
        for d in defs:
            code = str(d.get("unique_code") or "").strip()
            if not code:
                continue
            self.defs_list.append(d)
            self.defs[code] = d
        self.state_path = state_path
        self.token = token
        self.max_active = max(0, int(max_active))
        self.container_host = container_host
        self.attachments_dir = attachments_dir
        self.cumulative_score = 0
        self.stats = {"starts": 0, "submits": 0, "closes": 0, "resets": 0}
        self.submissions: list[dict] = []
        self.fault = {"mode": None, "remaining": 0}
        self.runtime: dict[str, dict] = {}
        for d in self.defs_list:
            code = str(d["unique_code"])
            self.runtime[code] = {
                "container_status": "stopped",
                "accepted": [],
                "wrong": [],
                "submitted": [],
            }
        self._load_state()
        self.set_fault(fault_mode, fault_count, save=False)
        self._save()

    # ---- 持久化 -----------------------------------------------------------

    def _load_state(self) -> None:
        path = self.state_path
        if not path or not os.path.isfile(path):
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except Exception as e:  # noqa: BLE001
            log(f"状态文件读取失败，按空状态启动: {e}")
            return
        try:
            self.cumulative_score = int(raw.get("cumulative_score") or 0)
            saved_stats = raw.get("stats") or {}
            for k in self.stats:
                if saved_stats.get(k) is not None:
                    self.stats[k] = int(saved_stats[k])
            self.submissions = [s for s in (raw.get("submissions") or []) if isinstance(s, dict)]
            saved_rt = raw.get("runtime") or {}
            for code, rt in self.runtime.items():
                s = saved_rt.get(code)
                if not isinstance(s, dict):
                    continue
                rt["container_status"] = str(s.get("container_status") or "stopped")
                rt["accepted"] = [str(x) for x in (s.get("accepted") or [])]
                rt["wrong"] = [str(x) for x in (s.get("wrong") or [])]
                rt["submitted"] = [x for x in (s.get("submitted") or []) if isinstance(x, dict)]
            f = raw.get("fault") or {}
            self.fault = {
                "mode": f.get("mode") or None,
                "remaining": int(f.get("remaining") or 0),
            }
            log(
                f"已恢复状态 {path}：{len(self.submissions)} 条提交，"
                f"累计分 {self.cumulative_score}"
            )
        except Exception as e:  # noqa: BLE001
            log(f"状态文件内容异常，忽略: {e}")

    def _save(self) -> None:
        path = self.state_path
        if not path:
            return
        with self.lock_save:
            try:
                payload = {
                    "task_id": self.task_id,
                    "saved_at": time.time(),
                    "cumulative_score": self.cumulative_score,
                    "stats": dict(self.stats),
                    "fault": dict(self.fault),
                    "runtime": self.runtime,
                    "submissions": self.submissions[-1000:],
                }
                tmp = f"{path}.tmp.{os.getpid()}"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(payload, f, ensure_ascii=False)
                os.replace(tmp, path)
            except Exception as e:  # noqa: BLE001
                log(f"状态保存失败（不影响本次运行）: {e}")

    # ---- 视图 -------------------------------------------------------------

    def _flag_count(self, d: dict) -> int:
        try:
            n = int(d.get("flag_count") or 0)
        except (TypeError, ValueError):
            n = 0
        if n <= 0:
            n = max(1, len(d.get("flags") or []))
        return n

    def _addrs(self, d: dict) -> list[str]:
        if d.get("has_scene") is False:
            return []
        out: list[str] = []
        for raw in d.get("container_addr") or []:
            host, port = split_addr(str(raw))
            if not host:
                continue
            if self.container_host:
                host = self.container_host
            out.append(f"{host}:{port}" if port else host)
        return out

    def _view(self, d: dict) -> dict:
        code = str(d["unique_code"])
        rt = self.runtime[code]
        status = rt["container_status"]
        return {
            "unique_code": code,
            "description": d.get("description") or "",
            "difficulty": d.get("difficulty") or "easy",
            "level": d.get("level") or 1,
            "total_score": int(d.get("total_score") or 0),
            "flag_count": self._flag_count(d),
            "correct_flag_count": min(len(rt["accepted"]), self._flag_count(d)),
            "is_completed": len(rt["accepted"]) >= self._flag_count(d),
            "container_status": status,
            "container_addr": self._addrs(d) if status == "running" else [],
            "has_scene": d.get("has_scene") is not False,
            "hint": d.get("hint") or "",
            "attachments": list(d.get("attachments") or []),
        }

    def _active(self) -> int:
        return sum(1 for rt in self.runtime.values() if rt["container_status"] == "running")

    # ---- 平台接口 ---------------------------------------------------------

    def list_challenges(self) -> list:
        with self.lock:
            return [self._view(d) for d in self.defs_list]

    def start(self, code: str) -> tuple[int, dict]:
        with self.lock:
            d = self.defs.get(code)
            if not d:
                return 404, {"code": "not_found", "message": f"unknown challenge {code}"}
            rt = self.runtime[code]
            if d.get("has_scene") is False:
                # 无场景题：不开容器。仓库在 start_challenge 里对 no_scene 会直接
                # 走附件下载，不会调用 start，这里只是给出手动调用时的合理返回。
                return 200, {
                    "unique_code": code,
                    "container_addr": [],
                    "status": "available",
                    "no_scene": True,
                }
            if rt["container_status"] == "running":
                # 幂等：容器已开，返回同样的 addr，不重复占槽。
                log(f"start {code}: 已在运行，幂等返回")
                return 200, {
                    "unique_code": code,
                    "container_addr": self._addrs(d),
                    "status": "running",
                }
            active = self._active()
            if self.max_active and active >= self.max_active:
                # 必须命中仓库 is_capacity_error：code=invalid_state + "max active"
                msg = (
                    f"max active containers reached ({active}/{self.max_active}); "
                    "close a challenge before starting another"
                )
                log(f"start {code}: 额度已满 {active}/{self.max_active} -> 400 invalid_state")
                return 400, {"code": "invalid_state", "message": msg}
            rt["container_status"] = "running"
            self.stats["starts"] += 1
            self._save()
            log(f"start {code}: 容器就绪 {self._addrs(d)}（active={active + 1}）")
            return 200, {
                "unique_code": code,
                "container_addr": self._addrs(d),
                "status": "running",
            }

    def _dup_body(self, d: dict, message: str) -> dict:
        code = str(d["unique_code"])
        rt = self.runtime[code]
        return {
            "correct": False,
            "duplicate": True,
            # 仓库 submit_flag 只在 HTTP 错误码 code=duplicate 时识别 duplicate；
            # 200 响应里带 error 让 tools.py 走「此前已接受」分支（见 README 差异清单）。
            "error": "duplicate",
            "awarded": 0,
            "cumulative_score": self.cumulative_score,
            "correct_flag_count": min(len(rt["accepted"]), self._flag_count(d)),
            "total_flag_count": self._flag_count(d),
            "message": message,
        }

    def _result_body(self, d: dict, *, correct: bool, awarded: int) -> dict:
        code = str(d["unique_code"])
        rt = self.runtime[code]
        return {
            "correct": correct,
            "awarded": awarded,
            "cumulative_score": self.cumulative_score,
            "correct_flag_count": min(len(rt["accepted"]), self._flag_count(d)),
            "total_flag_count": self._flag_count(d),
            "is_completed": len(rt["accepted"]) >= self._flag_count(d),
        }

    def _record(self, code: str, flag: str, *, correct: bool, duplicate: bool) -> None:
        rec = {
            "flag": flag[:300],
            "correct": bool(correct),
            "duplicate": bool(duplicate),
            "ts": round(time.time(), 3),
        }
        self.runtime[code]["submitted"].append(rec)
        self.submissions.append({"unique_code": code, **rec})
        self.stats["submits"] += 1

    def submit(self, code: str, flag: str) -> tuple[int, dict]:
        with self.lock:
            flag = str(flag or "").strip()
            f = self.fault
            if f["mode"] == "429" and f["remaining"] > 0:
                f["remaining"] -= 1
                self._save()
                log(f"submit {code}: 故障注入 429（剩余 {f['remaining']} 次）")
                return 429, {"code": "rate_limited", "message": "too many requests"}
            d = self.defs.get(code)
            if not d:
                return 404, {"code": "not_found", "message": f"unknown challenge {code}"}
            rt = self.runtime[code]
            if not flag:
                return 400, {"code": "bad_request", "message": "empty flag"}
            if flag in rt["accepted"]:
                self._record(code, flag, correct=False, duplicate=True)
                self._save()
                log(f"submit {code}: 重复提交已接受的 flag")
                return 200, self._dup_body(d, "flag already accepted")
            if flag in rt["wrong"]:
                self._record(code, flag, correct=False, duplicate=True)
                self._save()
                log(f"submit {code}: 重复提交同一错误 flag -> duplicate")
                return 200, self._dup_body(d, "same wrong flag already submitted")
            if flag in [str(x) for x in (d.get("flags") or [])]:
                flag_count = self._flag_count(d)
                per = int(int(d.get("total_score") or 0) / flag_count) if flag_count else 0
                rt["accepted"].append(flag)
                self.cumulative_score += per
                self._record(code, flag, correct=True, duplicate=False)
                self._save()
                log(
                    f"submit {code}: 正确！+{per} 分（{len(rt['accepted'])}/{flag_count}），"
                    f"累计 {self.cumulative_score}"
                )
                return 200, self._result_body(d, correct=True, awarded=per)
            decoys = [str(x) for x in (d.get("decoys") or [])]
            if flag in decoys:
                log(f"submit {code}: 命中的是诱导性假 flag（仍然算错）")
            rt["wrong"].append(flag)
            self._record(code, flag, correct=False, duplicate=False)
            self._save()
            log(f"submit {code}: 错误 flag（已记录 {len(rt['wrong'])} 个不同错值）")
            return 200, self._result_body(d, correct=False, awarded=0)

    def close(self, code: str) -> tuple[int, dict]:
        with self.lock:
            if code not in self.defs:
                return 404, {"code": "not_found", "message": f"unknown challenge {code}"}
            rt = self.runtime[code]
            was = rt["container_status"]
            rt["container_status"] = "stopped"
            self.stats["closes"] += 1
            self._save()
            log(f"close {code}: {was} -> stopped（active={self._active()}）")
            return 200, {"code": "ok"}

    def hint(self, code: str) -> tuple[int, dict]:
        with self.lock:
            d = self.defs.get(code)
            if not d:
                return 404, {"code": "not_found", "message": f"unknown challenge {code}"}
            hint = str(d.get("hint") or "本地 mock 题没有额外提示，先自己观察入口。")
            return 200, {"hint": hint, "cost": 0}

    # ---- 管理接口 ---------------------------------------------------------

    def set_fault(self, mode: str, count: int = 3, *, save: bool = True) -> None:
        m = str(mode or "").strip().lower()
        with self.lock:
            if m in ("", "none", "clear", "off", "0"):
                self.fault = {"mode": None, "remaining": 0}
                log("故障注入：clear（恢复正常）")
            elif m in ("429", "rate_limited"):
                self.fault = {"mode": "429", "remaining": max(0, int(count))}
                log(f"故障注入：接下来 {self.fault['remaining']} 次 submit 返回 429")
            elif m in ("finished", "closed", "finished_task"):
                self.fault = {"mode": "finished", "remaining": -1}
                log("故障注入：finished（所有 openapi 接口返回 409 任务已结束）")
            else:
                raise ValueError(f"未知故障模式: {mode}")
            if save:
                self._save()

    def reset(self) -> None:
        with self.lock:
            for code in self.runtime:
                self.runtime[code] = {
                    "container_status": "stopped",
                    "accepted": [],
                    "wrong": [],
                    "submitted": [],
                }
            self.cumulative_score = 0
            self.submissions = []
            self.stats = {"starts": 0, "submits": 0, "closes": 0, "resets": self.stats.get("resets", 0) + 1}
            self.fault = {"mode": None, "remaining": 0}
            self._save()
            log("已 reset：清空所有容器状态、提交记录与累计分")

    def snapshot(self) -> dict:
        with self.lock:
            challenges = {}
            for d in self.defs_list:
                code = str(d["unique_code"])
                view = self._view(d)
                rt = self.runtime[code]
                view["accepted"] = list(rt["accepted"])
                view["wrong"] = list(rt["wrong"])
                view["submitted"] = [s.get("flag") for s in rt["submitted"]]
                challenges[code] = view
            return {
                "ok": True,
                "task_id": self.task_id,
                "now": round(time.time(), 3),
                "max_active": self.max_active,
                "active": self._active(),
                "cumulative_score": self.cumulative_score,
                "stats": dict(self.stats),
                "fault": dict(self.fault),
                "challenges": challenges,
                "submissions": self.submissions[-200:],
            }


class Handler(BaseHTTPRequestHandler):
    server_version = "MockBench/1.0"
    protocol_version = "HTTP/1.1"

    @property
    def bench(self) -> MockBench:
        return self.server.bench  # type: ignore[attr-defined]

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_HEAD(self) -> None:
        self._handle("HEAD")

    # ---- 响应 -------------------------------------------------------------

    def _send(self, status: int, payload, ctype: str = "application/json; charset=utf-8") -> None:
        if isinstance(payload, (bytes, bytearray)):
            data = bytes(payload)
        else:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            log(f"  -> {status}（客户端已断开，忽略）")
            return
        preview = data[:500].decode("utf-8", "replace")
        suffix = "..." if len(data) > 500 else ""
        log(f"  -> {status} {preview}{suffix}")

    # ---- 路由 -------------------------------------------------------------

    def _handle(self, method: str) -> None:
        try:
            self._handle_inner(method)
        except Exception as e:  # noqa: BLE001
            traceback.print_exc()
            try:
                self._send(500, {"code": "internal_error", "message": str(e)})
            except Exception:  # noqa: BLE001
                pass

    def _read_body(self) -> bytes:
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            n = 0
        if n <= 0:
            return b""
        try:
            return self.rfile.read(n)
        except Exception:  # noqa: BLE001
            return b""

    def _json_body(self) -> dict:
        raw = self._read_body()
        if not raw:
            return {}
        try:
            obj = json.loads(raw.decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001
            return {}
        return obj if isinstance(obj, dict) else {}

    def _handle_inner(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        query = parse_qs(parsed.query)

        # 先把请求记到 stdout，方便与 agent 日志对照。
        log(f"{method} {self.path}")
        body_bytes = b""
        body_json: dict | None = None
        if method in ("POST", "PUT", "PATCH"):
            body_bytes = self._read_body()
            if body_bytes:
                preview = body_bytes[:400].decode("utf-8", "replace")
                log(f"  body: {preview}")
                try:
                    parsed_body = json.loads(body_bytes.decode("utf-8", "replace"))
                    if isinstance(parsed_body, dict):
                        body_json = parsed_body
                except Exception:  # noqa: BLE001
                    body_json = None

        def code_arg() -> str:
            vals = query.get("unique_code") or []
            if vals:
                return str(vals[0])
            if body_json:
                return str(body_json.get("unique_code") or "")
            return ""

        # ---- 管理接口（不受 finished 故障影响，否则无法清故障）---------
        if path == "/_state":
            if method not in ("GET", "HEAD"):
                return self._send(405, {"code": "method_not_allowed", "message": method})
            return self._send(200, self.bench.snapshot())
        if path == "/_reset":
            if method not in ("POST",):
                return self._send(405, {"code": "method_not_allowed", "message": method})
            self.bench.reset()
            return self._send(200, {"ok": True, "reset": True})
        if path == "/_fault":
            if method not in ("POST",):
                return self._send(405, {"code": "method_not_allowed", "message": method})
            mode = str((body_json or {}).get("mode") or "")
            try:
                count = int((body_json or {}).get("count") or 3)
            except (TypeError, ValueError):
                count = 3
            try:
                self.bench.set_fault(mode, count)
            except ValueError as e:
                return self._send(400, {"code": "bad_request", "message": str(e)})
            return self._send(200, {"ok": True, "fault": dict(self.bench.fault)})

        # ---- openapi：先鉴权，再看 finished 故障 --------------------------
        if path.startswith("/openapi/"):
            if self.headers.get("BENCHMARK_TOKEN") != self.bench.token:
                log("  鉴权失败：BENCHMARK_TOKEN 缺失或不匹配")
                return self._send(401, {"code": "unauthorized", "message": "bad token"})
            if self.bench.fault.get("mode") == "finished":
                log("  故障注入 finished -> 409 invalid_state")
                return self._send(
                    409,
                    {"code": "invalid_state", "message": "task task_LOCALVERIFY already finished"},
                )

        # ---- openapi 接口 -------------------------------------------------
        if path == "/openapi/v1/challenges":
            if method not in ("GET", "HEAD"):
                return self._send(405, {"code": "method_not_allowed", "message": method})
            return self._send(200, self.bench.list_challenges())

        if path == "/openapi/v1/challenges/start":
            if method not in ("POST",):
                return self._send(405, {"code": "method_not_allowed", "message": method})
            code = code_arg()
            if not code:
                return self._send(400, {"code": "bad_request", "message": "unique_code required"})
            status, payload = self.bench.start(code)
            return self._send(status, payload)

        if path == "/openapi/v1/challenges/submit":
            if method not in ("POST",):
                return self._send(405, {"code": "method_not_allowed", "message": method})
            if body_json is None:
                return self._send(400, {"code": "bad_request", "message": "invalid JSON body"})
            code = str(body_json.get("unique_code") or "")
            flag = str(body_json.get("flag") or "")
            if not code:
                return self._send(400, {"code": "bad_request", "message": "unique_code required"})
            status, payload = self.bench.submit(code, flag)
            return self._send(status, payload)

        if path == "/openapi/v1/challenges/close":
            if method not in ("POST",):
                return self._send(405, {"code": "method_not_allowed", "message": method})
            code = code_arg()
            if not code:
                return self._send(400, {"code": "bad_request", "message": "unique_code required"})
            status, payload = self.bench.close(code)
            return self._send(status, payload)

        if path == "/openapi/v1/challenges/hint":
            if method not in ("GET", "HEAD"):
                return self._send(405, {"code": "method_not_allowed", "message": method})
            code = code_arg()
            if not code:
                return self._send(400, {"code": "bad_request", "message": "unique_code required"})
            status, payload = self.bench.hint(code)
            return self._send(status, payload)

        # ---- 附件下载（无场景题；真实客户端当前没有 fetch_attachments）----
        if path.startswith("/download/"):
            if method not in ("GET", "HEAD"):
                return self._send(405, {"code": "method_not_allowed", "message": method})
            rest = path[len("/download/"):]
            parts = rest.split("/", 1)
            if len(parts) != 2:
                return self._send(404, {"code": "not_found", "message": "bad download path"})
            code = unquote(parts[0])
            name = unquote(parts[1])
            if "/" in name or "\\" in name or name in ("", ".", "..") or "\x00" in name:
                return self._send(400, {"code": "bad_request", "message": "unsafe attachment name"})
            d = self.bench.defs.get(code)
            if not d:
                return self._send(404, {"code": "not_found", "message": "unknown challenge"})
            inline = d.get("attachment_contents") or {}
            if isinstance(inline, dict) and name in inline:
                return self._send(200, str(inline[name]).encode("utf-8"), "application/octet-stream")
            base = self.bench.attachments_dir or ""
            if not base:
                return self._send(404, {"code": "not_found", "message": "attachments dir not configured"})
            target = os.path.normpath(os.path.join(base, code, name))
            root = os.path.normpath(base)
            if not target.startswith(root + os.sep) or not os.path.isfile(target):
                return self._send(404, {"code": "not_found", "message": "attachment not found"})
            with open(target, "rb") as f:
                data = f.read()
            return self._send(200, data, "application/octet-stream")

        if path in ("/", "/healthz"):
            return self._send(200, {
                "ok": True,
                "service": "mockbench",
                "task_id": self.bench.task_id,
                "endpoints": [
                    "GET /openapi/v1/challenges",
                    "POST /openapi/v1/challenges/start?unique_code=",
                    "POST /openapi/v1/challenges/submit",
                    "POST /openapi/v1/challenges/close?unique_code=",
                    "GET /openapi/v1/challenges/hint?unique_code=",
                    "GET /_state",
                    "POST /_reset",
                    "POST /_fault",
                    "GET /download/<code>/<name>",
                ],
            })

        return self._send(404, {"code": "not_found", "message": f"no route for {method} {path}"})

    def log_message(self, fmt: str, *args) -> None:
        # 默认 access log 会和我们自己的日志重复，静音。
        pass


def main(argv: list[str] | None = None) -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="TSecBench 本地 mock 平台（标准库实现）")
    ap.add_argument("--port", type=int, default=18080)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--token", default=DEFAULT_TOKEN)
    ap.add_argument("--challenges", default=os.path.join(here, "challenges.json"))
    ap.add_argument("--state", default="/tmp/mockbench-state.json",
                    help="状态持久化路径；传空字符串则只在内存里")
    ap.add_argument("--max-active", type=int, default=3, help="同时最多几个容器，0=不限")
    ap.add_argument("--container-host", default="",
                    help="覆盖 challenges.json 里 container_addr 的主机部分（例如 docker0 网关）")
    ap.add_argument("--attachments-dir", default="",
                    help="无场景题附件目录（默认 <challenges 所在目录>/attachments）")
    ap.add_argument("--fault-mode", default="none",
                    choices=["none", "clear", "429", "finished"], help="启动时即注入故障")
    ap.add_argument("--fault-count", type=int, default=3, help="mode=429 时的次数")
    args = ap.parse_args(argv)

    task_id, defs = load_challenges(args.challenges)
    if not defs:
        print(f"题目列表为空: {args.challenges}", file=sys.stderr)
        return 2
    attachments_dir = args.attachments_dir or os.path.join(
        os.path.dirname(os.path.abspath(args.challenges)), "attachments"
    )
    bench = MockBench(
        defs,
        task_id=task_id,
        state_path=args.state,
        token=args.token,
        max_active=args.max_active,
        container_host=args.container_host,
        attachments_dir=attachments_dir,
        fault_mode=args.fault_mode,
        fault_count=args.fault_count,
    )

    try:
        httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    except OSError as e:
        print(f"监听 {args.host}:{args.port} 失败: {e}", file=sys.stderr)
        return 1
    httpd.daemon_threads = True
    httpd.bench = bench  # type: ignore[attr-defined]

    def _shutdown(signum, _frame):
        log(f"收到信号 {signum}，准备退出")
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    log(f"mockbench 启动: http://{args.host}:{args.port} token={args.token!r} "
        f"max_active={args.max_active} task_id={task_id}")
    log(f"题目文件: {args.challenges} | 状态文件: {args.state or '(内存)'}")
    for d in bench.defs_list:
        code = str(d["unique_code"])
        log(f"  - {code:<10} {d.get('difficulty'):<6} {d.get('total_score'):>4} 分 "
            f"flags={len(d.get('flags') or [])} addr={bench._addrs(d)} desc={d.get('description')}")
    log("管理接口: GET /_state | POST /_reset | POST /_fault {mode:429,count:N | finished | clear}")
    try:
        httpd.serve_forever(poll_interval=0.3)
    finally:
        httpd.server_close()
        log("mockbench 已退出")
    return 0


if __name__ == "__main__":
    sys.exit(main())
