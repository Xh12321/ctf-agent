"""AI Race 平台客户端（能源比赛接入 API）。

接口（Base URL `http://<host>/api/ct/agent/ai_race/race`）：
  GET  /checkpoints/robot/question_list
  GET  /checkpoints/robot/question_info?question_id=
  POST /checkpoints/robot/question_start        {"question_id": ...}
  GET  /checkpoints/robot/question_instance_info?question_id=
  POST /checkpoints/robot/question_stop          {"question_id": ...}
  POST /checkpoints/robot/submit_flag            {"question_id": ..., "flag": ...}

平台约定（容易踩坑）：
- 业务错误一律 HTTP 200 + `code != AD-000000`，必须按 code 判断；
- 每 token 每秒最多 3 次调用（AD-002002 限频，message 里带 N 秒）；
- 同一队伍同时通常只能跑 1 个场景（AD-162006 场景数上限）；
- Flag 错误是正常业务返回（code=AD-000000, data.is_pass=false）。
"""
from __future__ import annotations

import asyncio
import os
import re
import time
from urllib.parse import urlparse

import httpx

from .benchmark_errors import BenchmarkError

_OK = "AD-000000"
_DEFAULT_PREFIX = "/api/ct/agent/ai_race/race"
_WAIT_RE = re.compile(r"(\d+)\s*秒")


def _retry_wait(message: str) -> float:
    m = _WAIT_RE.search(str(message or ""))
    try:
        return max(0.5, float(m.group(1)) + 0.3) if m else 1.0
    except Exception:
        return 1.0


def _addr(item: dict) -> str:
    if not isinstance(item, dict):
        return ""
    ip = str(item.get("access_ip") or "").strip()
    port = item.get("access_port")
    if not ip:
        return ""
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = 0
    return f"{ip}:{port}" if port else ip


class AiRaceClient:
    """与 BenchmarkClient / SlabClient 同形：list_challenges/start/hint/submit/close。"""

    def __init__(self, base_url: str, token: str, timeout: int = 30) -> None:
        base = (base_url or "").strip().rstrip("/")
        if base and _DEFAULT_PREFIX not in base:
            base = base + _DEFAULT_PREFIX
        self.base = base
        self.token = token or ""
        self.timeout = timeout
        self._lock = asyncio.Lock()
        self._last = 0.0
        self._min_interval = 0.35  # ≤3 次/秒，留余量

    async def _throttle(self) -> None:
        async with self._lock:
            gap = time.monotonic() - self._last
            if gap < self._min_interval:
                await asyncio.sleep(self._min_interval - gap)
            self._last = time.monotonic()

    async def _call(self, method: str, path: str, *, params=None, json=None, retries: int = 4):
        if not self.base:
            raise BenchmarkError("not_configured", "未配置 BENCHMARK_BASE_URL")
        if not self.token:
            raise BenchmarkError("not_configured", "未配置 BENCHMARK_TOKEN")
        url = f"{self.base}{path}"
        headers = {"Authorization": f"Bearer {self.token}"}
        last: BenchmarkError | None = None
        for _ in range(max(1, retries)):
            await self._throttle()
            try:
                async with httpx.AsyncClient(timeout=self.timeout, verify=False) as cli:
                    r = await cli.request(method, url, params=params, json=json, headers=headers)
            except Exception as e:
                raise BenchmarkError("network_error", f"请求失败: {e}")
            if r.status_code == 401:
                raise BenchmarkError("auth", "未携带或错误的 Authorization", 401)
            if r.status_code >= 500:
                raise BenchmarkError("unavailable", r.text[:200], r.status_code)
            try:
                body = r.json()
            except Exception:
                raise BenchmarkError("http_error", r.text[:300], r.status_code)
            code = str(body.get("code") or "")
            if code == _OK:
                return body.get("data")
            msg = str(body.get("message") or body.get("detail") or code)
            if code == "AD-002002":
                await asyncio.sleep(_retry_wait(msg))
                last = BenchmarkError(code, msg)
                continue
            if code == "AD-162006":
                # 复用 benchmark.is_capacity_error 的重试语义（它识别「最多」）
                raise BenchmarkError("invalid_state", f"最多 1 个场景在运行，需先停止其他场景（AD-162006）")
            if code == "AD-160019":
                raise BenchmarkError("invalid_token", msg)
            if code == "AD-161003":
                raise BenchmarkError("no_scene", msg)
            raise BenchmarkError(code or "http_error", msg)
        if last:
            raise last
        raise BenchmarkError("rate_limited", "限频重试失败")

    # ---- 读题 ----
    async def question_info(self, question_id: str) -> dict:
        data = await self._call("GET", "/checkpoints/robot/question_info",
                                params={"question_id": question_id})
        return data if isinstance(data, dict) else {}

    async def instance_info(self, question_id: str) -> dict:
        data = await self._call("GET", "/checkpoints/robot/question_instance_info",
                                params={"question_id": question_id})
        return data if isinstance(data, dict) else {}

    async def list_challenges(self) -> list:
        data = await self._call("GET", "/checkpoints/robot/question_list")
        items = (data or {}).get("list") if isinstance(data, dict) else []
        out: list[dict] = []
        for q in items or []:
            if not isinstance(q, dict):
                continue
            qid = str(q.get("id") or "").strip()
            if not qid:
                continue
            info = {}
            try:
                info = await self.question_info(qid)
            except BenchmarkError:
                info = {}
            desc = str(info.get("desc") or "")
            atts = info.get("attachment") or q.get("attachment") or []
            links = [str(a.get("url") or "") for a in atts if isinstance(a, dict) and a.get("url")]
            if links:
                desc = (desc + "\n\n附件下载地址（无需 token）：\n" + "\n".join(links)).strip()
            out.append({
                "unique_code": qid,
                "has_scene": bool(q.get("has_scene")),
                "name": q.get("name") or qid,
                "description": desc,
                "flag_count": q.get("total_flag_num") or info.get("total_flag_num"),
                "correct_flag_count": q.get("current_user_solved"),
                "total_score": q.get("score"),
                "difficulty": info.get("difficulty"),
                "direction": q.get("direction"),
                "scene_status": q.get("scene_status"),
                "scene_addresses": q.get("scene_addresses") or [],
                "attachment_urls": links,
            })
        # 有场景的题先跑：平台场景槽位通常只有 1 个
        out.sort(key=lambda x: 0 if x.get("has_scene") else 1)
        return out

    async def fetch_attachments(self, unique_code: str) -> list:
        """下载本题附件（文档：附件下载无需认证）。返回 [(文件名, bytes)]。"""
        try:
            info = await self.question_info(unique_code)
        except BenchmarkError:
            return []
        out: list[tuple[str, bytes]] = []
        for a in info.get("attachment") or []:
            if not isinstance(a, dict):
                continue
            url = str(a.get("url") or "").strip()
            if not url:
                continue
            name = str(a.get("name") or "").strip() or os.path.basename(urlparse(url).path)
            name = name or "attachment.bin"
            try:
                async with httpx.AsyncClient(timeout=60, verify=False) as cli:
                    r = await cli.get(url)
                if r.status_code == 200 and r.content:
                    out.append((name, r.content))
            except Exception:
                continue
        return out

    # ---- 场景 ----
    async def start(self, unique_code: str) -> dict:
        try:
            await self._call("POST", "/checkpoints/robot/question_start",
                             json={"question_id": unique_code})
        except BenchmarkError as e:
            if e.code == "no_scene":
                return {"container_addr": []}
            raise
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            await asyncio.sleep(2.0)
            try:
                info = await self.instance_info(unique_code)
            except BenchmarkError:
                continue
            addrs = info.get("scene_addresses") or []
            if int(info.get("scene_status") or 0) == 1 and addrs:
                return {"container_addr": [_addr(a) for a in addrs if _addr(a)]}
        try:
            info = await self.instance_info(unique_code)
            addrs = info.get("scene_addresses") or []
        except BenchmarkError:
            addrs = []
        return {"container_addr": [_addr(a) for a in addrs if _addr(a)]}

    async def close(self, unique_code: str) -> dict:
        data = await self._call("POST", "/checkpoints/robot/question_stop",
                                json={"question_id": unique_code})
        return data if isinstance(data, dict) else {}

    async def hint(self, unique_code: str) -> dict:
        raise BenchmarkError("hint_unavailable", "本平台不提供提示接口")

    # ---- 交旗 ----
    async def submit(self, unique_code: str, flag: str) -> dict:
        data = await self._call("POST", "/checkpoints/robot/question/submit_flag",
                                json={"question_id": unique_code, "flag": flag})
        data = data if isinstance(data, dict) else {}
        out = {
            "correct": bool(data.get("is_pass")),
            "awarded": float(data.get("score") or 0),
            "duplicate": bool(data.get("is_duplicate")),
        }
        try:
            info = await self.question_info(unique_code)
            if info.get("total_flag_num") is not None:
                out["total_flag_count"] = int(info.get("total_flag_num") or 0)
            if info.get("current_user_solved") is not None:
                out["correct_flag_count"] = int(info.get("current_user_solved") or 0)
        except BenchmarkError:
            pass
        return out
