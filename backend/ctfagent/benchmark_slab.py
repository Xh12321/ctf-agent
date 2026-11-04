"""slab-match 赛事平台适配器（对应 API 文档：/slab-match/api/v1/agent/*）。

与 TSecBench（benchmark.py 的 BenchmarkClient）是**两套独立协议**，这里只做协议翻译，
不改上层 autopilot / 评分 / 子项目生命周期——那套逻辑认的是 `unique_code` 这个抽象，
slab 的 `exerciseId`（整数）在适配层转成字符串塞进同一个字段，上层零感知。

协议对照（slab → 抽象层）：

| 抽象层方法    | slab 接口                                        | 差异                          |
|---------------|--------------------------------------------------|-------------------------------|
| list_challenges | GET /ctf/exercise-list                          | 嵌套 corpus[]，需摊平         |
| start        | POST /ctf/build-exercise-env                    | **异步**，需轮询详情取 endpoints |
| hint         | —（无）                                          | 返回空提示，不扣分             |
| submit       | POST /answer-panel/answer                       | 判正字段是 isCorrect（非 correct）|
| close        | POST /ctf/recover-exercise-env                   | 回收而非关闭                   |

统一响应 `{"code":"00000","message":"","data":{}}`：code=="00000" 才算成功。
"""
from __future__ import annotations

import asyncio
from typing import Any

import httpx

# 只依赖零依赖的 benchmark_errors —— 不 import .benchmark（那条链会拖进
# config → pydantic_settings，轻环境里连自检都跑不起来）。
from .benchmark_errors import BenchmarkError

# slab 统一响应里的成功码
SLAB_OK = "00000"

# 环境就绪轮询：每次间隔与总超时（与平台 isNeedCheck 语义对齐）
_POLL_INTERVAL_SEC = 3.0
_POLL_TIMEOUT_SEC = 180.0


def _unwrap(payload: Any) -> Any:
    """拆统一响应信封，返回 data；非成功码抛 BenchmarkError。

    平台错误码是字符串（"00000" 成功），非数字，按字符串比对。
    """
    if not isinstance(payload, dict):
        raise BenchmarkError("bad_response", "平台返回非对象响应")
    raw = payload.get("code")
    code = "" if raw is None else str(raw).strip()
    if code == SLAB_OK:
        return payload.get("data")
    msg = str(payload.get("message") or "")
    if not code:
        # 没有 code 字段：视为裸响应（容错，避免代理改写导致误判失败）
        return payload
    raise BenchmarkError(code or "platform_error", msg or f"平台返回 code={code}")


class SlabClient:
    """slab-match 平台薄封装（X-Agent-AccessKey 头鉴权）。

    base_url 传**平台根地址**（如 https://example.com），API 前缀由本类拼接，
    因为文档里 base 是 `{serverHost}/slab-match/api/v1/agent`。
    """

    API_PREFIX = "/slab-match/api/v1/agent"

    def __init__(self, base_url: str, access_key: str, timeout: int = 30) -> None:
        self.base = (base_url or "").rstrip("/")
        self.access_key = access_key or ""
        self.timeout = timeout
        # 可注入的 httpx.AsyncClient（测试用 MockTransport；生产留空走临时 client）
        self._http: Any = None

    @property
    def _headers(self) -> dict:
        return {"X-Agent-AccessKey": self.access_key}

    async def _request(self, method: str, path: str, *, params=None, json=None) -> Any:
        if not self.base:
            raise BenchmarkError("not_configured", "未配置 slab 平台地址（SLAB_BASE_URL）")
        # 允许调用方直接传完整 API 路径（含 /slab-match/...），否则补前缀
        full = path if path.startswith("/slab-match/") else f"{self.API_PREFIX}{path}"
        url = f"{self.base}{full}"
        try:
            if self._http is not None:
                r = await self._http.request(method, url, params=params, json=json, headers=self._headers)
            else:
                async with httpx.AsyncClient(timeout=self.timeout, verify=False) as cli:
                    r = await cli.request(method, url, params=params, json=json, headers=self._headers)
        except BenchmarkError:
            raise
        except Exception as e:  # 网络/VPN 未连通
            raise BenchmarkError("network_error", f"请求失败: {e}")
        try:
            body = r.json()
        except Exception:
            body = None
        if r.status_code >= 400:
            # HTTP 层错误：尽量从信封里取 message
            msg = ""
            code = f"http_{r.status_code}"
            if isinstance(body, dict):
                msg = str(body.get("message") or body.get("detail") or "")
                code = str(body.get("code") or code)
            raise BenchmarkError(code, msg or r.text[:300], r.status_code)
        if body is None:
            raise BenchmarkError("bad_response", f"平台返回非 JSON（HTTP {r.status_code}）", r.status_code)
        return _unwrap(body)

    # ---- 抽象层五方法 -------------------------------------------------------

    async def list_challenges(self) -> list:
        """题目列表：平台是 分组[{name, corpus:[{id,...}]}]，这里摊平成题目数组。

        摊平后每题形如：
          {"unique_code": "1001", "exercise_id": 1001, "name": "easy-web",
           "group": "Web", "description": ..., "flag_count": 1, "has_solved": bool}
        """
        data = await self._request("GET", "/ctf/exercise-list")
        out: list[dict] = []
        groups = data if isinstance(data, list) else []
        for g in groups:
            if not isinstance(g, dict):
                continue
            gname = str(g.get("name") or "")
            corpus = g.get("corpus")
            if not isinstance(corpus, list):
                corpus = []
            for item in corpus:
                if not isinstance(item, dict):
                    continue
                eid = item.get("id")
                if eid is None:
                    continue
                out.append({
                    "unique_code": str(eid),
                    "exercise_id": eid,
                    "name": str(item.get("name") or ""),
                    "group": gname,
                    "description": "",
                    "flag_count": 1,
                    "has_solved": bool(item.get("hasSolved")),
                    "is_open": bool(item.get("isOpen", True)),
                })
        return out

    async def start(self, unique_code: str) -> dict:
        """起环境：**异步**。发起 build 后轮询详情，直到 isNeedCheck=false 且有 endpoints。

        返回给上层的是统一形状 {"container_addr": [...]}，与 TSecBench 对齐。
        """
        eid = _to_exercise_id(unique_code)
        await self._request("POST", "/ctf/build-exercise-env", json={"exerciseId": eid})
        detail = await self._wait_ready(eid)
        addrs = _endpoints_to_addrs(detail)
        return {
            "container_addr": addrs,
            "unique_code": str(eid),
            "detail": detail,
        }

    async def _wait_ready(self, eid: int, timeout_sec: float = _POLL_TIMEOUT_SEC) -> dict:
        """轮询题目详情直到环境就绪。

        - isNeedInit=true：环境还没建，需要再触发 build
        - isNeedCheck=true：环境正在准备，稍后重查
        """
        deadline = asyncio.get_event_loop().time() + timeout_sec
        last: dict = {}
        while True:
            detail = await self.exercise(eid)
            last = detail if isinstance(detail, dict) else {}
            if last.get("isNeedInit"):
                # 环境缺失（可能被别人回收）→ 再触发一次 build
                try:
                    await self._request("POST", "/ctf/build-exercise-env", json={"exerciseId": eid})
                except BenchmarkError:
                    pass
            elif last.get("isNeedCheck"):
                pass  # 还在准备中
            else:
                eps = last.get("endpoints")
                if isinstance(eps, list) and eps:
                    return last
                # endpoints 为空但也不需要 init/check：环境确实没给地址
                if not last.get("isNeedInit") and not last.get("isNeedCheck"):
                    return last
            if asyncio.get_event_loop().time() > deadline:
                raise BenchmarkError(
                    "env_timeout",
                    f"环境在 {int(timeout_sec)}s 内未就绪（exerciseId={eid}）",
                )
            await asyncio.sleep(_POLL_INTERVAL_SEC)

    async def exercise(self, exercise_id: int | str) -> dict:
        """题目详情（附件、靶机 endpoints、就绪状态）。"""
        data = await self._request("GET", "/ctf/exercise", params={"exerciseId": exercise_id})
        return data if isinstance(data, dict) else {}

    async def hint(self, unique_code: str) -> dict:
        """slab 平台没有免费 hint 接口：返回空提示（调用方据此不扣分、不报错）。"""
        return {}

    async def submit(self, unique_code: str, flag: str) -> dict:
        """交答案：isCorrect → correct；score → awarded。

        平台对**错误**答案返回 code!=00000 或 isCorrect=false，两种都要归一成
        「提交了但不对」（correct=False），而不是异常——上层据此累计错误次数。
        """
        eid = _to_exercise_id(unique_code)
        try:
            data = await self._request("POST", "/answer-panel/answer",
                                      json={"exerciseId": eid, "flag": flag})
        except BenchmarkError as e:
            # 平台用业务码表示「答案不对」，那不是传输错误 → 当作 incorrect 返回
            if _looks_like_wrong_answer(e):
                return {"correct": False, "error": e.code, "message": e.message}
            raise
        data = data if isinstance(data, dict) else {}
        correct = bool(data.get("isCorrect"))
        out: dict = {"correct": correct}
        # awarded = 本次得分。平台 answer 接口不回分数字段（score 是题目满分，在详情里），
        # 这里回 0：上层用「flag 数」判定收工，不靠分数，不影响完成判定。
        if correct:
            out["awarded"] = 0.0
        else:
            out["error"] = "incorrect"
            out["message"] = str(data.get("message") or "平台判定答案不正确")
        return out

    async def close(self, unique_code: str) -> dict:
        """回收环境。"""
        eid = _to_exercise_id(unique_code)
        return await self._request("POST", "/ctf/recover-exercise-env", json={"exerciseId": eid})

    # ---- 扩展能力（slab 专属，不属于通用五方法）------------------------------

    async def match_info(self) -> dict:
        """竞赛注意事项与规则（落进项目 config，开题前给 agent 看）。"""
        data = await self._request("GET", "/match/notice/match-info")
        return data if isinstance(data, dict) else {}

    async def overview(self) -> dict:
        """得分与排名。"""
        data = await self._request("GET", "/answer-panel/overview")
        return data if isinstance(data, dict) else {}


def _to_exercise_id(unique_code: str) -> int:
    """exerciseId 必须是整数。"""
    try:
        return int(str(unique_code).strip())
    except (TypeError, ValueError):
        raise BenchmarkError("bad_request", f"exerciseId 不是整数: {unique_code!r}")


def _looks_like_wrong_answer(e: BenchmarkError) -> bool:
    """区分「答案不对」与「真传输/鉴权/服务端错误」。

    slab 对错误答案返回 code 非 00000，message 常见含「答案」「flag」「不正确」。
    拿不准时**不**当 wrong（宁可让上层看到异常），避免把真故障吞成「答错了」
    —— 否则平台 5xx 时 agent 会以为答案错了而放弃重试。

    注意：关键词表里**不能**放裸的「错误」二字。中文服务端错误消息
    （「服务器内部错误」「数据库错误」）会命中它，导致真故障被误判成答错。
    """
    blob = f"{e.code} {e.message}".lower()
    if e.code in (SLAB_OK, "00000"):
        return False
    # 鉴权/权限类一律不是"答错"
    if e.code in ("40100", "40300", "40301", "401", "403"):
        return False
    # HTTP 层错误码（http_5xx / http_4xx）不是业务语义，不猜
    if e.code.startswith("http_"):
        return False
    # 明确的业务码段：4xxxx 里除鉴权外，多为"答案/参数不对"
    if e.code.isdigit() and len(e.code) == 5:
        if e.code.startswith("4"):
            return True
        # 5xxxx = 服务端故障，一律不当"答错"
        return False
    # 兜底：只匹配明确的"答错"语义词，不含裸「错误」
    return any(k in blob for k in ("答案", "flag", "不正确", "wrong", "incorrect", "invalid answer"))


def _split_expose(entry: str) -> tuple[str, int | None]:
    """exposeIps 元素可能是 "ip" 或 "ip:port"（平台两种都出现过）。"""
    e = str(entry or "").strip()
    if not e:
        return "", None
    if ":" in e:
        host, _, p = e.rpartition(":")
        if p.isdigit():
            return host, int(p)
    return e, None


def _port_num(text: str) -> int | None:
    """端口字段可能是 "4000" 或 "nc/4000" / "tcp/80" —— 只取数字尾段。"""
    t = str(text or "").strip()
    if t.isdigit():
        return int(t)
    tail = t.rsplit("/", 1)[-1].strip()
    return int(tail) if tail.isdigit() else None


def _endpoints_to_addrs(detail: dict) -> list[str]:
    """把平台 endpoints 摊平成 [ip:port] 列表（与 TSecBench 的 container_addr 同形）。

    真实平台（pro.dasctf.com）实测有两种形态：
      A) 直连：exposeIps=["10.0.0.10"], ports=["80"]            → 10.0.0.10:80
      B) 代理：exposeIps=["1.14.76.59:22382"], ports=["nc/4000"],
               isProxy=true, proxyIps=["1.14.76.59"],
               portMappings=[{"type":"nc","port":"4000","proxy":"22382"}]
         → 对外可用的是 proxyIp + **映射出的对外端口(proxy)**，即 1.14.76.59:22382
         （exposeIps 里带的端口本身就是对外端口，与 mappings.proxy 一致）
    """
    eps = detail.get("endpoints")
    if not isinstance(eps, list):
        return []
    addrs: list[str] = []
    for ep in eps:
        if not isinstance(ep, dict):
            continue
        raw_ips = ep.get("exposeIps") or []
        if not isinstance(raw_ips, list):
            raw_ips = []
        exposed = []
        for x in raw_ips:
            host, port = _split_expose(x)
            if host:
                exposed.append((host, port))
        raw_ports = ep.get("ports") or []
        if not isinstance(raw_ports, list):
            raw_ports = []
        ports = [str(x).strip() for x in raw_ports if str(x).strip()]
        port_nums = [n for n in (_port_num(p) for p in ports) if n]
        is_proxy = bool(ep.get("isProxy"))
        raw_proxy_ips = ep.get("proxyIps") or []
        if not isinstance(raw_proxy_ips, list):
            raw_proxy_ips = []
        proxy_ips = [str(x).strip() for x in raw_proxy_ips if str(x).strip()]
        mappings = ep.get("portMappings") or []
        if not isinstance(mappings, list):
            mappings = []
        map_ports = []
        for m in mappings:
            if not isinstance(m, dict):
                continue
            p = _port_num(m.get("port"))
            if p:
                map_ports.append(p)

        if is_proxy and proxy_ips:
            # 代理模式：优先用 exposeIps 自带的对外端口（与 mappings.proxy 一致）；
            # 没有则用 mappings 里的对外端口（proxy 字段），最后回落原端口。
            out_ports = [p for _, p in exposed if p] or map_ports or port_nums[:1]
            for pip in proxy_ips:
                phost, _pport = _split_expose(pip)
                phost = phost or pip
                for op in out_ports:
                    addrs.append(f"{phost}:{op}")
            # exposeIps 里的 host 若与 proxyIp 不同，也单独保留（有些题目直连它）
            for ehost, eport in exposed:
                if ehost not in proxy_ips and not any(a.startswith(ehost + ":") for a in addrs):
                    addrs.append(f"{ehost}:{eport}" if eport else ehost)
        else:
            for ehost, eport in exposed:
                if eport:
                    addrs.append(f"{ehost}:{eport}")
                else:
                    for p in (port_nums[:1] or port_nums):
                        addrs.append(f"{ehost}:{p}")
                    if not port_nums:
                        addrs.append(ehost)
    # 去重保序
    seen: set[str] = set()
    out: list[str] = []
    for a in addrs:
        if a and a not in seen:
            seen.add(a)
            out.append(a)
    return out
