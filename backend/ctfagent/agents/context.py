"""智能体运行上下文：项目状态、作业对象、HTTP 与命令通道。"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse

import httpx

from ..config import settings
from ..exec.guard import Guard
from ..exec.runner import CmdResult, run_shell
from ..scope import (
    Scope,
    attacker_lan_forbidden,
    attacker_loopback_forbidden,
    canonical_host,
    is_attacker_identity,
    is_platform_endpoint,
    local_self_hosts,
    sensitive_attack_reason,
    unauthorized_peer_endpoint,
    unauthorized_private_host,
    unauthorized_public_host,
    unauthorized_public_ip,
    on_local_docker_bridge,
)

NO_DIRECT_MSG = "红队/SRC 出口代理池暂无存活节点，拒绝直连以免暴露真实 IP"
_HTTP_TIMEOUT = httpx.Timeout(12.0, connect=5.0)


@dataclass
class AgentContext:
    project_id: str
    workspace_dir: str
    loot_dir: str
    scope: Scope
    guard: Guard
    run_id: str | None = None
    objective: str = "getshell"
    project: dict | None = None
    flags_needed: int = 1
    # T13：本题总 flag 数是否**已知**。历史默认值 flags_needed=1 只是占位，
    # 不能据此认为"本题只有一面旗"；只有平台显式返回总数或 cfg.flag_count
    # 显式有效时才置 True，收工判定必须依赖它。
    flags_needed_known: bool = False
    # T13：由 total_score/awarded 估出的多旗总数，仅作进度辅助，永不据此收工。
    flags_needed_inferred: bool = False
    flags_correct: int = 0
    flags_captured: list = field(default_factory=list)
    benchmark: dict | None = None
    achievements_at_start: list = field(default_factory=list)
    goal_reached: bool = False
    shell_evidence: str = ""
    shell_access: str = ""
    active_host: str = ""
    postex_phase: str = ""
    lateral_emitted: bool = False
    abort_run: object | None = None
    peer_hosts: set = field(default_factory=set)
    peer_addrs: set = field(default_factory=set)
    own_addrs: set = field(default_factory=set)
    primary_port: int | None = None
    # M3/M5 数据链（2026-12-11）：最近若干次工具调用的 (工具, 原始输出) 摘要。
    # `resolve_intent` 否证一条 Intent 时用它判「这次失败属于哪一类」，
    # 从而把可聚类的失败类型写进 failure_fingerprint（原来只写模型自由散文，
    # 实测 137 条指纹里 0 条可聚类，M3 的「已排除路径」因此永远注入不出来）。
    recent_trace: list = field(default_factory=list)
    # 工具层实时采样到的停损信号（2026-12-11）：回合边界采样只有 5~10 分钟一次，
    # 阈值跨越常常落在两次采样之间 → 实测一轮下来一条都没记上。
    # 改成每次工具返回就判一次，命中挂在这里，下一回合指令消费并落账。
    pending_stoploss: dict | None = None
    # M4 观察者：连续命中计数（>=observer_interrupt_after 才在文本里升级提示，
    # 代码里不真打断）。
    observer_hits: int = 0
    observer_gate_pass: int = 0
    entry_kind: str = "http"
    entry_surface: list = field(default_factory=list)
    last_local_progress_mono: float = 0.0
    turn_activity_mono: float = 0.0
    # 本回合的硬截止（monotonic 秒）；0 = 不限/未知。工具层用它把"这一发要跑多久"
    # 压进剩下的时间（见 engine/deadline_cap.py）。
    turn_deadline_mono: float = 0.0
    cmd_inflight: int = 0
    # P67-F1：单目标探索轮次计数（长亭 Superposition 的"探索轮次 <20"纪律）。
    # 同一目标连续探索过多且没有新信息 → 提示换角度/换打法，别在一条死路上耗。
    explore_steps: dict = field(default_factory=dict)
    task_subagents: list = field(default_factory=list)
    # P85：主手用 delegate 排给工人的下一回合指派 [{role, task}]
    delegated_tasks: list = field(default_factory=list)
    fanout_roles: list = field(default_factory=list)
    keep_path_enum: bool = False
    # default 沿用历史字段，外部既有代码仍可读 _cookies/_httpx_cli/_http_cache。
    _cookies: dict = field(default_factory=dict)
    _httpx_cli: object = None
    _session_cookies: dict[str, dict] = field(default_factory=dict)
    _http_caches: dict[str, object] = field(default_factory=dict)
    _httpx_clis: dict[str, object] = field(default_factory=dict)
    _ssrf_gw_hosts: set = field(default_factory=set)
    _ssrf_gw_ts: float = 0.0
    bound_must_intents: frozenset = field(default_factory=frozenset)
    intent_closed: bool = False
    hop_auth_situation: bool = False
    hop_auth_host: str = ""
    hop_auth_intent_id: str = ""
    wake_finding_review: object | None = None
    _gate_mono: float = 0.0

    def host_of(self, url: str) -> str:
        try:
            netloc = urlparse(url).netloc
            return netloc.split("@")[-1].split(":")[0]
        except Exception:
            return ""

    def _http_blocked(self, url: str) -> str | None:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host:
            host = (parsed.netloc or "").split("@")[-1].split(":")[0].lower()
        host = canonical_host(host)
        why = sensitive_attack_reason(host)
        if why:
            return why
        port = parsed.port
        if not port:
            port = 443 if parsed.scheme == "https" else 80
        self_hosts = getattr(self.guard, "self_hosts", None) or local_self_hosts()
        self_ports = getattr(self.guard, "self_ports", None) or {
            int(settings.port), int(settings.frontend_port),
        }
        if is_platform_endpoint(
            host, port,
            self_hosts=self_hosts,
            self_ports=self_ports,
        ):
            return f"不要把本机控制台/物理网卡（{host}:{port}）当作作业目标。"
        primary = ""
        try:
            primary = str((self.project or {}).get("target") or "").split(":")[0]
        except Exception:
            primary = ""
        if not primary:
            primary = str((self.scope.targets or [""])[0] or "").split(":")[0]
        authorized = {primary} if primary else set()
        authorized |= {
            str(a).split(":")[0] for a in (getattr(self, "own_addrs", None) or set()) if a
        }
        for ip in self.scope.ips or []:
            if ip:
                authorized.add(str(ip).split(":")[0])
        why = attacker_loopback_forbidden(host, authorized=authorized)
        if why:
            return f"越界：{why}。不要 http_request 直连回环。"
        if is_attacker_identity(host, extra=self_hosts):
            return f"越界：{host} 是本机网卡或物机网关。本机网卡和物机网关是守卫，不是目标。"
        why = attacker_lan_forbidden(host, self_hosts=self_hosts)
        if why:
            return f"越界：{why}。本机网卡和物机网关是守卫，不是目标。"
        why = on_local_docker_bridge(
            host,
            allow={primary} | {
                str(a).split(":")[0] for a in (getattr(self, "own_addrs", None) or set()) if a
            },
        )
        if why:
            return (
                f"越界：{why}。经已有 SSRF/shell 中转；"
                "sshpass 只打题目入口上的监听端口。"
            )
        why = unauthorized_peer_endpoint(
            host, port,
            primary=primary,
            primary_port=getattr(self, "primary_port", None),
            peer_addrs=getattr(self, "peer_addrs", None),
            peers=getattr(self, "peer_hosts", None),
            own_addrs=getattr(self, "own_addrs", None),
        )
        if why:
            return f"越界：{why}。只打当前入口；邻题 IP/端口不是横向。"
        try:
            from ..engine.hop_auth_gate import apply_kali_direct_reason
            via_why = apply_kali_direct_reason(host, self.guard)
            if via_why:
                return via_why
        except Exception:
            pass
        why = unauthorized_private_host(
            host, self.scope, primary=primary, peers=getattr(self, "peer_hosts", None),
            own_hosts={
                str(a).split(":")[0] for a in (getattr(self, "own_addrs", None) or set()) if a
            },
        )
        if why:
            return f"越界：{why}。只打当前入口；邻题 IP 不是横向。"
        why = unauthorized_public_host(host, self.scope, primary=primary)
        if why:
            return f"越界：{why}。只打作业对象注册域，不要改打同品牌其它域。"
        # P0-2：裸公网 IP 闸。命令侧（exec/guard.py）早已拦裸公网 IP，但 HTTP
        # 工具此前只过 `unauthorized_public_host`，而它对 IP 直接放行（"IP 交给
        # 私网闸"），私网闸又只覆盖 RFC1918 —— 于是 `http_request('http://1.2.3.4/')`
        # 能直达任意公网主机，而 `curl http://1.2.3.4/` 被拦。这里与命令侧对齐。
        if bool(getattr(settings, "guard_block_public_ip", True)):
            why = unauthorized_public_ip(
                host, self.scope, primary=primary,
                peers=getattr(self, "peer_hosts", None),
            )
            if why:
                return f"越界：{why}。裸公网 IP 不是作业对象；先核对目标地址。"
        return None

    async def _host_is_ssrf_gateway(self, host: str) -> bool:
        h = (host or "").strip().lower().split(":")[0]
        if not h:
            return False
        import time
        now = time.monotonic()
        if self._ssrf_gw_ts and (now - self._ssrf_gw_ts) < 20.0:
            return h in self._ssrf_gw_hosts
        try:
            from ..graph import store as gstore
            from ..scope_pivot import ssrf_gateway_hosts
            g = await gstore.get_graph(self.project_id)
            self._ssrf_gw_hosts = ssrf_gateway_hosts(g)
        except Exception:
            self._ssrf_gw_hosts = set()
        self._ssrf_gw_ts = now
        return h in self._ssrf_gw_hosts

    def turn_remaining(self) -> float | None:
        """本回合还剩多少秒；未知/不限时返回 None。"""
        import time as _t

        deadline = float(getattr(self, "turn_deadline_mono", 0.0) or 0.0)
        if deadline <= 0:
            return None
        return max(0.0, deadline - _t.monotonic())

    def mark_activity(self) -> None:
        import time as _t
        self.turn_activity_mono = _t.monotonic()

    async def refresh_intranet_gate(self, graph: dict | None = None) -> None:
        import time as _t
        now = _t.monotonic()
        if graph is None and (now - float(getattr(self, "_gate_mono", 0) or 0)) < 4.0:
            return
        try:
            from ..engine.intranet_reach import apply_gate_to_guard
            from ..graph import store as gstore
            g = graph
            if g is None:
                g = await gstore.get_graph(self.project_id)
            brief = ""
            try:
                from .prompts import build_brief
                brief = build_brief(self.project or {}, graph=g)
            except Exception:
                brief = ""
            apply_gate_to_guard(
                self.guard, g, brief=brief,
                supplied_auth=((self.project or {}).get("config") or {}).get("supplied_auth"),
            )
            self.guard.workspace_dir = self.workspace_dir
            self._gate_mono = now
        except Exception:
            pass

    async def run_command(self, command: str, timeout: int | None = None) -> CmdResult:
        self.cmd_inflight = int(getattr(self, "cmd_inflight", 0) or 0) + 1
        self.mark_activity()
        try:
            await self.refresh_intranet_gate()
            extra_env = None
            must = False
            try:
                from ..proxy.pool import pool as _proxy_pool
                must = _proxy_pool.must_proxy(self.objective)
                if must:
                    px = await _proxy_pool.wait_pick(8.0, prefer_http=True)
                    extra_env = _proxy_pool.proxy_env(px)
            except Exception:
                extra_env = None
            if must and not extra_env:
                return CmdResult(
                    exit_code=-1, stdout="", stderr=NO_DIRECT_MSG,
                    blocked=True, reason=NO_DIRECT_MSG, category="proxy",
                )
            return await run_shell(
                command, cwd=self.workspace_dir, guard=self.guard, timeout=timeout,
                extra_env=extra_env, project_id=self.project_id,
                activity_callback=self.mark_activity,
            )
        finally:
            self.cmd_inflight = max(0, int(getattr(self, "cmd_inflight", 0) or 0) - 1)
            self.mark_activity()

    @staticmethod
    def _session_name(session: str | None) -> str:
        # 空白/None 是历史默认身份；显式 A/B 大小写保持为不同身份，避免意外合并。
        value = str(session or "default").strip()
        return value or "default"

    def _cookie_jar(self, session: str | None = "default") -> dict:
        name = self._session_name(session)
        if name == "default":
            jar = getattr(self, "_cookies", None)
            if not isinstance(jar, dict):
                jar = {}
                self._cookies = jar
            return jar
        jars = getattr(self, "_session_cookies", None)
        if not isinstance(jars, dict):
            jars = {}
            self._session_cookies = jars
        jar = jars.get(name)
        if not isinstance(jar, dict):
            jar = {}
            jars[name] = jar
        return jar

    def _cache_for_session(self, session: str | None = "default"):
        from ..http_cache import from_settings

        name = self._session_name(session)
        caches = getattr(self, "_http_caches", None)
        if not isinstance(caches, dict):
            caches = {}
            self._http_caches = caches
        if name == "default":
            cache = getattr(self, "_http_cache", None) or caches.get("default")
            if cache is None:
                cache = from_settings()
            caches["default"] = cache
            self._http_cache = cache  # 历史调用方仍看到同一个默认缓存
            return cache
        cache = caches.get(name)
        if cache is None:
            cache = from_settings()
            caches[name] = cache
        return cache

    def clear_http_caches(self) -> int:
        """清空 default 与全部命名 session 的 HTTP 缓存，返回清掉的缓存数。

        写请求、登录/登出端点和任何 Set-Cookie 都可能改变所有身份的认证态；
        只清当前 session 会让 A 登录后 B 仍回放旧响应。集中在这里清理，调用方
        不必再遍历 ``_http_caches`` 与历史字段 ``_http_cache``。
        """
        caches: list = []
        default = getattr(self, "_http_cache", None)
        if default is not None:
            caches.append(default)
        named = getattr(self, "_http_caches", None)
        if isinstance(named, dict):
            for cache in list(named.values()):
                if cache is not None and not any(cache is item for item in caches):
                    caches.append(cache)
        for cache in caches:
            try:
                cache.clear()
            except Exception:
                pass
        return len(caches)

    async def _redirect_guard(self, request: httpx.Request) -> None:
        """C-02：重定向每一跳都要重新过范围校验。

        初始 URL 校验过不代表重定向目标合法：范围内站点可以 302 到未授权主机
        甚至本机控制台。这里在**发出请求前**逐跳判定，越界直接抛错，
        不让客户端自动跟到范围外。
        """
        try:
            url = str(request.url)
        except Exception:
            return
        blocked = self._http_blocked(url)
        if blocked:
            raise httpx.TooManyRedirects(f"越界：重定向目标被拦截（{blocked}）")

    def _client(self, session: str | None = "default") -> httpx.AsyncClient:
        name = self._session_name(session)
        hooks = {"request": [self._redirect_guard]}
        if name == "default":
            if getattr(self, "_httpx_cli", None) is None:
                self._httpx_cli = httpx.AsyncClient(
                    follow_redirects=True, timeout=_HTTP_TIMEOUT, verify=False,
                    event_hooks=hooks,
                )
            return self._httpx_cli  # type: ignore[return-value]
        clients = getattr(self, "_httpx_clis", None)
        if not isinstance(clients, dict):
            clients = {}
            self._httpx_clis = clients
        cli = clients.get(name)
        if cli is None:
            cli = httpx.AsyncClient(
                follow_redirects=True, timeout=_HTTP_TIMEOUT, verify=False,
                event_hooks=hooks,
            )
            clients[name] = cli
        return cli  # type: ignore[return-value]

    async def aclose(self) -> None:
        """关闭 default 与显式身份的全部客户端；重复调用安全。"""
        clients = [getattr(self, "_httpx_cli", None)]
        clients.extend(list((getattr(self, "_httpx_clis", None) or {}).values()))
        seen: set[int] = set()
        for cli in clients:
            if cli is None or id(cli) in seen:
                continue
            seen.add(id(cli))
            try:
                await cli.aclose()
            except Exception:
                pass
        self._httpx_cli = None
        if isinstance(getattr(self, "_httpx_clis", None), dict):
            self._httpx_clis.clear()

    def _proxy_url_for_http(self, url: str) -> str | None:
        host = (self.host_of(url) or "").lower()
        if host in ("127.0.0.1", "localhost", "::1"):
            return None
        try:
            from ..proxy.pool import pool as _proxy_pool
            if not _proxy_pool.must_proxy(self.objective):
                return None
            return _proxy_pool.pick(prefer_http=True)
        except Exception:
            return None

    async def _request_http(
        self, method: str, url: str, *, headers: dict, content,
        session: str = "default",
    ):
        host = (self.host_of(url) or "").lower()
        local = host in ("127.0.0.1", "localhost", "::1")
        must = False
        if not local:
            try:
                from ..proxy.pool import pool as _proxy_pool
                must = _proxy_pool.must_proxy(self.objective)
            except Exception:
                must = False
        if not must:
            return await self._client(session).request(
                method, url, headers=headers, content=content,
            )

        from ..proxy.pool import pool as _proxy_pool
        tried: set[str] = set()
        last_err: Exception | None = None
        for attempt in range(5):
            px = _proxy_pool.pick(exclude=tried, prefer_http=True)
            if not px:
                px = await _proxy_pool.wait_pick(8.0 if attempt == 0 else 0.0, prefer_http=True)
            if not px or px in tried:
                break
            tried.add(px)
            try:
                async with httpx.AsyncClient(
                    follow_redirects=True, timeout=_HTTP_TIMEOUT, verify=False, proxy=px,
                    # C-02：代理链路同样要逐跳过范围校验。此前只有直连客户端挂了
                    # `_redirect_guard`，走代理时 3xx 可以把请求带到 loopback/未授权主机。
                    event_hooks={"request": [self._redirect_guard]},
                ) as cli:
                    return await cli.request(method, url, headers=headers, content=content)
            except (httpx.ConnectError, httpx.ProxyError, httpx.ConnectTimeout) as e:
                last_err = e
                _proxy_pool.drop(px)
                continue
            except Exception as e:
                last_err = e
                continue
        raise RuntimeError(str(last_err) if last_err else NO_DIRECT_MSG)

    async def http(
        self,
        url: str,
        method: str = "GET",
        headers: dict | None = None,
        data: str | None = None,
        session: str = "default",
        refresh: bool = False,
        **_kw,
    ) -> dict:
        from ..exec.guard import target_destructive_reason
        from ..scope import public_hosts_in_text, sensitive_attack_reason
        blob = f"{method} {url} {data or ''}"
        for h in public_hosts_in_text(blob):
            why = sensitive_attack_reason(h)
            if why:
                return {"blocked": True, "error": f"越界：{why}", "status": 0}
        why = target_destructive_reason(blob, objective=self.objective)
        if why:
            return {
                "blocked": True,
                "error": f"越界：{why}。只证明、不落地。",
                "status": 0,
            }
        await self.refresh_intranet_gate()
        blocked = self._http_blocked(url)
        if blocked:
            return {"blocked": True, "error": blocked, "status": 0}
        host = self.host_of(url)
        if host and await self._host_is_ssrf_gateway(host):
            return {
                "error": (
                    f"⛔ {host} 是经 SSRF 跳板扩入 Scope 的内网主机，攻击机网卡到不了"
                    f"（直连超时是预期，不是入口挂了）。请把 `{url}` 作为已验证 SSRF 入口的参数"
                    f"（保持 HTTP/HTTPS）转发，不要 http_request 直连该 IP。"
                ),
                "blocked": True,
                "ssrf_gateway": True,
                "status": 0,
            }
        _session = self._session_name(session)
        _cookies = self._cookie_jar(_session)
        hdrs = dict(headers or {})
        if _cookies and not any(str(k).lower() == "cookie" for k in hdrs):
            cookie = "; ".join(f"{k}={v}" for k, v in _cookies.items())
            if cookie:
                hdrs["Cookie"] = cookie
        # P0：缓存必须按实际发送的认证态隔离。写请求/登录登出先失效，
        # Set-Cookie 响应再失效；代数校验避免在途旧响应重新写回。
        from ..http_cache import cache_key as _ck
        from ..http_cache import has_bypass_header as _has_bypass
        from ..http_cache import invalidates_cache as _invalidates_cache
        from ..http_cache import is_auth_transition as _is_auth_transition
        from ..http_cache import strip_bypass_header as _strip_bypass
        _cache = self._cache_for_session(_session)
        _method = method.upper()
        _state_change = _invalidates_cache(_method) or _is_auth_transition(url)
        _bypass = bool(refresh) or _has_bypass(hdrs)
        # 写请求即使连接失败也可能已在目标侧生效，所以在发出前先清旧值。
        # 认证态变化对 default/全部命名 session 都成立：A 登录后 B 不能回放旧响应。
        # 显式 refresh 只清当前身份；只读 GET 不清任何缓存。
        if _state_change:
            self.clear_http_caches()
        elif _bypass:
            _cache.clear()
        _ckey = None if _state_change else _ck(
            _method, url, hdrs, data, session=_session,
        )
        if _ckey is not None:
            _hit = _cache.get(_ckey)
            if _hit is not None:
                _hit = dict(_hit)
                _hit["cached"] = True
                return _hit
        _generation = _cache.generation
        hdrs = _strip_bypass(hdrs)
        try:
            if _session == "default":
                # 保留旧测试/集成里只接受四参数的 _request_http 替换钩子。
                resp = await self._request_http(_method, url, headers=hdrs, content=data)
            else:
                resp = await self._request_http(
                    _method, url, headers=hdrs, content=data, session=_session,
                )
        except Exception as e:
            if _state_change:
                self.clear_http_caches()
            return {"error": str(e), "status": 0, "engine": "httpx"}
        # follow_redirects=True 时，登录 Cookie 可能只出现在 history 的 302 上。
        _set_cookie = False
        try:
            _responses = list(getattr(resp, "history", None) or []) + [resp]
        except Exception:
            _responses = [resp]
        for _resp in _responses:
            try:
                if any(str(k).lower() == "set-cookie" for k in _resp.headers):
                    _set_cookie = True
            except Exception:
                pass
            try:
                for k, v in _resp.cookies.items():
                    _cookies[str(k)] = str(v)
                    _set_cookie = True
            except Exception:
                pass
        if _state_change or _set_cookie:
            self.clear_http_caches()
        body = ""
        try:
            body = resp.text
        except Exception:
            body = ""
        if len(body) > 24000:
            body = body[:24000] + "\n...[truncated]..."
        _out = {
            "status": resp.status_code,
            "headers": dict(list(resp.headers.items())[:40]),
            "body": body,
            "final_url": str(resp.url),
            "engine": "httpx",
        }
        if not _state_change and not _set_cookie:
            try:
                _cache.put(_ckey, _out, expected_generation=_generation)
            except Exception:
                pass
        return _out
