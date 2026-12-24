"""受控 HTTP relay：只复用攻击图上显式登记的 SSRF/RCE/webshell 通道。

安全边界：
- 内层目标必须在项目 Scope，或是指向该主机的已验证 pivot 终点；
- 外层请求仍由 ``AgentContext.http`` 的现有守卫检查；
- 不接受 inline 模板、不开放通用代理，也绝不回退成攻击机 ``run_cmd`` 直连；
- RCE 只注入一条固定 curl 命令，默认保留编码点段，并同时设置远端与本地超时；
- HTTP 状态码或 "not found" 不是命令执行证明。
"""
from __future__ import annotations

import asyncio
import json
import re
import shlex
from typing import Any
from urllib.parse import urlencode, urlsplit

from .graph.channels import build_channel_url
from .scope import _norm_host

DEFAULT_TIMEOUT = 15.0
MIN_TIMEOUT = 0.05
MAX_TIMEOUT = 60.0
MAX_TARGET_CHARS = 4096
MAX_BODY_CHARS = 64_000
MAX_HEADERS = 32
MAX_RESPONSE_CHARS = 12_000
MAX_RESULT_CHARS = 18_000

_ALLOWED_METHODS = frozenset({
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
})
_BAD_NODE_STATES = frozenset({
    "pending", "unverified", "disproved", "rejected", "excluded",
})
_SSRF_KINDS = frozenset({"ssrf", "http_ssrf", "ssrf_http", "url_fetch"})
_RCE_KINDS = frozenset({"rce", "webshell", "web_shell", "shell_command"})
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$")
_PARAM_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_STATUS_MARK = "__CTFAGENT_RELAY_STATUS__"
_STATUS_RE = re.compile(r"(?:^|\n)__CTFAGENT_RELAY_STATUS__:(\d{3})(?:\r?\n|$)")

_NO_ECHO_HINT = (
    "无直接回显时，在已授权目标上做可核对的临时 side effect（例如 touch 一个随机临时文件，"
    "随后独立核对），或用 oob_session start 创建本机/明确授权的一次性 token 监听器，"
    "让目标回连并在触发后 read 核对唯一回调；不要虚构 flag，HTTP 200 本身不是成功。"
)


class RelayError(ValueError):
    """可返回给调用方的受控拒绝。"""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _clip(value: Any, limit: int) -> str:
    text = str(value or "")
    if len(text) <= limit:
        return text
    head = max(1, int(limit * 0.7))
    tail = max(1, limit - head - 80)
    return (
        text[:head]
        + f"\n...[relay 输出有界：原 {len(text)} 字符，已截断]...\n"
        + text[-tail:]
    )


def _method(value: Any) -> str:
    method = str(value or "GET").strip().upper()
    if method not in _ALLOWED_METHODS:
        raise RelayError("bad_method", f"method 仅允许 {','.join(sorted(_ALLOWED_METHODS))}")
    return method


def _timeout(value: Any) -> float:
    if value in (None, ""):
        return DEFAULT_TIMEOUT
    if isinstance(value, bool):
        raise RelayError("bad_timeout", "timeout 必须是秒数")
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        raise RelayError("bad_timeout", "timeout 必须是秒数") from None
    if not (MIN_TIMEOUT <= seconds <= MAX_TIMEOUT):
        raise RelayError(
            "bad_timeout",
            f"timeout 必须在 {MIN_TIMEOUT:g}-{MAX_TIMEOUT:g} 秒之间，禁止不限时",
        )
    return seconds


def _headers(value: Any) -> dict[str, str]:
    if value in (None, ""):
        return {}
    raw = value
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (TypeError, ValueError, json.JSONDecodeError):
            raise RelayError("bad_headers", "headers 必须是 JSON 对象或 JSON 字符串") from None
    if not isinstance(raw, dict):
        raise RelayError("bad_headers", "headers 必须是 JSON 对象或 JSON 字符串")
    if len(raw) > MAX_HEADERS:
        raise RelayError("bad_headers", f"headers 最多 {MAX_HEADERS} 项")
    out: dict[str, str] = {}
    for key, val in raw.items():
        name = str(key or "").strip()
        text = str(val if val is not None else "")
        if not _HEADER_NAME.fullmatch(name):
            raise RelayError("bad_headers", f"非法请求头名：{name[:80]!r}")
        if len(text) > 4096 or re.search(r"[\r\n\x00]", text):
            raise RelayError("bad_headers", f"请求头 {name} 含控制字符或过长")
        out[name] = text
    return out


def _body(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise RelayError("bad_body", "body 必须是字符串")
    if len(value) > MAX_BODY_CHARS:
        raise RelayError("bad_body", f"body 最多 {MAX_BODY_CHARS} 字符")
    if "\x00" in value:
        raise RelayError("bad_body", "body 不能包含 NUL")
    return value


def _http_url(value: Any, *, code: str = "bad_target") -> tuple[str, str, int | None]:
    raw = str(value or "").strip()
    if not raw or len(raw) > MAX_TARGET_CHARS or re.search(r"[\x00-\x20\x7f]", raw):
        raise RelayError(code, "target 必须是非空、无空白/控制字符的绝对 HTTP(S) URL")
    try:
        parsed = urlsplit(raw)
        host = parsed.hostname or ""
        port = parsed.port
    except (TypeError, ValueError):
        raise RelayError(code, "target URL 无法解析") from None
    if parsed.scheme.lower() not in ("http", "https") or not host:
        raise RelayError(code, "relay_http 只允许绝对 http:// 或 https:// target")
    if parsed.username is not None or parsed.password is not None:
        raise RelayError(code, "target 不允许 userinfo；请用 headers 传认证信息")
    return raw, _norm_host(host), port


def _entry_host(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if raw.startswith("target:"):
        raw = raw.split(":", 1)[1]
    elif raw.startswith(("info:scope-expanded:", "info:host:")):
        raw = raw.split(":", 2)[2]
    try:
        parsed = urlsplit(raw if "://" in raw else "//" + raw)
        return _norm_host(parsed.hostname or raw.split("/", 1)[0])
    except (TypeError, ValueError):
        return ""


def _scope_allows(scope: Any, host: str) -> bool:
    """严格按项目成员/显式 CIDR 判断，不把基础设施域名白名单当作业授权。"""
    if scope is None or not host:
        return False
    try:
        explicit = scope._explicit_member(host) or scope._ip_in_cidrs(host)
    except (AttributeError, TypeError, ValueError):
        explicit = False
    if explicit:
        return True
    entries = list(getattr(scope, "targets", None) or []) + list(
        getattr(scope, "ips", None) or []
    )
    if any(_entry_host(item) == host for item in entries):
        return True
    if bool(getattr(scope, "allow_subdomains", False)):
        for item in getattr(scope, "targets", None) or []:
            parent = _entry_host(item)
            if parent and host.endswith("." + parent):
                return True
    return False


def _node_host(node: dict) -> str:
    host = _entry_host(node.get("key") or "")
    if host:
        return host
    tags = node.get("tags") or []
    if isinstance(tags, str):
        tags = [tags]
    for tag in tags:
        text = str(tag or "")
        if text.startswith("host:"):
            return _norm_host(text[5:])
    return ""


def _verified_pivot_allows(graph: dict | None, host: str) -> bool:
    """只认受现有图守卫约束的 pivot 记录，不把普通 LEADS_TO 当授权。"""
    if not graph or not host:
        return False
    nodes = {
        str(n.get("key") or ""): n
        for n in graph.get("nodes") or []
        if isinstance(n, dict) and n.get("key")
    }
    for edge in graph.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        dst = str(edge.get("to") or edge.get("dst") or "")
        dst_node = nodes.get(dst, {})
        dst_host = _entry_host(dst) or _node_host(dst_node)
        if dst_host != host:
            continue
        if str(dst_node.get("status") or "").strip().lower() in _BAD_NODE_STATES:
            continue
        relation = str(edge.get("relation") or "").strip().upper()
        edge_verified = edge.get("verified") is True or str(
            edge.get("status") or ""
        ).strip().lower() == "verified"
        if relation == "PIVOTS_TO":
            src = nodes.get(str(edge.get("from") or edge.get("src") or ""), {})
            src_state = str(src.get("status") or "").strip().lower()
            # PIVOTS_TO 的写入守卫要求已控 RCE/shell；测试/导入图也可用显式 verified 标记。
            if edge_verified or (
                src.get("is_rce") is True and src_state not in _BAD_NODE_STATES
            ):
                return True
        # SSRF 的 LEADS_TO 终点已由 report_pivot_capability 扩进 Scope，这里单独走 Scope 判定；
        # 不接受 rationale 文本自报为 verified，避免普通 add_edge 伪造授权。
    return False


def target_authorization(target: str, scope: Any, graph: dict | None) -> dict:
    """返回内层目标授权结论；此函数不做 DNS 解析，也不发起网络请求。"""
    raw, host, port = _http_url(target)
    if _scope_allows(scope, host):
        return {"allowed": True, "via": "scope", "target": raw, "host": host, "port": port}
    if _verified_pivot_allows(graph, host):
        return {
            "allowed": True, "via": "verified_pivot", "target": raw,
            "host": host, "port": port,
        }
    return {
        "allowed": False, "via": "none", "target": raw, "host": host, "port": port,
        "reason": (
            f"内层目标 {host} 不在已授权 Scope，且没有图上 verified pivot。"
            "先用现有跳板核实并通过 report_pivot_capability 登记；禁止改成攻击机直连。"
        ),
    }


def registration_hint(graph: dict | None = None) -> str:
    available: list[str] = []
    for node in (graph or {}).get("nodes") or []:
        if not isinstance(node, dict):
            continue
        detail = _detail(node)
        if isinstance(detail.get("channel"), dict):
            available.append(str(node.get("id") or node.get("key") or ""))
    listing = "、".join(x for x in available[:6] if x) or "（无显式登记通道）"
    return (
        f"图上显式通道：{listing}。relay_http 不接受 inline template，也不会降级为 run_cmd 直连。"
        "SSRF 用 report_pivot_capability(..., mechanism='ssrf_direct', "
        "template='http://entry/fetch?url={P}') 登记。"
        "RCE/webshell 需在已确认 is_rce=true 的 foothold/RCE 节点登记 "
        "detail.channel={'kind':'rce','template':'http://entry/shell.php?cmd={P}',"
        "'outer_method':'GET','echo':true}；或登记 "
        "{'kind':'webshell','template':'http://entry/shell.php','command_param':'cmd',"
        "'outer_method':'POST'}。旧通道若缺 kind 且不能由 ssrf_* note 唯一判定，会被拒绝。"
    )


def _detail(node: dict) -> dict:
    raw = node.get("detail")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            return {}
    return raw if isinstance(raw, dict) else {}


def _channel_kind(node: dict, channel: dict) -> str:
    raw_kind = ""
    for key in ("kind", "channel_type", "mode", "type"):
        if channel.get(key):
            raw_kind = str(channel.get(key) or "").strip().lower()
            break
    if raw_kind in _SSRF_KINDS:
        return "ssrf"
    if raw_kind in _RCE_KINDS:
        if not (node.get("is_rce") is True or str(node.get("type") or "") == "foothold"):
            raise RelayError(
                "channel_not_rce",
                "RCE/webshell 模板只能挂在已确认 is_rce=true 的 RCE/foothold 节点",
            )
        return "rce"
    if raw_kind:
        raise RelayError(
            "unsupported_channel",
            f"通道 kind={raw_kind!r} 不能安全泛化；仅支持显式 ssrf/rce/webshell",
        )
    note = str(channel.get("note") or "").lower()
    if str(node.get("type") or "") != "foothold" and re.search(r"\bssrf(?:_|\b)", note):
        return "ssrf"  # 兼容 report_pivot_capability 现有登记格式
    raise RelayError(
        "ambiguous_channel",
        "旧通道缺少可安全判定的 kind，拒绝猜测。请按登记提示补 kind=ssrf 或 kind=rce/webshell",
    )


def resolve_channel(graph: dict | None, ref: str) -> tuple[dict, dict, str]:
    wanted = str(ref or "").strip()
    if not wanted:
        raise RelayError("channel_required", "channel 必填，且必须引用图上已登记通道")
    matches: list[tuple[dict, dict]] = []
    found_without_channel = False
    for node in (graph or {}).get("nodes") or []:
        if not isinstance(node, dict):
            continue
        names = {str(node.get(k) or "") for k in ("id", "key", "title")}
        if wanted not in names:
            continue
        channel = _detail(node).get("channel")
        if not isinstance(channel, dict):
            found_without_channel = True
            continue
        matches.append((node, channel))
    if not matches:
        why = "节点存在但没有 detail.channel" if found_without_channel else "找不到该已登记通道"
        raise RelayError("channel_not_found", f"{why}：{wanted}")
    if len(matches) != 1:
        raise RelayError("ambiguous_channel", f"通道引用 {wanted!r} 命中多个节点，请改用唯一 id/key")
    node, channel = matches[0]
    if str(node.get("status") or "").strip().lower() in _BAD_NODE_STATES:
        raise RelayError("channel_not_verified", "通道所在节点未处于可复用状态")
    if channel.get("verified") is False:
        raise RelayError("channel_not_verified", "通道登记明确标记 verified=false，拒绝复用")
    if not str(channel.get("template") or "").strip():
        raise RelayError("bad_channel", "已登记通道缺 template")
    return node, dict(channel), _channel_kind(node, channel)


def explicit_channel_spec(text: Any) -> dict:
    """只读取交接里机器可辨的 ``relay_*`` 字段，绝不从普通 URL 猜通道。

    支持一行 ``relay_channel={...}`` JSON，或 ``relay_template=...``、
    ``relay_kind=webshell`` 等标签。畸形 JSON 会返回 ``_error``，调用方必须拒绝登记。
    """
    blob = str(text or "")[:16_000]
    match = re.search(r"(?im)^\s*relay_channel\s*[:=]\s*(\{[^\r\n]*\})\s*$", blob)
    if match:
        try:
            value = json.loads(match.group(1))
        except (TypeError, ValueError, json.JSONDecodeError):
            return {"_error": "relay_channel 必须是单行 JSON 对象"}
        if not isinstance(value, dict):
            return {"_error": "relay_channel 必须是单行 JSON 对象"}
        return dict(value)
    labels = {
        "template": "relay_(?:channel_)?template",
        "kind": "relay_(?:channel_)?kind",
        "node_key": "relay_(?:channel_)?node_key",
        "command_param": "relay_(?:channel_)?command_param",
        "outer_method": "relay_(?:channel_)?outer_method",
    }
    out: dict[str, Any] = {}
    for key, pattern in labels.items():
        found = re.search(rf"(?im)^\s*{pattern}\s*[:=]\s*([^\s\r\n]+)\s*$", blob)
        if found:
            out[key] = found.group(1).strip()
    found = re.search(r"(?im)^\s*relay_(?:channel_)?echo\s*[:=]\s*(true|false|1|0)\s*$", blob)
    if found:
        out["echo"] = found.group(1).lower() in ("true", "1")
    return out


def registration_candidate(
    graph: dict | None,
    *,
    node_key: str = "",
    current_host: str,
    scope: Any,
    kind: str,
    template: str,
    command_param: str = "",
    outer_method: str = "",
    echo: bool = True,
    source: str = "report_shell",
) -> dict:
    """校验并生成可写入 ``detail.channel`` 的 RCE/webshell 通道。

    这是纯函数，不访问网络。外层模板主机必须等于本次已授权立足点 host 且属于
    Scope；节点必须是图上已确认的 RCE/foothold。任何未知类型、隐式公网入口、
    多节点猜测或畸形模板都 fail-closed。
    """
    wanted = str(node_key or "").strip()
    host = _norm_host(current_host or "")
    try:
        nodes = [n for n in (graph or {}).get("nodes") or [] if isinstance(n, dict)]
        if wanted:
            matches = [n for n in nodes if wanted in {
                str(n.get("id") or ""), str(n.get("key") or ""),
            }]
        else:
            if not host:
                raise RelayError("host_required", "自动登记必须提供当前授权 host，不能猜入口")
            matches = [
                n for n in nodes
                if _node_host(n) == host
                and str(n.get("type") or "") in ("foothold", "goal")
                and n.get("is_rce") is True
                and str(n.get("status") or "").strip().lower() not in _BAD_NODE_STATES
            ]
        if len(matches) != 1:
            code = "ambiguous_channel" if len(matches) > 1 else "channel_not_found"
            raise RelayError(code, "自动登记要求唯一、已确认的 RCE/webshell 节点")
        node = matches[0]
        actual_key = str(node.get("key") or wanted)
        if str(node.get("status") or "").strip().lower() in _BAD_NODE_STATES:
            raise RelayError("channel_not_verified", "立足点节点状态不可复用")
        node_host = ""
        tags = node.get("tags") or []
        if isinstance(tags, str):
            tags = [tags]
        for tag in tags:
            if str(tag or "").startswith("host:"):
                node_host = _norm_host(str(tag)[5:])
                break
        if not node_host and "@" in str(node.get("key") or ""):
            node_host = _node_host(node)
        if node_host and host and node_host != host:
            raise RelayError(
                "channel_host_mismatch",
                f"节点 host={node_host} 与当前授权 host={host} 不同，拒绝跨主机挂通道",
            )
        if not (
            node.get("is_rce") is True
            or str(node.get("type") or "") in ("foothold", "goal")
        ):
            raise RelayError("channel_not_rce", "自动登记只允许已确认 RCE/webshell 节点")
        raw_kind = str(kind or "").strip().lower()
        if raw_kind not in _RCE_KINDS:
            raise RelayError(
                "unsupported_channel",
                f"通道类型 {raw_kind or '(missing)'!r} 不能自动泛化为 HTTP relay；"
                "reverse-shell/ssh/未知类型保持原访问，不登记",
            )
        raw_template = str(template or "").strip()
        if not raw_template:
            raise RelayError("template_required", "自动登记需要显式 channel_template（含 {P} 或 command_param）")
        _raw, template_host, _port = _http_url(raw_template, code="bad_channel")
        if not host or template_host != host:
            raise RelayError(
                "channel_host_mismatch",
                f"模板 host={template_host or '?'} 必须等于当前立足点授权 host={host or '?'}；"
                "禁止猜新的公网入口",
            )
        if not _scope_allows(scope, template_host):
            raise RelayError("out_of_scope", f"模板 host={template_host} 不在当前授权 Scope")
        channel = {
            "kind": "webshell" if raw_kind in ("webshell", "web_shell") else "rce",
            "template": raw_template,
            "command_param": str(command_param or "").strip(),
            "outer_method": str(outer_method or "").strip().upper(),
            "echo": bool(echo), "egress": False, "verified": True,
            "protocols": ["http", "https"],
            "note": f"explicit {source} template on authorized host {host}"[:200],
        }
        if not channel["command_param"]:
            channel.pop("command_param")
        if not channel["outer_method"]:
            channel.pop("outer_method")
        # 复用 relay 的同一套模板校验；这里只构造，不发请求。
        build_rce_request(channel, "printf ctfagent-registration-check")
        _channel_kind(node, channel)
        existing = _detail(node).get("channel")
        if isinstance(existing, dict):
            return {
                "ok": True, "registered": False, "code": "already_registered",
                "node_key": actual_key, "channel": existing,
                "message": "节点已有显式通道，自动登记未覆盖它",
            }
        return {
            "ok": True, "registered": True, "code": "registered",
            "node_key": actual_key, "channel": channel,
            "message": f"已把显式 {channel['kind']} 模板登记到 {actual_key}，relay_http 可复用",
        }
    except RelayError as exc:
        return {
            "ok": False, "registered": False, "code": exc.code,
            "node_key": wanted, "channel": None, "message": exc.message,
        }
    except Exception as exc:  # noqa: BLE001 - 登记路径同样 fail-closed
        return {
            "ok": False, "registered": False, "code": "registration_error",
            "node_key": wanted, "channel": None,
            "message": f"通道登记校验失败：{type(exc).__name__}: {exc}",
        }


def build_rce_curl(
    target: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | None = None,
    preserve_path: bool = True,
    timeout: float = DEFAULT_TIMEOUT,
) -> str:
    """构造一条参数固定的 curl；target/header/body 全部作为独立 shell 参数引用。"""
    target, _, _ = _http_url(target)
    method = _method(method)
    headers = _headers(headers or {})
    body = _body(body)
    timeout = _timeout(timeout)
    parts = [
        "curl", "--silent", "--show-error",
        "--proto", "=http,https", "--max-time", format(timeout, "g"),
        "--request", method,
    ]
    if preserve_path:
        parts.append("--path-as-is")
    # 不跟随重定向，避免已授权初始 URL 把后续请求带出 Scope。
    parts += ["--write-out", shlex.quote(f"\n{_STATUS_MARK}:%{{http_code}}\n")]
    for name, value in headers.items():
        parts += ["--header", shlex.quote(f"{name}: {value}")]
    if body is not None:
        parts += ["--data-binary", shlex.quote(body)]
    parts += ["--url", shlex.quote(target)]
    return " ".join(shlex.quote(p) if i == 0 else p for i, p in enumerate(parts))


def _validate_template(template: str, *, placeholder_required: bool) -> None:
    if len(template) > 2048 or re.search(r"[\r\n\x00]", template):
        raise RelayError("bad_channel", "通道 template 过长或含控制字符")
    has_placeholder = "{P}" in template or "{P_RAW}" in template
    if placeholder_required and not has_placeholder:
        raise RelayError("bad_channel", "URL 模板必须在查询参数中包含 {P}")
    if has_placeholder:
        try:
            query = urlsplit(template).query
        except ValueError:
            raise RelayError("bad_channel", "通道 template 无法解析") from None
        if "{P}" not in query and "{P_RAW}" not in query:
            raise RelayError("bad_channel", "为防主机替换，{P} 只允许出现在外层 URL 查询参数")


def build_rce_request(channel: dict, command: str) -> dict:
    """把固定 curl 命令交给已登记 webshell；不接纳调用方提供的外层命令。"""
    template = str(channel.get("template") or "").strip()
    param = str(channel.get("command_param") or channel.get("param") or "").strip()
    static_headers = _headers(channel.get("headers") or {})
    if "{P}" in template or "{P_RAW}" in template:
        _validate_template(template, placeholder_required=True)
        url = build_channel_url({"template": template}, command, raw=False)
        outer_method = _method(channel.get("outer_method") or "GET")
        data = None
    elif param:
        _validate_template(template, placeholder_required=False)
        if not _PARAM_NAME.fullmatch(param):
            raise RelayError("bad_channel", "command_param 非法")
        url = template
        outer_method = _method(channel.get("outer_method") or "POST")
        data = urlencode({param: command})
        if not any(k.lower() == "content-type" for k in static_headers):
            static_headers["Content-Type"] = "application/x-www-form-urlencoded"
    else:
        raise RelayError(
            "bad_channel",
            "RCE 模板必须含 {P}，或显式提供 command_param；拒绝把任意 shell 模板当通道",
        )
    _http_url(url, code="bad_channel")
    return {"url": url, "method": outer_method, "headers": static_headers, "data": data}


def proof_of_execution(
    output: Any = "",
    *,
    marker: str = "",
    status: int | None = None,
    side_effect: bool | str = False,
    oob_pending: bool = False,
    oob_observed: bool | str = False,
    echo: bool = True,
    error: str = "",
) -> dict:
    """归纳执行证明，而不是根据 HTTP 200/404/not found 猜成功。

    ``side_effect=True`` 只应由调用方在独立观察到文件/状态变化后传入；relay 工具自身
    不会根据响应文本设置它。marker 是预期之外的直接输出证据，至少六个字符。
    """
    text = str(output or "")
    expected = str(marker or "")
    state = "not_proven"
    proven = False
    next_step = ""
    if side_effect:
        state, proven = "side_effect", True
        detail = str(side_effect) if isinstance(side_effect, str) else "独立核对的副作用已观察"
        summary = f"执行由独立 side effect 证明：{_clip(detail, 200)}"
    elif oob_observed:
        state, proven = "oob_callback", True
        detail = str(oob_observed) if isinstance(oob_observed, str) else "唯一 token 回调已核对"
        summary = f"执行由独立 OOB 回调证明：{_clip(detail, 200)}"
    elif len(expected) >= 6 and expected in text:
        state, proven = "direct_output", True
        summary = "预期 marker 出现在直接输出中，记为 direct_output"
    elif error:
        # 超时、守卫拒绝或连接失败没有产生盲响应，不能把传输问题写成"等待 OOB"。
        state = "not_proven"
        summary = "通道未完成可核对的请求，执行未证明"
    elif oob_pending or not echo or not text.strip():
        state = "oob_required"
        summary = "当前通道无可核对直接回显，执行尚未证明"
        next_step = _NO_ECHO_HINT
    else:
        summary = "仅收到 HTTP 响应/普通文本，未观察到 marker 或独立副作用，执行未证明"
        if status is not None:
            summary += f"（HTTP {status} 本身不是执行证据）"
        if re.search(r"\bnot[ _-]?found\b", text, re.IGNORECASE):
            summary += "；not found 同样不能证明执行"
    if error and not proven:
        summary += f"；通道错误：{_clip(error, 160)}"
    return {
        "state": state,
        "proof": state,
        "proven": proven,
        "summary": summary,
        "next_step": next_step,
    }


def _failed(code: str, message: str, *, channel: str = "", target: str = "") -> dict:
    return {
        "ok": False, "code": code, "error": _clip(message, 1600),
        "channel": channel, "target": target, "status": 0, "outer_status": 0,
        "headers": {}, "body": "", "body_length": 0, "truncated": False,
        "proof": proof_of_execution(error=message),
    }


async def relay_http(
    ctx: Any,
    graph: dict | None,
    *,
    channel: str,
    target: str,
    method: str = "GET",
    headers: dict | str | None = None,
    body: str | None = None,
    preserve_path: bool = True,
    timeout: float = DEFAULT_TIMEOUT,
    proof_marker: str = "",
) -> dict:
    """执行一次受控 relay；所有异常都变成有界结果，不切换传输路径。"""
    ref = str(channel or "").strip()
    try:
        auth = target_authorization(target, getattr(ctx, "scope", None), graph)
        if not auth["allowed"]:
            raise RelayError("out_of_scope", auth["reason"])
        target = auth["target"]
        method = _method(method)
        hdrs = _headers(headers)
        data = _body(body)
        seconds = _timeout(timeout)
        expected_marker = str(proof_marker or "")
        request_material = "\n".join(
            [target, data or ""]
            + [item for pair in hdrs.items() for item in pair]
        )
        if len(expected_marker) >= 6 and expected_marker in request_material:
            raise RelayError(
                "bad_marker",
                "proof_marker 不得出现在 target/headers/body 中，避免把请求回显误当执行证据",
            )
        node, ch, kind = resolve_channel(graph, ref)
        channel_id = str(node.get("id") or node.get("key") or ref)
        command = ""
        if kind == "ssrf":
            template = str(ch.get("template") or "")
            _validate_template(template, placeholder_required=True)
            # 始终使用现有构造函数并 URL 编码；绝不把内层 URL 改成本机请求 URL。
            outer_url = build_channel_url(ch, target, raw=False)
            _http_url(outer_url, code="bad_channel")
            request = {
                "url": outer_url, "method": method, "headers": hdrs, "data": data,
            }
        else:
            command = build_rce_curl(
                target, method=method, headers=hdrs, body=data,
                preserve_path=bool(preserve_path), timeout=seconds,
            )
            request = build_rce_request(ch, command)
        awaitable = ctx.http(
            request["url"], method=request["method"], headers=request["headers"],
            data=request["data"],
        )
        try:
            response = await asyncio.wait_for(awaitable, timeout=seconds)
        except TimeoutError:
            raise RelayError(
                "timeout",
                f"relay 在 {seconds:g}s 后取消等待；远端 curl 也有 --max-time，未转直连、未继续挂起",
            ) from None
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - 适配器异常必须 fail-closed
            raise RelayError("transport_error", f"外层通道异常：{type(exc).__name__}: {exc}") from None
        if not isinstance(response, dict):
            raise RelayError("transport_error", "外层通道返回了未知结果类型")
        outer_status = int(response.get("status") or 0)
        response_body = str(response.get("text") or response.get("body") or "")
        if response.get("blocked"):
            raise RelayError(
                "outer_blocked",
                f"外层通道被现有守卫拒绝：{response.get('error') or 'blocked'}",
            )
        if response.get("error") and not response_body:
            raise RelayError("transport_error", str(response.get("error")))
        inner_status = outer_status
        if kind == "rce":
            matches = list(_STATUS_RE.finditer(response_body))
            if matches:
                inner_status = int(matches[-1].group(1))
                response_body = _STATUS_RE.sub("\n", response_body).strip("\n")
        echo = bool(ch.get("echo", True))
        proof = proof_of_execution(
            response_body, marker=expected_marker, status=inner_status,
            echo=echo, error=str(response.get("error") or ""),
        )
        response_headers = response.get("headers") or {}
        if not isinstance(response_headers, dict):
            response_headers = {}
        bounded_headers = {
            str(k)[:128]: _clip(v, 1000)
            for k, v in list(response_headers.items())[:30]
        }
        return {
            "ok": True, "code": "", "error": str(response.get("error") or ""),
            "channel": channel_id, "kind": kind, "target": target,
            "authorization": auth["via"], "method": method,
            "preserve_path": bool(preserve_path), "timeout": seconds,
            "outer_url": _clip(request["url"], 2000),
            "outer_method": request["method"], "outer_status": outer_status,
            "status": inner_status, "headers": bounded_headers,
            "body": _clip(response_body, MAX_RESPONSE_CHARS),
            "body_length": len(response_body),
            "truncated": len(response_body) > MAX_RESPONSE_CHARS,
            "controlled_command": _clip(command, 4000) if command else "",
            "proof": proof,
        }
    except RelayError as exc:
        return _failed(exc.code, exc.message, channel=ref, target=str(target or "")[:MAX_TARGET_CHARS])
    except Exception as exc:  # noqa: BLE001 - 最外层也必须 fail-closed
        # 防 fail-open：包括坏图结构、非法端口和不可预期适配器错误。
        return _failed(
            "relay_error", f"relay fail-closed：{type(exc).__name__}: {exc}",
            channel=ref, target=str(target or "")[:MAX_TARGET_CHARS],
        )


def format_result(result: dict) -> str:
    """生成有界、可直接落证据收据的模型视图。"""
    proof = result.get("proof") or proof_of_execution()
    lines = [
        (
            f"[relay_http] channel={result.get('channel') or '(unknown)'} "
            f"kind={result.get('kind') or 'unknown'} target={_clip(result.get('target'), 500)}"
        ),
        f"执行证明: {proof.get('state') or 'not_proven'} — {proof.get('summary') or ''}",
    ]
    if result.get("authorization"):
        lines.append(f"内层授权依据: {result['authorization']}；未转换为攻击机直连")
    if result.get("outer_url"):
        lines.append(
            f"外层请求: {result.get('outer_method')} {_clip(result.get('outer_url'), 1400)}"
        )
    if result.get("controlled_command"):
        lines.append(f"受控 RCE 命令: {_clip(result.get('controlled_command'), 1400)}")
    if result.get("ok"):
        lines.append(
            f"外层 HTTP {result.get('outer_status')}；内层 HTTP {result.get('status')}；"
            f"响应 {result.get('body_length')} 字符"
        )
    else:
        lines.append(f"拒绝/失败[{result.get('code') or 'relay_error'}]: {result.get('error')}")
    if proof.get("next_step"):
        lines.append(str(proof["next_step"]))
    if result.get("truncated"):
        lines.append("响应已按 relay 上限截断；不得把预览当完整输出。")
    if result.get("headers"):
        lines.append("----- HEADERS -----")
        lines.extend(f"{k}: {v}" for k, v in list(result["headers"].items())[:30])
    if result.get("body"):
        lines += ["----- BODY -----", str(result["body"])]
    return _clip("\n".join(lines), MAX_RESULT_CHARS)


__all__ = [
    "MAX_RESPONSE_CHARS", "RelayError", "build_rce_curl", "build_rce_request",
    "explicit_channel_spec", "format_result", "proof_of_execution",
    "registration_candidate", "registration_hint", "relay_http",
    "resolve_channel", "target_authorization",
]
