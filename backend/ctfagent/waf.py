"""WAF 控制观测的最小证据模型。

直连后端与 WAF 前端端口不同，只能说明部署环境存在旁路通道；它不是
WAF 绕过，也不能从 200/空响应推出任何绕过结论。
"""
from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit


_DIRECT_BACKEND_PORTS = frozenset({5000, 5001})


def is_direct_backend_port(port) -> bool:
    """常见开发后端端口提示；不是其它业务端点的允许/拒绝名单。"""
    try:
        return int(port) in _DIRECT_BACKEND_PORTS
    except (TypeError, ValueError, OverflowError):
        return False


def _port(url, scheme: str) -> int | None:
    try:
        value = url.port
    except (TypeError, ValueError):
        return None
    if value is not None:
        return int(value)
    if scheme == "http":
        return 80
    if scheme == "https":
        return 443
    return None


def waf_evidence(
    frontend,
    host,
    port,
    scheme="http",
    path="/",
    control_status=None,
    control_body="",
) -> dict:
    """汇总 WAF 控制响应，不回显敏感正文。

    ``frontend`` 是 WAF 控制入口，``host/port/scheme/path`` 是当前 API
    请求。两个有效端口不同时只标 ``environment_bypass``。
    """
    scheme = str(scheme or "http").lower()
    host = str(host or "").strip()
    path = str(path or "/")
    front = urlsplit(str(frontend or "").strip())
    try:
        direct_port = int(port)
    except (TypeError, ValueError, OverflowError):
        direct_port = 0
    front_port = _port(front, str(front.scheme or scheme).lower())
    environment_bypass = bool(
        front_port is not None and 1 <= direct_port <= 65535 and front_port != direct_port
    )
    try:
        status = int(control_status) if control_status is not None else None
    except (TypeError, ValueError, OverflowError):
        status = None
    body = str(control_body or "")
    # 只保留控制响应长度和粗粒度状态；不做厂商指纹或绕过推断。
    control_waf_signal = status in {403, 406, 429}
    display_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    direct_url = urlunsplit((scheme, f"{display_host}:{direct_port}", path, "", ""))
    return {
        "frontend": str(frontend or ""),
        "url": direct_url,
        "path": path,
        "control_status": status,
        "control_len": len(body),
        "control_waf_signal": control_waf_signal,
        "environment_bypass": environment_bypass,
        "direct_backend_hint": is_direct_backend_port(direct_port),
        "waf_bypass": False,
        "note": (
            "environment_bypass：当前 API 入口与 WAF 控制端口不同，"
            "仅作环境旁路提示，不是 WAF bypass。"
            if environment_bypass else
            "WAF 控制观测；200 或空响应均不构成 WAF bypass。"
        ),
    }


def _bool(value) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def flag_evidence(raw) -> dict:
    """生成 report_flag 的题内 WAF 快照；环境旁路绝不能升级成绕过声明。

    不保留正文，不写全局/上下文状态，因此一次提交的证据不会污染其它题。
    """
    if not isinstance(raw, dict):
        return {
            "environment_bypass": False, "waf_bypass": False,
            "waf_bypass_claim": False,
            "warning": "waf 证据必须是对象；已忽略畸形字段，不影响 flag 本身判定。",
        }
    environment_bypass = _bool(raw.get("environment_bypass"))
    requested_claim = _bool(raw.get("waf_bypass_claim", raw.get("waf_bypass")))
    claim = bool(requested_claim and not environment_bypass)
    try:
        status = int(raw["control_status"]) if raw.get("control_status") is not None else None
    except (TypeError, ValueError, OverflowError):
        status = None
    try:
        control_len = max(0, min(100_000_000, int(raw.get("control_len") or 0)))
    except (TypeError, ValueError, OverflowError):
        control_len = 0
    warning = ""
    if environment_bypass:
        warning = (
            "⚠ environment_bypass=true 只表示经不同端口/后端直连的环境旁路，"
            "不是 WAF bypass；本次强制记录 waf_bypass_claim=false。"
        )
    return {
        "frontend": str(raw.get("frontend") or "")[:1000],
        "url": str(raw.get("url") or "")[:1000],
        "path": str(raw.get("path") or "")[:1000],
        "control_status": status,
        "control_len": control_len,
        "control_waf_signal": _bool(raw.get("control_waf_signal")),
        "environment_bypass": environment_bypass,
        "direct_backend_hint": _bool(raw.get("direct_backend_hint")),
        "waf_bypass": bool(_bool(raw.get("waf_bypass")) and not environment_bypass),
        "waf_bypass_claim": claim,
        "warning": warning,
    }
