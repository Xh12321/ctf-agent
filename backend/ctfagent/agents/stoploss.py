"""三层停损：从「判重复」升级到「判无效」（机制 M5，2026-12-11）。

## 现有能力与缺口

已有的 `antispin.py` 判三件事：自造观测（声称看了输出却无 tool 调用）、
空转（≥4 轮无进展**且**最近 3 轮无 tool）、**同一条命令重复 ≥3 次**（`cmdnorm` 指纹）。
`agents/cmdcache.py` 只做命令级缓存去重。

缺的是 CHYing-agent 那套 ABANDON 的第二、三层：

| 层 | 它判什么 | 我们原来有没有 |
|---|---|---|
| 关键词层 | 输出里反复同一种失败（403/404/refused/timeout） | 没有 |
| 调用签名层 | 工具名 + **归一化路径** + 方法（**不带 IP/域名**） | 没有（只有整条命令指纹） |
| CVE 层 | 同一已知漏洞试 3 次不通 | 没有 |

为什么这层重要：模型完全可以**每次改一个参数**，在同一堵墙上撞十次而永远不触发
「重复命令」。签名层把"同一路径换参数"归到一起，才判得出"无效"。

## 三条设计纪律（都有踩坑依据）

1. **不带 IP/域名进签名**：CHYing 的踩坑记录——带 IP 会把「同目标不同目的」的探测
   误杀（一个站点的 /admin 和另一个站点的 /admin 不是同一件事，但要判的是"这个
   站点的 /admin 我试了 6 次"）。这里用「主目标标记 + 归一化路径」，主目标用占位符。
2. **不硬拒**：返回一段提示 + 建议降优先级，绝不拦截调用。误杀成本 > 漏杀收益
   （antispin 初版误报 533 次的教训写在 `antispin.py` 开头）。
3. **基础设施噪声不算失败**：502/503/504/timeout 这类由 `runner` 和 `faildistill`
   统一识别，这里复用同一套判据，避免把"环境抖了"写成"手法不行"。

## 补丁（2026-12-24）：连接层不通的**一批**地址要判死

上面第 3 条对**单一目标**是保守正确的（容器没起好 ≠ 我们的手法不行）。但它对**一批地址**
就错得离谱：T-Vuls 那轮某题的 6 个候选源站里 **5 个 ARP/路由不通**，而它们一直被当成"活目标、
只是还没打进去"，于是继续在到不了的地址上换写法。`refused`/`timeout` 全被归进 `infra` 之后，
这种"整批不在"在信号里**根本不存在**。

所以这里加一条**独立读数**（不动上面三条判据、不动 `kinds` 的既有语义）：

- 一条结果在**连接层**不通（refused / no route / unreachable / 100% loss / timeout），
  且能从 `url`/`command` 里认出**打的是哪个地址** → 记进 `dead_targets`；
- 同一地址重复很多次**只算一个**：容器没起好是"一个地址反复不通"，诱饵/不存在的源站是
  "**一批地址各自不通**" —— 用"不同地址数"就能把这两件事分开；
- 达到 `DEAD_TARGET_MIN`（默认 3）个不同地址时，`stop_note()` 多说一句：
  它们不是"还没打"，是"到不了"；换端口/换路径/换请求头都改不了连接层，
  要么回题面/平台核对目标真身，要么从已有立足点看路由。
"""
from __future__ import annotations

import hashlib
import re

# 关键词层：明确表示「这条路上没有东西」的响应特征
_DENY_RE = re.compile(r"(?i)\b(403|401|access denied|forbidden|unauthorized|"
                      r"not allowed|waf|blocked|拦截)")
_NOTFOUND_RE = re.compile(r"(?i)\b(404|410|not found|no such file|不存在)")
_REFUSED_RE = re.compile(r"(?i)(connection refused|econnrefused|拒绝连接)")
_TIMEOUT_RE = re.compile(r"(?i)(timed?[ _-]?out|etimedout|超时|timeout)")

# 基础设施噪声：不算「手法无效」
_INFRA_RE = re.compile(r"(?i)^(502|503|504|timeout|connection refused|"
                       r"interrupted|aborted|cancelled|no such file|"
                       r"module not found|command not found)\b")

_LAYER_RE = ((_DENY_RE, "denied"), (_NOTFOUND_RE, "notfound"),
             (_REFUSED_RE, "refused"), (_TIMEOUT_RE, "timeout"))

# 连接层不通（不是应用层拒绝）：这一类单独数"几个不同地址"，不进 `kinds`。
_TRANSPORT_RE = re.compile(
    r"(?i)(connection refused|econnrefused|拒绝连接|no route to host|"
    r"network is unreachable|destination (?:host )?unreachable|"
    r"host unreachable|100% packet loss|timed?[ _-]?out|etimedout|超时)"
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_HOST_RE = re.compile(r"[a-z][a-z0-9+.-]*://(?:[^@/\s]+@)?([^/:\s?#]+)", re.I)
_PORT_SUFFIX_RE = re.compile(r":\d{1,5}$")

# 多少个**不同**地址在连接层不通，才值得说一句"这批不在"。
DEAD_TARGET_MIN = 3


def target_of(url: str = "", command: str = "") -> str:
    """从一次调用的 url/command 里认出它打的地址（纯函数，认不出返回空串）。

    只做归一化：小写、去掉端口 —— `10.0.0.5:8080` 与 `10.0.0.5` 是同一个地址。
    不做任何"这是内网/这是诱饵"的判断，也不认题目知识。
    """
    text = str(url or "").strip()
    host = ""
    if text:
        m = _URL_HOST_RE.search(text)
        if m:
            host = m.group(1)
    if not host:
        blob = f"{url or ''} {command or ''}"
        m = _IPV4_RE.search(blob)
        if m:
            host = m.group(0)
    host = _PORT_SUFFIX_RE.sub("", host.strip().lower())
    return host


def is_transport_failure(text: str) -> bool:
    """这条结果是不是"连接层就没通"（纯函数）。"""
    return bool(_TRANSPORT_RE.search(str(text or "")))

# 显式失败类型前缀：`resolve_intent` 落库时标注，避免后续只能靠猜中文措辞
_PREFIX_RE = re.compile(r"^\[(denied|notfound|refused|timeout)\]", re.I)

# 路径归一化：去掉查询串/数字 id/长 hex，避免「换了 id」被当成新路径
_NUM_RE = re.compile(r"\d{2,}")
_HEX_RE = re.compile(r"\b[0-9a-fA-F]{8,}\b")
_URIPATH_RE = re.compile(r"https?://[^/\s]+(/[^\s'\"?]*)?")


def classify_failure(text: str) -> str:
    """把一段工具输出归到一类失败；认不出返回空串。纯函数。"""
    blob = str(text or "")
    if not blob:
        return ""
    # 显式标注优先（`resolve_intent` 会把本回合的失败类型写成 `[denied] …` 前缀）
    m = _PREFIX_RE.match(blob.strip())
    if m:
        return m.group(1).lower()
    for pat, label in _LAYER_RE:
        try:
            if pat.search(blob):
                return label
        except Exception:
            continue
    return ""


def is_infra_noise(text: str) -> bool:
    """502/超时/连接拒绝这类：是环境在抖，不是手法不行。"""
    return bool(_INFRA_RE.match(str(text or "").strip().lower()))


def normalize_path(raw: str) -> str:
    """把命令/URL 里的路径归一化：去主机、去查询串、数字 id 与长 hex 打码。"""
    s = str(raw or "").strip()
    if not s:
        return ""
    m = _URIPATH_RE.search(s)
    if m:
        s = m.group(1) or "/"
    else:
        # 命令形态：取第一个像路径的 token
        for tok in s.split():
            if tok.startswith("/"):
                s = tok
                break
    s = s.split("?", 1)[0].split("#", 1)[0]
    s = _HEX_RE.sub("<hex>", s)
    s = _NUM_RE.sub("<n>", s)
    return s[:120]


def failure_signature(tool: str, args: dict | None = None) -> str:
    """工具名 + 归一化路径 + 方法。**不含 IP/域名**，避免跨目标误杀。"""
    a = args or {}
    path = normalize_path(str(a.get("url") or a.get("command") or a.get("path") or ""))
    method = str(a.get("method") or "").strip().upper()
    raw = f"{str(tool or '').lower()}|{path}|{method}"
    return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:12]


# D-7（2026-12-16 审计）：`classify_failure` 只认 denied/notfound/refused/timeout。
# 「sqlmap: not injectable / hydra: 0 valid passwords / gobuster: 0 results」这类
# **未分类的无效结果**原来靠 by_sig 兜住，D-1 把 by_sig 移进 `if kind:` 后全丢了。
# 判据改成「不是明确成功就计」——D-1 要防的 200 OK 仍被挡住，零结果扫描重新可见。
# D-9（2026-12-16 审计）：原正则只认 `HTTP/1.x 2xx`，漏了 **HTTP/2 / 3xx**；
# 而 93.5% 的 HTTP 观察来自 run_cmd 里的裸 curl（没有 status 字段）→
# `HTTP/2 200` 被当失败、同一 URL 读 3 次就触发"换维度"（D-1 从窄口复发）。
_SUCCESS_RE = re.compile(
    r"(?i)^(?:HTTP/[123](?:\.\d)?\s+[23]\d\d\b|HTTP\s+[23]\d\d\b|"
    r"200 OK|login (?:success|ok)|认证成功)"
)

# D-3（2026-12-16 审计）：环境类失败——靶机/容器还没就绪时最常见的就是这两类。
_ENV_KINDS = frozenset({"refused", "timeout"})
# 我们自己 runner 掐掉的墙钟超时（`timeout after 90s`）：它说明「这条路慢」，不是环境抖动。
_OWN_WALL_TIMEOUT_RE = re.compile(r"(?i)timeout after\s+\d+(?:\.\d+)?\s*s")


def _own_wall_timeout(text: str) -> bool:
    return bool(_OWN_WALL_TIMEOUT_RE.search(str(text or "")))


def _clear_success(text: str, status: object = None, *, text_fallback: bool = True) -> bool:
    """是不是「明确成功」——成功不计入失败签名（D-1/D-7）。

    判据（任一成立即成功）：
    - HTTP `status` 2xx/3xx（http_request / run_cmd 的 payload 都带这个字段）；
    - 文本以 HTTP/[123] 2xx/3xx、200 OK、login success、认证成功 开头
      （observer 的 recent_trace 文本走这条；D-10 起，已知命令**不是** HTTP
      客户端时不再用这条兜底——`grep "HTTP/1.1 200"` 的命中不算成功）。
    """
    try:
        st = int(status or 0)
    except (TypeError, ValueError):
        st = 0
    if 200 <= st < 400:
        return True
    if not text_fallback:
        return False
    return bool(_SUCCESS_RE.match(str(text or "").strip()))


def collect_signals(rows, *, window: int = 12) -> dict:
    """从最近事件里统计三层信号。

    `rows` 形如 `[{"type": "tool"/"tool_result", "payload": {...}}, ...]`（时间正序），
    即 `loop._recent_events_rows()` 的返回形状。
    """
    results = [r for r in (rows or []) if str(r.get("type") or "") == "tool_result"][-window:]
    calls = [r for r in (rows or []) if str(r.get("type") or "") == "tool"][-window:]
    by_kind: dict[str, int] = {}
    by_sig: dict[str, int] = {}
    infra = 0
    last_path = ""
    dead: set[str] = set()
    for r in results:
        pl = r.get("payload") or {}
        text = " ".join(str(pl.get(k) or "") for k in
                        ("stdout_preview", "stderr_preview", "body", "error", "reason"))
        if not text.strip():
            continue
        # 连接层不通的地址：**单独**记，不进 `kinds`（D-3 的既有语义不动）。
        # 判"一批不在"靠"几个**不同**地址"，不靠同一个地址被拒几次。
        if is_transport_failure(text):
            _tgt = target_of(str(pl.get("url") or ""), str(pl.get("command") or ""))
            if _tgt:
                dead.add(_tgt)
        # 2026-12-15 审计 §9.3-①：**先分类，再判 infra**。
        # 原来顺序反了：infra 噪声直接 `continue`，于是 `timeout after 90s`
        # 这类（run_cmd 撞墙钟，最常见的墙）根本不产生失败类型 →
        # kinds={}、stop_note='' → M5 对这一整类墙全程失明。
        # 现在：能分类的（timeout/refused…）一律算失败类型；
        # 只有**认不出类型**的 502/503/连接拒绝之类才当环境抖动（infra 计数）。
        kind = classify_failure(text)
        if kind in _ENV_KINDS and not _own_wall_timeout(text):
            # D-3（2026-12-16 审计）：refused/timeout 绝大多数是容器还没起好/靶机没就绪，
            # 不是「这条战术无效」。归到 infra，不参与 tactic exhausted；
            # 但我们自己 runner 掐掉的 `timeout after Ns` 仍算失败（它说明这条路慢）。
            infra += 1
            continue
        if not kind and is_infra_noise(text):
            infra += 1
            continue
        if kind:
            by_kind[kind] = by_kind.get(kind, 0) + 1
            last_path = normalize_path(str(pl.get("url") or pl.get("command") or ""))
        # D-1 + D-7（2026-12-16）：只统计「失败签名」——
        # 明确成功（200 OK / HTTP 2xx / login success）不计；
        # **未分类的无效结果**（sqlmap not injectable 等）要计，否则"零结果=无效打法"看不见。
        tool = str(pl.get("tool") or "")
        _status = pl.get("status")
        _cmd = str(pl.get("command") or "")
        if _status is None:
            # recent_trace 的行没有 status 字段：按 command+输出再解析一次（D-10）
            try:
                from .http_status import http_status_from_stdout
                _status = http_status_from_stdout(text, _cmd)
            except Exception:
                _status = None
        # D-10：已知命令且不是 HTTP 客户端时，不再用文本兜底判成功
        # （`grep -r "HTTP/1.1 200"` 的行首状态行会被误吞）。
        _text_fallback = True
        if _cmd:
            try:
                from .http_status import looks_like_http_cmd
                _text_fallback = looks_like_http_cmd(_cmd)
            except Exception:
                _text_fallback = True
        _is_success = _clear_success(text, _status, text_fallback=_text_fallback)
        if kind or not _is_success:
            sig = failure_signature(tool, pl)
            if sig:
                by_sig[sig] = by_sig.get(sig, 0) + 1
    repeat_sig = ""
    repeat_n = 0
    for sig, n in sorted(by_sig.items(), key=lambda kv: -kv[1]):
        if n > repeat_n:
            repeat_sig, repeat_n = sig, n
    top_kind = ""
    if by_kind:
        top_kind = max(by_kind.items(), key=lambda kv: kv[1])[0]
    return {
        "results": len(results),
        "calls": len(calls),
        "kinds": by_kind,
        "top_kind": top_kind,
        "top_path": last_path,
        "repeat_signature": repeat_sig,
        "repeat_count": repeat_n,
        "infra": infra,
        "dead_targets": sorted(dead),
    }


def stop_note(signals: dict, *, min_kind: int | None = None, min_repeat: int | None = None) -> str:
    """把信号翻成一句注入文本；没到阈值返回空串（**不硬拒、不打断**）。"""
    s = signals or {}
    # 阈值单一来源：与 M3「已排除路径」共用 stop_threshold（2026-12-12 审计核验）
    if min_kind is None or min_repeat is None:
        try:
            from ..config import settings as _st
            _th = max(1, int(getattr(_st, "stop_threshold", 3) or 3))
        except Exception:
            _th = 3
        min_kind = _th if min_kind is None else min_kind
        min_repeat = _th if min_repeat is None else min_repeat
    kinds = s.get("kinds") or {}
    note_bits: list[str] = []
    total = sum(int(v or 0) for v in kinds.values())
    label = {"denied": "拒绝/拦截（401/403/WAF）", "notfound": "不存在（404）",
             "refused": "连接被拒", "timeout": "超时"}
    if total >= min_kind:
        top = max(kinds.items(), key=lambda kv: kv[1])[0]
        note_bits.append(
            f"最近 {int(s.get('results') or 0)} 次工具结果里有 {total} 次是同一种失败"
            f"（主要是{label.get(top, top)}）。"
        )
    if int(s.get("repeat_count") or 0) >= min_repeat:
        note_bits.append(
            f"同一个「工具+路径」签名已经出现 {int(s['repeat_count'])} 次"
            "（换参数不算换方向）。"
        )
    dead = [t for t in (s.get("dead_targets") or []) if t]
    dead_heavy = len(dead) >= max(2, int(DEAD_TARGET_MIN))
    if dead_heavy:
        note_bits.append(
            f"另有 {len(dead)} 个**不同**地址在连接层就不通（"
            + "、".join(dead[:3]) + ("…" if len(dead) > 3 else "")
            + "）：它们不是「还没打」，是「到不了」。"
        )
    if not note_bits:
        return ""
    tail = (
        "先回题面/平台核对目标真身（可能本来就不在），或从已有立足点看路由"
        "（`ip route`/`ping` 一发）；别在到不了的地址上换端口、换路径、换请求头。"
        "这条方向建议压到队列后面。"
    ) if dead_heavy else (
        "这不是催你重试，而是提醒：**换维度**（换入口/换协议/换认证面/换工具链），"
        "或先回读已有证据确认这条路上确实没东西。这条方向建议压到队列后面。"
    )
    return "【停损信号 · 判无效而非判重复】" + "".join(note_bits) + tail
