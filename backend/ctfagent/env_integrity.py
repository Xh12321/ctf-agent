"""工具输出的环境完整性分类与重复证据门控。

这里只识别有足够特征的**环境/拓扑问题**，不把利用失败、普通 HTTP 404
或 SQL 语法错误升级为环境阻塞。分类与停止判断均为纯函数；调用方按
``evidence_key`` 去重后，把独立证据数量传给 :func:`should_stop_repeated`。
"""
from __future__ import annotations

import re
from typing import Mapping

_REDIS = "redis_flag_container_mismatch"
_DATABASE = "database_init_failed"
_DEPENDENCY = "missing_dependency"
_DNS = "dns_or_alias_mismatch"
_PLATFORM = "platform_resource_unavailable"

_ACTIONS = {
    _REDIS: (
        "记录 redis-web 持旗、redis-service 执行或独立文件系统的原始证据；"
        "核对容器/主机映射并改查 redis-web 或其它主机/方法。"
        "禁止继续在 redis-service 后端用 find/grep 等全盘找旗。"
    ),
    _DATABASE: (
        "记录数据库初始化失败的原始证据；先核环境：数据库服务/别名、初始化日志、"
        ".sql 文件及其挂载和导入是否齐全，不要先换 payload；再换其它主机/方法验证。"
    ),
    _DEPENDENCY: (
        "记录缺失工具、模块或必需类的原始证据；先核对实际运行容器与依赖，"
        "使用已有替代方法或换其它主机验证，不要原样重复失败命令。"
    ),
    _DNS: (
        "记录无法解析的主机名/别名及原始错误；先核对服务别名、Docker 网络、DNS/"
        "/etc/hosts，再换其它主机或方法验证，不要把解析失败当成 payload 失败。"
    ),
    _PLATFORM: (
        "记录平台实例或资源不可用的原始证据；核对实例状态、容器/配额与平台健康，"
        "或换其它主机/方法，不要原样重复消耗同一不可用资源。"
    ),
}

_REDIS_WEB_RE = re.compile(r"\bredis[-_ ]web\b", re.I)
_REDIS_SERVICE_RE = re.compile(r"\bredis[-_ ]service\b", re.I)
_REDIS_FLAG_RE = re.compile(
    r"(?:flag\{|/flag(?:\b|\.)|"
    r"(?:holds?|contains?|stores?|has|found|reads?|located|持旗|包含|存在)"
    r"(?:\s+[\w./-]+){0,3}\s*\bflag\b|"
    r"\bflag\b\s+(?:is\s+)?(?:in|on|at|found|held|stored))",
    re.I,
)
_REDIS_EXEC_RE = re.compile(
    r"(?:\bRCE\b|command execution|execut(?:ed|ion)|remote command|命令执行|执行命令|"
    r"uid=\d+\(|independent file\s*systems?|separate file\s*systems?|"
    r"different containers?|独立文件系统|不同容器)",
    re.I,
)
_PDO_2002_RE = re.compile(
    r"(?:\bPDO(?:Exception)?\b|SQLSTATE\[HY000\])[^\n\r]{0,220}\[?2002\]?",
    re.I,
)
_DB_CONNECT_RE = re.compile(
    r"(?:"
    r"(?:database|db|mysql|mariadb|postgres(?:ql)?)[^\n\r]{0,120}"
    r"(?:connection (?:failed|refused)|could not connect|can(?:not|'t) connect|unable to connect)"
    r"|(?:could not connect|can(?:not|'t) connect|unable to connect|connection (?:failed|refused))"
    r"[^\n\r]{0,120}(?:database|db|mysql|mariadb|postgres(?:ql)?)"
    r")",
    re.I,
)
_SQL_MISSING_RE = re.compile(
    r"(?:"
    r"(?:[\w./-]+\.sql)\b[^\n\r]{0,100}"
    r"(?:missing|not found|no such file|failed to open|could not read|cannot open|缺(?:失|少)|不存在)"
    r"|(?:missing|not found|no such file|failed to open stream|could not read|cannot open|缺(?:失|少)|不存在)"
    r"[^\n\r]{0,100}(?:[\w./-]+\.sql)\b"
    r")",
    re.I,
)
_SQL_INIT_CONTEXT_RE = re.compile(
    r"(?:init(?:ializ(?:e|ation))?|docker-entrypoint|entrypoint-initdb|mysql|mariadb|"
    r"postgres(?:ql)?|database|\bdb\b|failed to open stream|could not read|cannot open|导入|挂载)",
    re.I,
)
_COMMAND_MISSING_RE = re.compile(
    r"(?:\bunzip\b[^\n\r]{0,60}(?:command not found|not installed|is missing|未安装|找不到)"
    r"|(?:command not found|not installed|is missing|未安装|找不到)[^\n\r]{0,60}\bunzip\b"
    r"|\b[\w.-]+:\s+command not found\b)",
    re.I,
)
_MODULE_MISSING_RE = re.compile(
    r"(?:ModuleNotFoundError|ImportError|No module named|No module named ['\"]tarlib['\"]|"
    r"\btarlib\b[^\n\r]{0,60}(?:missing|not installed|not found|缺失|未安装))",
    re.I,
)
_CLASS_MISSING_RE = re.compile(
    r"(?:\bClass\s+['\"][\w\\.-]+['\"]\s+not found\b|"
    r"\bClass\s+['\"]?[\w\\.-]+['\"]?\s+(?:is\s+)?missing\b|"
    r"必需类[^\n\r]{0,50}(?:缺失|不存在))",
    re.I,
)
_REQUIRED_FILE_MISSING_RE = re.compile(
    r"(?:\bFatal error\b|\bWarning: require_once\b|\bFailed opening required\b)"
    r"[^\n\r]{0,260}(?:unzip|tarlib|require|include|class|module)",
    re.I,
)
_DNS_RE = re.compile(
    r"(?:\bENOTFOUND\b|\bEAI_AGAIN\b|getaddrinfo[^\n\r]{0,80}(?:failed|error)|"
    r"could not resolve(?: host| hostname)?|temporary failure in name resolution|"
    r"name or service not known|nodename nor servname provided|no such host|"
    r"unknown host(?:name)?|主机(?:名|别名)[^\n\r]{0,40}(?:无法解析|不存在)|"
    r"(?:无法解析|解析失败)[^\n\r]{0,40}(?:主机|域名|别名))",
    re.I,
)
_PLATFORM_EXPLICIT_RE = re.compile(
    r"(?:"
    r"(?:platform|challenge|target|instance|environment|worker|runner|平台|靶机|实例|环境)"
    r"[^\n\r]{0,100}(?:resource[s]? unavailable|unavailable|not ready|not running|"
    r"insufficient resources?|resource[s]? exhausted|capacity exhausted|资源不可用|资源不足|未就绪|未运行)"
    r"|(?:resource[s]? unavailable|insufficient resources?|resource[s]? exhausted|资源不可用|资源不足)"
    r"[^\n\r]{0,100}(?:platform|challenge|target|instance|environment|worker|runner|平台|靶机|实例|环境)"
    r")",
    re.I,
)
_RESOURCE_RE = re.compile(
    r"(?:\bno space left on device\b|\bdisk quota exceeded\b|\bout of memory\b|"
    r"\boom[- ]killed\b|\bcannot allocate memory\b|\btoo many open files\b|"
    r"\bresource temporarily unavailable\b|\bcpu quota exceeded\b|\bmemory quota exceeded\b|"
    r"磁盘空间不足|内存不足|资源暂时不可用)",
    re.I,
)
_SQL_SYNTAX_ONLY_RE = re.compile(
    r"(?:SQLSTATE\[42000\]|error in your SQL syntax|SQL syntax error|syntax error at or near)",
    re.I,
)
_HTTP_404_RE = re.compile(r"(?:HTTP/\d(?:\.\d)?\s+404\b|\b404\s+Not Found\b)", re.I)
_LOCAL_SQL_MISSING_RE = re.compile(
    r"(?:failed to open stream|no such file|could not read|cannot open|缺失|不存在)",
    re.I,
)
_LOCAL_DEPENDENCY_RE = re.compile(
    r"(?:command not found|ModuleNotFoundError|ImportError|No module named|"
    r"failed opening required|failed to open stream|no such file|PHP Fatal error)",
    re.I,
)


def _evidence(text: str, pattern: re.Pattern[str]) -> str:
    """保留最小可审计证据行；不把整段目标输出塞进事件。"""
    match = pattern.search(text)
    if not match:
        return ""
    for line in text.splitlines():
        if pattern.search(line):
            return " ".join(line.strip().split())[:300]
    return " ".join(match.group(0).split())[:300]


def _issue(kind: str, confidence: float, evidence: str) -> dict[str, object]:
    evidence = " ".join(str(evidence or "").split())[:300]
    normalized = re.sub(r"\s+", " ", evidence, flags=re.S).strip().lower()
    return {
        "kind": kind,
        "action": _ACTIONS[kind],
        "confidence": float(confidence),
        "evidence": evidence,
        # 调用方按此键去重：相同报错重放不是新的独立证据。
        "evidence_key": f"{kind}:{normalized}",
    }


def classify_observation(text: str) -> dict[str, object] | None:
    """把一次工具观察分类为结构化环境 issue；无充分证据时返回 ``None``。

    Redis 错位必须同时看到 redis-web、redis-service、持旗线索和执行/文件系统
    分离线索，避免仅因题面提到两个服务就误报。普通 SQL 语法错误和 HTTP 404
    没有任何对应的环境特征，天然不会命中。
    """
    blob = str(text or "")
    if not blob.strip():
        return None

    if (
        _REDIS_WEB_RE.search(blob)
        and _REDIS_SERVICE_RE.search(blob)
        and _REDIS_FLAG_RE.search(blob)
        and _REDIS_EXEC_RE.search(blob)
    ):
        evidence = next(
            (" ".join(line.strip().split())[:300] for line in blob.splitlines()
             if _REDIS_FLAG_RE.search(line)
             and (_REDIS_WEB_RE.search(line) or _REDIS_SERVICE_RE.search(line))),
            "",
        )
        if not evidence:
            evidence = next(
                (" ".join(line.strip().split())[:300] for line in blob.splitlines()
                 if _REDIS_EXEC_RE.search(line)),
                "redis-web / redis-service flag and execution mismatch",
            )
        confidence = 0.98 if re.search(
            r"independent file\s*systems?|separate file\s*systems?|different containers?|独立文件系统|不同容器",
            blob, re.I,
        ) else 0.94
        return _issue(_REDIS, confidence, evidence)

    match = _PDO_2002_RE.search(blob)
    if match:
        return _issue(_DATABASE, 0.96, _evidence(blob, _PDO_2002_RE))
    match = _SQL_MISSING_RE.search(blob)
    if match and _SQL_INIT_CONTEXT_RE.search(blob):
        # Web 上请求某个 .sql 返回 404 是路径枚举结果，不是本地初始化缺件。
        if not (_HTTP_404_RE.search(blob) and not _LOCAL_SQL_MISSING_RE.search(blob)):
            return _issue(_DATABASE, 0.95, _evidence(blob, _SQL_MISSING_RE))
    match = _DB_CONNECT_RE.search(blob)
    if match:
        return _issue(_DATABASE, 0.88, _evidence(blob, _DB_CONNECT_RE))

    for pattern, confidence in (
        (_COMMAND_MISSING_RE, 0.96),
        (_MODULE_MISSING_RE, 0.96),
        (_REQUIRED_FILE_MISSING_RE, 0.97),
        (_CLASS_MISSING_RE, 0.94),
    ):
        if not pattern.search(blob):
            continue
        if _HTTP_404_RE.search(blob) and not _LOCAL_DEPENDENCY_RE.search(blob):
            continue  # Web 路径枚举的 404，不是本地工具/模块/require_once 缺件。
        return _issue(_DEPENDENCY, confidence, _evidence(blob, pattern))

    if _DNS_RE.search(blob):
        return _issue(_DNS, 0.93, _evidence(blob, _DNS_RE))

    if _PLATFORM_EXPLICIT_RE.search(blob):
        return _issue(_PLATFORM, 0.92, _evidence(blob, _PLATFORM_EXPLICIT_RE))
    if _RESOURCE_RE.search(blob):
        # 临时资源错误仍需第二次独立证据才建议停路线，见 should_stop_repeated。
        return _issue(_PLATFORM, 0.86, _evidence(blob, _RESOURCE_RE))

    # 显式保留语义：纯语法错误不是初始化/连接环境故障。
    if _SQL_SYNTAX_ONLY_RE.search(blob):
        return None
    return None


def should_stop_repeated(issue: Mapping[str, object] | None, count: int) -> bool:
    """独立证据达到两次才建议停止；``count`` 必须由调用方按证据键去重。"""
    if not isinstance(issue, Mapping) or issue.get("kind") not in _ACTIONS:
        return False
    if not (issue.get("evidence_key") or issue.get("evidence")):
        return False
    try:
        independent_count = int(count)
    except (TypeError, ValueError, OverflowError):
        return False
    return independent_count >= 2


def model_instruction(issue: Mapping[str, object], independent_count: int = 1) -> str:
    """生成短而明确的模型指令；只提示，不改变工具结果的错误状态。"""
    kind = str(issue.get("kind") or "")
    if kind not in _ACTIONS:
        return ""
    try:
        count = max(1, int(independent_count))
    except (TypeError, ValueError, OverflowError):
        count = 1
    evidence = str(issue.get("evidence") or "")[:180]
    if should_stop_repeated(issue, count):
        repetition = f"已有 {count} 次独立证据，建议停止这条路线并换其它主机/方法。"
    else:
        repetition = f"当前仅 {count} 次独立证据，不硬判死；不要原样重复同一路线。"
    return (
        f"【环境完整性·{kind}】证据：{evidence}\n"
        f"{_ACTIONS[kind]}{repetition}"
        "不得自动标记完成，不得虚构 flag。"
    )


__all__ = ["classify_observation", "model_instruction", "should_stop_repeated"]
