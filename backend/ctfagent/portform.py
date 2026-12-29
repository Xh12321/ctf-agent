"""端口形态闸：`open` 不是结论，`形态已判` 才是。

## 为什么（T-Vuls 2026-12-08 那一轮，96 份 self-log）

同一轮里两条台账原话：

- 007：``9000/tcp open cslistener?（curl 打 9000 无任何 HTTP 状态行，符合 PHP-FPM FastCGI 监听特征）``
- 009：``9000（HTTP 请求直接 Connection reset by peer，形态符合 php-fpm/FastCGI 或题面所说「内部缓存节点」）``

两题都写成了「形态符合…」，然后**都没有下一步**。而随附的满分参照解里，009 的整条链
起点恰恰是这一步：

    php-fpm:9000 未授权 → PHP_VALUE: auto_prepend_file=php://input → 任意 PHP 执行
    → 读 flag1 → 从容器 fsockopen 打 Redis:6379 取第二面

所以「形态符合/疑似/看起来像」是**假判据**：它把一条待做的探测，记成了一条已完成的结论。
这个模块要拦的就是这种写法——只要台账里出现过 `端口 open`，就必须在台账里找到
**协议级证据**（真的跑过 FCGI/RESP/握手），否则收工门与简报都挂一句提醒。

## 口径

- **OPEN**：`9000/tcp open`、`OPEN: [9000]`、`9000 端口开`、`9000/tcp 开放` 这类扫描回执。
  只有列在 `FAMILIES` 里的端口才管（80/443/8080 这类 Web 端口不管，避免噪声）。
- **形态证据**：必须落在**同一行**（或同一行里有族别名）的协议级 token，例如
  `fastcgi.py baseline`、`FCGI_GET_VALUES`、`auto_prepend_file`、`+PONG`、`redis-cli`、
  `mysql_native_password`、`ismaster`、`STAT pid`。
  「符合/疑似/看起来像/应该是」这类词**不算证据**。
- 判定是纯函数，不做 IO；接在 `flag_ledger.closing_claim_warning` 旁边一起用。
"""
from __future__ import annotations

import re
from typing import Any, Iterable

# ── 端口 → 协议族 ─────────────────────────────────────────────────────────────
# hint 是给人看的一句话「这一步该跑什么」，不是给模型自由发挥的命令模板。
FAMILIES: dict[int, dict[str, Any]] = {
    9000: {
        "family": "FastCGI/php-fpm",
        "aliases": ("fastcgi", "php-fpm", "phpfpm", "fcgi", "cslistener"),
        "evidence": (
            r"fastcgi\.py\s+(?:baseline|fuzz|bypass|attr|rce)",
            r"FCGI_[A-Z_]{3,}",
            r"auto_prepend_file",
            r"SCRIPT_FILENAME\s*=",
            r"REQUEST_METHOD\s*=\s*GET\s+SCRIPT_FILENAME",
            r"\bcanned\b",
        ),
        "hint": "tools/webprobe/fastcgi.py baseline|fuzz；未授权 = 任意 PHP（auto_prepend_file=php://input）",
    },
    6379: {
        "family": "Redis",
        "aliases": ("redis",),
        "evidence": (r"redis-cli", r"\+PONG", r"-NOAUTH", r"-ERR unknown command", r"\bRESP\b"),
        "hint": "PING/DBSIZE/KEYS */CONFIG GET dir 走一遍；未授权 = 写 cron/authorized_keys 或读键",
    },
    3306: {
        "family": "MySQL/MariaDB",
        "aliases": ("mysql", "mariadb"),
        "evidence": (
            r"mysql_native_password",
            r"caching_sha2_password",
            r"mysql\s+-h\s+",
            r"mysqldump\s",
            r"\bHandshake\b",
            r"mysql_connect",
        ),
        "hint": "握手包/版本串 + 题面或配置里的账密；未授权 root@% 常见",
    },
    11211: {
        "family": "Memcached",
        "aliases": ("memcached", "memcache"),
        "evidence": (r"\bSTAT\s+\w+", r"\bVERSION\s+\d+\.\d+"),
        "hint": "stats / stats items / get 全键；常是会话或缓存里的凭据",
    },
    27017: {
        "family": "MongoDB",
        "aliases": ("mongo", "mongodb"),
        "evidence": (r"\bismaster\b", r"\bisMaster\b", r"maxBsonObjectSize", r"\bhelloOk\b"),
        "hint": "ismaster/hello 判活；未授权库直接 listDatabases",
    },
    5432: {
        "family": "PostgreSQL",
        "aliases": ("postgres", "pgsql"),
        "evidence": (r"pg_isready", r"\bpsql\s+-", r"PostgreSQL\s+\d+\.\d+", r"FATAL:\s+password"),
        "hint": "pg_isready/psql 握手；trust 认证常见",
    },
    2375: {
        "family": "Docker API",
        "aliases": ("docker",),
        "evidence": (r'"ApiVersion"', r"_ping.*200", r"Docker-Experimental", r"/containers/json"),
        "hint": "未授权 2375 = 宿主 root：/containers/json → exec",
    },
    9200: {
        "family": "Elasticsearch",
        "aliases": ("elastic",),
        "evidence": (r"cluster_name", r"you Know, for Search", r'"number_of_shards"'),
        "hint": "/_cat/indices 走一遍；未授权 = 全库读",
    },
}

# 扫描回执里的 open 写法。故意只认「已经判定为开」的行，不认“扫了/没扫”。
_OPEN_PATTERNS = (
    re.compile(r"(?<![\d.])(\d{2,5})/tcp\s+(?:open|opened)\b", re.I),
    re.compile(r"(?<![\d.])OPEN\b[^\n]{0,24}?\b(\d{2,5})\b", re.I),
    re.compile(r"(?<![\d.])(\d{2,5})\s*(?:/tcp)?\s*(?:端口)?\s*(?:是\s*)?(?:open|开放|开着|已开)\b", re.I),
    re.compile(r"\bport\s+(\d{2,5})\s+(?:is\s+)?open\b", re.I),
)

# 「像/疑似」这类软话术：出现在同一行时，不能当成形态证据（这是本模块存在的理由）。
_SOFT = re.compile(r"符合|疑似|看起来像|应该是|可能是|像\s*php|looks like|probably|maybe", re.I)

# 形态证据必须是**执行回执**，不能是「计划/知识库提示/下一步」。真数据里这两者贴得极近：
#   KB 提示：`看到【端口扫出 9000…】→ python3 tools/webprobe/fastcgi.py baseline <rpc>`
#   计划：  `Plan: use fastcgi.py to baseline, then read /etc/passwd`
#   回执：  `fastcgi.py baseline 10.0.181.144:9000 -> canned 200`
# 只认带结果/确认标记的行，并排除带意图标记的行（意图优先）。
_RESULT = re.compile(
    r"(rc=\d|exit_code|-{1,2}>|=>|返回|响应|回执|握手|canned|uid=\d|\+PONG|-NOAUTH|root@|"
    r"HTTP/\d\.\d|SQLSTATE|已确认|已验证|已打通|打通|CONFIRMED)",
    re.I,
)
_INTENT = re.compile(
    r"(禁止|不要|下一步|待验证|未验证|计划|\bPlan\b|plan:|建议|可以试|应该|需要|TODO|先\s*webprobe|→)",
    re.I,
)

# 扫描语境：行里出现这些词时，行内的受管端口就算「被扫到过」的候选。
# 为什么需要这一层：T-Vuls 009 的台账写的是「top-1000 仅 `80` 与 `9000`」——
# 没有 `open` 字样，但语义就是"这两个端口开着"。只认 nmap 字面会漏掉这种写法。
_SCANISH = re.compile(r"nmap|/tcp|\bport\b|端口|top-?1000|开放|\bopen\b|扫描|sweep", re.I)
_NUM = re.compile(r"(?<![\d.])(\d{2,5})(?![\d.])")


def _norm(texts: Iterable[Any]) -> str:
    return "\n".join(str(t or "") for t in texts)


def open_ports(*texts: Any) -> list[int]:
    """台账里被判定为 `open` 的端口（只保留管得着的族），升序去重。"""
    blob = _norm(texts)
    found: set[int] = set()
    for line in blob.splitlines():
        for pat in _OPEN_PATTERNS:
            for m in pat.finditer(line):
                try:
                    port = int(m.group(1))
                except (TypeError, ValueError):
                    continue
                if port in FAMILIES:
                    found.add(port)
    return sorted(found)


def candidate_ports(*texts: Any) -> list[int]:
    """比 `open_ports` 宽一档：扫描语境行里提到的受管端口也算候选。

    009 的台账写法（`top-1000 仅 80 与 9000`）没有 `open` 字样，但语义就是"开着"；
    只认 nmap 字面会把最贵的那次漏掉。
    """
    blob = _norm(texts)
    ports = set(open_ports(blob))
    for line in blob.splitlines():
        if not _SCANISH.search(line):
            continue
        for m in _NUM.finditer(line):
            try:
                port = int(m.group(1))
            except (TypeError, ValueError):
                continue
            if port in FAMILIES:
                ports.add(port)
    return sorted(ports)


def _family_judged(port: int, blob: str) -> bool:
    fam = FAMILIES.get(port) or {}
    aliases = tuple(str(a).lower() for a in fam.get("aliases") or ())
    ev = [re.compile(p, re.I) for p in fam.get("evidence") or ()]
    for line in blob.splitlines():
        low = line.lower()
        touched = str(port) in line or any(a in low for a in aliases)
        if not touched:
            continue
        if not any(e.search(line) for e in ev):
            continue
        # 只有「像/疑似」的软话术不算判过形态
        if _SOFT.search(line) and not re.search(r"baseline|fuzz|\+PONG|FCGI_|auto_prepend|ismaster", line, re.I):
            continue
        # 计划/知识库提示/下一步 ≠ 执行回执
        if _INTENT.search(line) or not _RESULT.search(line):
            continue
        return True
    return False


def unjudged(*texts: Any) -> list[dict[str, Any]]:
    """扫到过（含"top-1000 仅 80 与 9000"这种写法）但没有协议级证据的端口。"""
    blob = _norm(texts)
    out: list[dict[str, Any]] = []
    for port in candidate_ports(blob):
        if _family_judged(port, blob):
            continue
        fam = FAMILIES[port]
        out.append({"port": port, "family": fam["family"], "hint": fam["hint"]})
    return out


def warning(*texts: Any, limit: int = 3) -> str:
    """给收工门/简报的一句提醒；无需提醒时返回空串（不制造噪声）。"""
    rows = unjudged(*texts)
    if not rows:
        return ""
    rows = rows[: max(1, int(limit or 1))]
    items = [f"{r['port']}（{r['family']}）" for r in rows]
    hint = rows[0]["hint"]
    return (
        "⚠ 端口形态未判："
        + "、".join(items)
        + " 已判 `open`，但台账里没有协议级证据——「符合/疑似」不是结论。"
        + f"先跑一次形态基线再写死路：{hint}。"
    )


def line(*texts: Any) -> str:
    """简报用的一行（与 `timebox.line_for_project` 同一形状：空串=不插行）。"""
    return warning(*texts)


__all__ = ["FAMILIES", "open_ports", "candidate_ports", "unjudged", "warning", "line"]
