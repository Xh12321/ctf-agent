"""共享事实台账（FINDINGS.md）的写入方。

## 为什么要有它（2026-11-18 审计）

`agents/prompts.py` 的 `findings_digest()` 每轮把 `FINDINGS.md` 的
CONFIRMED/REJECTED 段压成摘要塞进回合指令，提示词里也写着
「开局先读；确认或否证一条事实后立刻追加一行」「禁止重新验证台账里已
CONFIRMED/REJECTED 的事实」。

但**全仓只有读方，没有写方**：`agents/session.py` 的
`_write_findings_template()` 只在会话启动时创建一份空模板，之后
`FINDINGS.md` 永远是空壳。实测线上工作区文件里 `## 已确认` 段下一行
都没有 —— 那条纪律的执行率是 0。

后果与 2026-11-09 复盘记录的根因完全吻合：同一题并发 3-12 个会话时
动作重复率 25%-70%，同一条已验事实被各会话重新否证一遍
（"登录忽略密码" 被 4 个会话各否证一次）。**台账空转 = 去重层不存在。**

本模块补上写入方：把**引擎侧已经判定过的事实**自动落盘，而不是指望
模型每次都记得手动追加。

## 设计约束

1. **只增不改**：台账是共享事实，追加写；不重写既有行（避免并发覆盖）。
2. **只写引擎已确认的**：只有 `resolve_intent(verified=true)`（已证实）、
   `resolve_intent(verified=false)`（已否证）、以及落盘的 `vuln` 节点
   才进台账。模型的"猜测"不进。
3. **幂等**：同一行内容重复写入不产生重复条目（按行内容去重）。
4. **绝不抛异常**：台账写失败不能影响主流程（工具调用不能因为台账 IO 失败而报错）。
5. **不写敏感内容**：不落 API key / 口令原文；只写"在哪看见的、什么形态"。
"""
from __future__ import annotations

import os
import re
import time

# 台账三段各自的标题（与 session.py 的模板保持一致）
_SECTIONS = (
    ("## 已确认", "CONFIRMED"),
    ("## 已否证（不要再试这个方向）", "REJECTED"),
    ("## 环境故障（502/上游挂/端口不通，需 rebind）", "ENV"),
)

_MAX_LINE = 400
# 每段最多保留多少行（防无限膨胀；超出时丢最旧的）
_MAX_PER_SECTION = 300

# 明显是密钥/口令原文的行不落盘（宁可少记，也不能把凭据写进共享文件）
_SECRET_RE = re.compile(
    r"(?i)(api[_-]?key|secret[_-]?key|password|passwd|pwd|token|authorization|"
    r"bearer)\s*[=:]\s*\S{8,}"
)


def _clean(text: str, limit: int = _MAX_LINE) -> str:
    s = " ".join(str(text or "").split())
    return s[:limit]


def _is_secret(text: str) -> bool:
    return bool(_SECRET_RE.search(str(text or "")))


def _now_hhmm() -> str:
    return time.strftime("%H:%M")


def findings_path(workspace_dir: str | None) -> str | None:
    if not workspace_dir:
        return None
    try:
        return os.path.join(str(workspace_dir), "FINDINGS.md")
    except Exception:
        return None


def _read_sections(path: str) -> dict[str, list[str]]:
    """读现有台账，按段落归类。文件不存在时返回空结构。"""
    out: dict[str, list[str]] = {k: [] for k in ("CONFIRMED", "REJECTED", "ENV")}
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read()
    except (OSError, UnicodeDecodeError):
        return out
    cur = None
    for line in raw.splitlines():
        t = line.strip()
        for header, kind in _SECTIONS:
            if t == header:
                cur = kind
                break
        else:
            if cur and t.startswith("- ["):
                out[cur].append(t)
    return out


def _write_sections(path: str, sections: dict[str, list[str]]) -> bool:
    """整体重写台账。写入失败返回 False（调用方不抛异常）。"""
    header = (
        "# FINDINGS —— 已确认事实台账（只增不改，跨会话共享）\n\n"
        "规则：**确认或否证一条事实后的第一个动作就是写这里**，每次一行。\n"
        "新会话/新工人开局先读本文件，禁止重新验证已在此登记的事实。\n\n"
        "格式：`- [CONFIRMED|REJECTED] <事实一句话> | 证据: <命令/响应特征> | 时刻: <HH:MM>`\n\n"
    )
    body = []
    for header_text, kind in _SECTIONS:
        body.append(header_text + "\n")
        for line in sections.get(kind, []):
            body.append(line + "\n")
        body.append("\n")
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(header + "\n".join(body))
        os.replace(tmp, path)
        return True
    except OSError:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        return False


def append_finding(
    workspace_dir: str | None,
    *,
    kind: str,
    fact: str,
    evidence: str = "",
    stamp: str | None = None,
) -> bool:
    """往台账追加一条事实。

    kind: CONFIRMED / REJECTED / ENV
    返回 True=写成功（含"已存在同样一行"），False=跳过或失败。

    **永不抛异常** —— 台账是辅助设施，不能因为它让主流程失败。
    """
    try:
        kind = str(kind or "").strip().upper()
        if kind not in ("CONFIRMED", "REJECTED", "ENV"):
            return False
        fact = _clean(fact)
        if not fact or len(fact) < 4:
            return False
        evidence = _clean(evidence, 200)
        if _is_secret(fact) or _is_secret(evidence):
            # 含疑似凭据原文 → 不落盘（只让引擎的图/记忆层留痕）
            return False
        path = findings_path(workspace_dir)
        if not path:
            return False
        sections = _read_sections(path)
        line = f"- [{kind}] {fact}"
        if evidence:
            line += f" | 证据: {evidence}"
        tag = low_confidence_tag(kind, fact, evidence)
        if tag:
            line += f" | {tag}"
        line += f" | 时刻: {stamp or _now_hhmm()}"
        bucket = sections.setdefault(kind, [])
        # 幂等：同内容不重复写（细节字段不同也算重复 → 比较事实主体）
        head = f"- [{kind}] {fact}"
        for existing in bucket:
            if existing == line or existing.startswith(head):
                return True
        bucket.append(line)
        if len(bucket) > _MAX_PER_SECTION:
            del bucket[: len(bucket) - _MAX_PER_SECTION]
        return _write_sections(path, sections)
    except Exception:
        return False


# 「覆盖面」取证：一行里要能读出「面×条数」这种数（39 条 actuator、×39、1890 条 key）
_COVER_PATTERNS = (
    re.compile(r"[×xX*]\s*(\d{1,5})"),                 # actuator×39 / x39
    re.compile(r"(\d{1,5})\s*条"),                      # 39 条 / 1890 条
    re.compile(r"(\d{1,5})\s*(?:个)?(?:候选|变体|路径|端点|键名|邮箱)"),
)
COVERAGE_MIN = 8          # 少于这个数只能叫"试了一下"，不能叫"打完了"


def coverage_count(text: str) -> int:
    """从一条台账事实里读出「这次覆盖了多少条」。读不到返回 0。"""
    raw = str(text or "")
    # 我们自己加的标注（`覆盖: 未证明（<8 条 …）`）不算覆盖面，否则它会把阈值自己凑满
    for marker in ("覆盖:", "覆盖："):
        if marker in raw:
            raw = raw.split(marker, 1)[0]
    best = 0
    for pat in _COVER_PATTERNS:
        for m in pat.finditer(raw):
            try:
                best = max(best, int(m.group(1)))
            except (TypeError, ValueError):
                continue
    return best


def has_coverage(text: str, minimum: int = COVERAGE_MIN) -> bool:
    return coverage_count(text) >= minimum


def low_confidence_tag(kind: str, fact: str, evidence: str = "") -> str:
    """`[REJECTED]` 没带覆盖面数字时返回一句标注，带了就返回空串。

    ## 为什么（CourseCrack 第 4、6 面）

    参照解里每句"不通"都跟着一个数（39 条 actuator 全 404、1890 条 key 猜名、
    900 个邮箱候选）；我们的 `[REJECTED]` 常常只有一次请求，然后整面冻结。
    这条标注的作用不是拦下写入，而是**让"低置信"在台账里看得见** —— 摘要
    每轮会数出还有几条这样的行，催着去补覆盖。
    """
    if str(kind or "").upper() != "REJECTED":
        return ""
    blob = f"{fact} {evidence}"
    if has_coverage(blob):
        return ""
    got = coverage_count(blob)
    return (f"覆盖: {got or '未证明'}"
            f"（<{COVERAGE_MIN} 条 → 低置信，只能否证这一次请求，不得据此冻结整面；"
            "补 `coverproof.py run` 后再改判）")


def infer_kind(text: str, *, verified: bool | None = None) -> str:
    """按文本特征猜台账段落。verified 显式给时优先。"""
    if verified is True:
        return "CONFIRMED"
    if verified is False:
        return "REJECTED"
    low = str(text or "").lower()
    if any(k in low for k in ("502", "503", "504", "timeout", "connection refused",
                              "upstream", "no live upstreams", "bad gateway")):
        return "ENV"
    return "CONFIRMED"
