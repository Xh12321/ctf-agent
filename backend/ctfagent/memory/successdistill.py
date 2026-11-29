"""成功蒸馏：把「这题怎么解开的」沉淀成可复用教训（2026-11-19 新增，P27）。

## 动机（本场 tsecbench 实战暴露）

`memory/faildistill.py` 只蒸馏**失败**（P23 修的）。但 P25 那场 40/40 的
战役里，78 条共享台账中 **74 条是高质量的、可迁移的成功结论**，例如：

- 「MOTP 三重 OTP 校验使用 PHP 宽松比较（==）可被 JSON 布尔 true 绕过」
- 「RCBC 自定义 CBC-MAC 长度扩展伪造（倍数长度不填充 / 无长度编码）」
- 「RSA 解密接口只回终点坐标 → 乘法同态侧信道可完整还原明文走法」
- 「布隆过滤器 mmh3 通用多碰撞绕过管理员校验」

这些结论**跨题可复用**，却没有任何代码路径把它们变成 lesson ——
`faildistill` 走的是 `intents.failure_fingerprint`，成功路径完全没被采集。

## 与失败蒸馏的对称性

| | faildistill（已有） | successes（本模块） |
|---|---|---|
| 数据源 | `intents` 的 failure_fingerprint | **已验证的攻击图路径 + FINDINGS.md 台账** |
| 触发 | 同策略失败 ≥ 2 次 | 一道题**通关**（flag 已提交且正确） |
| 产物 | `avoid`（别走这条） | `do` + `chain`（这样走通了） |
| 共同纪律 | 只写可迁移结论，不写题名/题号/IP | 同左 |

## 设计约束

1. **只从"真通了"的题里提炼**：必须有 `goal:flag*` 或已提交正确的 flag。
   没通关的题不产成功经验（否则把"运气"当"手法"）。
2. **必须有可迁移骨架**：链条要能归一成
   `entry → service(http) → vuln(lfi) → foothold(rce) → goal`
   这种战术类型链（复用 `generalize.py`），否则丢弃。
3. **台账是首选数据源**：本场实测台账质量极高（手写一句结论 + 证据），
   比从事件流反推准得多。台账取 CONFIRMED 段。
4. **绝不编造**：拿不到骨架就不写 lesson（宁可少一条，不要脏数据）。
5. **与 faildistill 共用 upsert_lesson**：置信度累计、scrub 规则、
   去重都走同一套（`memory/evolve.upsert_lesson`）。
"""
from __future__ import annotations

import hashlib
import re

# 台账行：`- [CONFIRMED] <事实> | 证据: <...> | 时刻: HH:MM`
# 注意 fact 必须贪婪到第一个 `|`（非贪婪 + 可选尾组会只吃到 1 个字符）
_LEDGER_RE = re.compile(
    r"^-\s*\[CONFIRMED\]\s*(?P<fact>[^|]+)(?:\|\s*证据:\s*(?P<ev>[^|]*))?(?:\|.*)?$"
)
# 明显是"本题特化"的内容：IP、端口、具体路径、flag 字面量 —— 不进 lesson
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_FLAG_RE = re.compile(r"\b[a-zA-Z]{2,10}\{[^}]{4,}\}")
_PORTISH_RE = re.compile(r"(?<![a-zA-Z])(?::\d{2,5}\b|端口\s*\d{2,5})")
_URL_PATH_RE = re.compile(r"https?://\S+")


def _clean(text: str, limit: int = 240) -> str:
    s = " ".join(str(text or "").split())
    return s[:limit]


# 特化片段 → 占位符（2026-11-19 P27 改进）
# 第一版是「含 IP/flag/URL 就整句丢弃」，实测抽出率过低：
# 台账里信息量最大的句子往往只被一个 IP/flag 带坏
# （如「攻击成功：把 13 选 1 的噪声线性化成 one-hot…」因含 flag 被丢）。
# 改为**先替换再判断**：剥掉特化片段后，剩下的手法描述仍可迁移。
# 占位符刻意避开 `keep_thought` 的 _HOSTISH_RE 禁用词
# （它禁 `<ip> <url> <path> <redacted>` 与 `flag{`、裸 `/`）。
# 用「某主机 / 某地址 / 某路径」这类自然语言占位，既脱敏又过 scrub。
_SUBS: tuple[tuple[re.Pattern, str], ...] = (
    (_FLAG_RE, "某flag"),
    (_IP_RE, "某主机"),
    (_URL_PATH_RE, "某地址"),
)
# 路径片段（`/admin/flag`、`a/b` 这种）→ 「某路径」
_PATHISH_RE = re.compile(r"(?<![\w])/[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)*")
# 2026-11-19（P28）：长 hex / base64 串是**密钥或密文片段**，也属题目答案，
# 必须脱敏（本场 g-01 台账里就有 `secret=5ad26c64...d91ce7`）。
# ≥16 位的连续 hex 一律视为敏感值。
_SECRETISH_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")
# 省略形态（`5ad26c64...d91ce7`）：两段 hex 用 ... 连接，同样脱敏
_SECRETISH_ELLIPSIS_RE = re.compile(
    r"\b[0-9a-fA-F]{6,}(?:\.{2,}|…)[0-9a-fA-F]{4,}\b"
)
# 句子长度上限：太长的台账行多半是本题流水账，不是可迁移结论
_MAX_FACT = 160


def transferable_fact(text: str) -> str:
    """把一条台账事实剥成可迁移形态；剥不干净返回空串。

    **纪律**：不能脏。做法是**先替换特化片段再判断**：
    IP → `<HOST>`、flag 字面量 → `<FLAG>`、URL → `<URL>`、具体端口 → 去掉。
    替换后仍含大量数字/路径噪声或过短的，丢弃。

    为什么不是整句丢弃（第一版的做法）：台账里最值钱的句子常常只被一个
    IP 或 flag 字面量带坏，整句丢会把「把 13 选 1 噪声线性化成 one-hot」
    这种真正的破局点一起扔掉。实测整句丢弃的抽出率只有 1/5，
    替换后能保住手法描述。
    """
    s = _clean(text)
    if len(s) < 12:
        return ""
    for pat, rep in _SUBS:
        s = pat.sub(rep, s)
    # 具体端口替换掉（`10.0.189.185:9999` 已被替换，这里处理裸端口）
    s = re.sub(r"(?<![a-zA-Z]):\d{2,5}\b", "", s)
    s = re.sub(r"端口\s*\d{2,5}", "端口", s)
    # 长 hex 串 / 省略形态（密钥、密文片段）→ 占位
    s = _SECRETISH_ELLIPSIS_RE.sub("某密钥", s)
    s = _SECRETISH_RE.sub("某密钥", s)
    # 2026-11-19（P30）：**先**替换手法语义里的 `/`（php://input、--unix-socket 等）
    # —— 它们会被后续的路径/顿号替换误伤，也会被 keep_thought 的 _HOSTISH_RE
    # 当主机痕迹拒掉（P29 复盘：9 条成功 lesson 的 idea 全空正是这个原因）。
    s = s.replace("php://", "php伪协议 ")
    s = s.replace("file://", "file伪协议 ")
    s = s.replace("--unix-socket", "unix套接字")
    # 路径片段替换（keep_thought 禁裸 `/`；`/admin/flag` 这类要脱敏）
    s = _PATHISH_RE.sub("某路径", s)
    # `SECRET_KEY/FLAG` 这种不是路径，但同样带 `/` —— 统一成顿号
    s = s.replace("/", "、")
    s = _clean(s, _MAX_FACT)
    if len(s) < 12:
        return ""
    # 替换后如果几乎全是占位符/数字，没有可迁移描述，就丢弃
    body = re.sub(r"某主机|某flag|某路径|某地址|某密钥|[\s\d:：,，。、()（）\-]", "", s)
    if len(body) < 8:
        return ""
    # 2026-11-19（P28）：脱敏后只剩「某flag 在 X 里」这种没有手法的句子，价值极低。
    # 判据：剥掉占位符与常见虚词后，若剩余 < 8 个汉字的实义描述 → 丢弃。
    _stop = r"某主机|某flag|某路径|某地址|某密钥|的是在了里|和与及或|一个|可以|直接|返回|使用"
    meat = re.sub(_stop, "", body)
    # 英文实词也算"有内容"（如 nginx/docker-compose/mmh3），但纯碎片不算
    meat = re.sub(r"[\s\d:：,，。、()（）\-]", "", meat)
    if len(meat) < 8:
        return ""
    # 必须有「技术内容」信号才留。两条任一满足即可：
    #   (a) 手法动词/技术名词（绕过/伪造/注入/碰撞/逃逸/反序列化…）
    #   (b) 实义词密度够（≥8 个非占位汉字的实义片段，如「暴露完整源码与 docker-compose」）
    if not re.search(r"绕过|伪造|覆盖|泄漏|泄露|注入|碰撞|还原|扩展|逃逸|复用|"
                     r"读取|写入|提权|枚举|爆破|解密|加密|构造|触发|劫持|"
                     r"反序列化|同态|线性化|降级|源码|配置|凭证|证书|令牌|"
                     r"swap|overflow|bypass|docker|nginx|compose", s, re.I):
        if len(meat) < 10:
            return ""
    return s


def facts_from_ledger(ledger_text: str, *, limit: int = 6) -> list[str]:
    """从 FINDINGS.md 抽可迁移的 CONFIRMED 事实。"""
    out: list[str] = []
    for line in str(ledger_text or "").splitlines():
        m = _LEDGER_RE.match(line.strip())
        if not m:
            continue
        fact = transferable_fact(m.group("fact"))
        if fact and fact not in out:
            out.append(fact)
        if len(out) >= limit:
            break
    return out


def winning_chain(graph: dict | None) -> str:
    """从攻击图取「已通」的战术骨架链（归一后的类型链）。

    只认从 target/entry 走到 goal 的路径；取最短的一条。
    失败返回空串（不编造）。
    """
    try:
        from ..graph.generalize import generalize_node_key
    except Exception:
        generalize_node_key = None  # type: ignore
    nodes = {str(n.get("key") or ""): n for n in ((graph or {}).get("nodes") or [])}
    if not nodes:
        return ""
    edges = (graph or {}).get("edges") or []
    # 找 goal 节点
    goals = [k for k, n in nodes.items() if str(n.get("type") or "") == "goal"]
    if not goals:
        return ""
    # 反向 BFS 找一条到 target 的路径
    incoming: dict[str, list[str]] = {}
    for e in edges:
        src, dst = str(e.get("from") or ""), str(e.get("to") or "")
        if src and dst:
            incoming.setdefault(dst, []).append(src)
    best: list[str] | None = None
    for g in goals:
        # BFS
        prev: dict[str, str] = {}
        seen = {g}
        queue = [g]
        root = None
        while queue:
            cur = queue.pop(0)
            n = nodes.get(cur) or {}
            if str(n.get("type") or "") == "target":
                root = cur
                break
            for src in incoming.get(cur, []):
                if src in seen:
                    continue
                seen.add(src)
                prev[src] = cur
                queue.append(src)
        if root is None:
            continue
        path = [root]
        cur = root
        guard = 0
        while cur != g and guard < 20:
            nxt = prev.get(cur)
            if not nxt:
                break
            path.append(nxt)
            cur = nxt
            guard += 1
        if path[-1] != g:
            continue
        if best is None or len(path) < len(best):
            best = path
    if not best or len(best) < 3:
        return ""
    # 归一成类型链
    parts: list[str] = []
    for k in best:
        g = ""
        if generalize_node_key:
            try:
                g = str(generalize_node_key(k) or "")
            except Exception:
                g = ""
        if not g:
            n = nodes.get(k) or {}
            g = str(n.get("type") or "")
        if g and (not parts or parts[-1] != g):
            parts.append(g)
    if len(parts) < 3:
        return ""
    return " → ".join(parts)


def signals_from_fact(text: str) -> list[str]:
    """从手法文本抽出可挂到攻击图信号上的线索（cue + 技术栈）。

    P34：`when` 是 lesson 能否被 `retrieve_lessons` 注入的**唯一接口** ——
    `score_methodology(strict=True)` 在 when/do/avoid 与图上信号无交集时直接
    判 0 分丢弃。此前成功 lesson 的 `when` 恒为空，于是 196 条手法即使全部
    入库也永远不会被注入到提示词里（"沉淀了但用不上"）。

    `do` 仍留空：success 路径的 tactic 由 chain 表达，且 do 会额外受
    `lesson_consumes_evidence` 约束。这里只补 when。
    """
    s = str(text or "")
    if not s:
        return []
    out: list[str] = []
    try:
        from .store import cues_from_text
        for c in cues_from_text(s):
            if c not in out:
                out.append(c)
    except Exception:
        pass
    try:
        from .methodology import STACK_TOKENS
        low = s.lower()
        for t in sorted(STACK_TOKENS):
            if re.search(rf"(?<![a-z0-9]){re.escape(t)}(?![a-z0-9])", low) and t not in out:
                out.append(t)
    except Exception:
        pass
    return out[:8]


_SUFFIX_PAREN = re.compile(r"[（(][^）)]{0,24}[）)]")
_KEY_NOISE = re.compile(r"[\s，。；、：:,.;\-—_/\\|·•（）()\[\]【】\"'“”‘’]")


def _key_norm(fact: str) -> str:
    """手法指纹的归一化：剥掉标题里的类型后缀与标点（P38）。

    图谱标题常带 `（idor）`/`（vuln）`/`（info_disclosure）` 这类分类后缀，
    同一手法会因此拿到不同指纹，落成多条近似 lesson（XBOW 实测 168 条里
    12 组 26 条属此类）。
    """
    s = " ".join(str(fact or "").split())
    if not s:
        return ""
    # 反复剥尾部的括号后缀（可能叠了两层）
    prev = None
    while prev != s:
        prev = s
        s = _SUFFIX_PAREN.sub("", s).strip()
    # 行尾只剩分类词时也去掉
    s = re.sub(r"[（(]?(idor|xss|ssrf|rce|sqli|csrf|lfi|rfi|xxe|ssti|"
               r"auth_bypass|info_disclosure|access_control|vuln|info|danger)[）)]?$",
               "", s, flags=re.I).strip()
    return _KEY_NOISE.sub("", s).lower()


def fact_key(fact: str) -> str:
    """一条可迁移手法的稳定指纹：跨题同名手法才合并，不同手法不互相覆盖。"""
    raw = _key_norm(fact) or " ".join(str(fact or "").split()).strip().lower()
    if not raw:
        return ""
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


# P40-2：台账 ENV 段里的「提示 / 人工指令」—— 这类知识以前完全不进知识库。
_ENV_HINT_RE = re.compile(
    r"^-\s*\[ENV\]\s*(?P<fact>(?:hint|steer|提示|人工)[^|]*?)(?:\s*\|\s*证据:.*)?(?:\s*\|\s*时刻:.*)?$",
    re.I | re.M,
)


def hint_fact(text: str, *, limit: int = 200) -> str:
    """提示文本的**轻脱敏**：只抹 IP/flag/URL/长密钥/路径，保留方法论原话。

    与 `transferable_fact` 的区别：那边要求「必须看得出手法」才留（提示里的
    判断/判据常常没有手法动词，会被整句丢掉）；这里只做去特化处理。

    ⚠️ 路径必须替掉：`methodology._HOSTISH_RE` 禁裸 `/`，提示里写
    「绝对 URI / 非默认 Host」这种带斜杠的表述会让整条 lesson 被 scrub 丢掉。
    """
    s = _clean(text)
    if len(s) < 12:
        return ""
    for pat, rep in _SUBS:
        s = pat.sub(rep, s)
    s = _SECRETISH_ELLIPSIS_RE.sub("某密钥", s)
    s = _SECRETISH_RE.sub("某密钥", s)
    s = s.replace("php://", "php伪协议 ")
    s = s.replace("file://", "file伪协议 ")
    s = _PATHISH_RE.sub("某路径", s)
    s = s.replace("/", "、")
    return _clean(s, limit)


def facts_from_env_notes(ledger_text: str, *, limit: int = 8) -> list[tuple[str, str]]:
    """从台账 ENV 段抽「提示/人工指令」：(kind, fact)，kind ∈ {hint, steer}。"""
    out: list[tuple[str, str]] = []
    for m in _ENV_HINT_RE.finditer(str(ledger_text or "")):
        raw = str(m.group("fact") or "").strip()
        if not raw:
            continue
        kind = "steer" if raw.lower().startswith(("steer", "人工")) else "hint"
        body = re.sub(r"^(hint|steer|提示|人工)\s*[:：]\s*", "", raw, flags=re.I)
        fact = hint_fact(body)
        if not fact:
            continue
        if (kind, fact) not in out:
            out.append((kind, fact))
        if len(out) >= limit:
            break
    return out


def build_hint_lesson(
    kind: str, fact: str, *, when: list[str] | None = None, confidence: float = 0.45,
) -> dict | None:
    """把一条提示/人工指令做成「判据型 lesson」（P40-2）。

    与成功手法 lesson 分开标记（`origin`），统计时能区分「自主解出」与「被提示解出」。

    `when` 优先用**当前局面的图信号**（提示是针对"这类局面"给的，不是针对某句话）；
    拿不到信号时才退回从提示文本抽 cue。
    """
    s = hint_fact(fact)
    if not s:
        return None
    label = "平台提示" if str(kind).lower() != "steer" else "人工指令"
    idea = _clean(f"【{label}】{s}", 240)
    if len(idea) < 8:
        return None
    tags = [str(x) for x in (when or []) if str(x or "").strip()][:8]
    if not tags:
        tags = signals_from_fact(s)
    return {
        "lesson_key": fact_key(f"hint::{kind}::{s}"),
        "when": tags,
        "do": [],
        "avoid": [],
        "chain": "",
        "route": "",
        "method": idea,
        "idea": idea,
        "wins": 1,
        "fails": 0,
        "uses": 1,
        "confidence": max(0.0, min(1.0, float(confidence or 0.45))),
        "origin": str(kind).lower() or "hint",
        "source_episode_ids": [],
    }


def build_success_lesson(
    *,
    facts: list[str] | None = None,
    chain: str = "",
    confidence: float = 0.5,
) -> dict | None:
    """把**一条**成功手法组成 evolve 能吃的 lesson 草稿。

    `do` 留空（成功经验的"手法"已由 chain 表达）；
    `idea`/`method` 承载台账里的可迁移结论；
    `chain` 是归一后的战术骨架。

    ## P34：粒度（本函数此前是 196 条手法塌成 1 条的元凶）

    `evolve.lesson_key` 由 `when|do|avoid|chain` 决定，而本函数把前三者都
    留空、只填 chain —— 于是 key 退化成"链"本身。v1 复盘：196 条原子手法
    只有少数几种链形状（`target → service → vuln → goal` 之类），全部命中
    同一个 key 被 `_merge_lesson` 合并，每条新 idea 覆盖旧 idea，最终只剩
    1 条带 idea 的 lesson，`wins=2656`（= 被合并的次数，正常应为 1~14）。

    现在**一条手法一条 lesson**：`lesson_key` 取自手法文本本身
    （`fact_key`），同一手法跨题再现才累加 wins。

    ⚠️ 调用方必须**逐条**传（`facts=[f]`）；传多条时只取第一条做主语。
    `evolve.distill_successes` 已按此循环。
    """
    facts = [f for f in (facts or []) if f]
    chain = str(chain or "").strip()
    if not facts and not chain:
        return None
    subject = facts[0] if facts else ""
    idea = _clean(subject, 240)
    # keep_thought 要求 8..240 字符且不含主机痕迹
    if len(idea) < 8:
        idea = ""
    return {
        "lesson_key": fact_key(subject),
        "when": signals_from_fact(subject),
        "do": [],
        "avoid": [],
        "chain": chain,
        "tech": [],
        "cues": [],
        "techniques": [],
        "failed_techniques": [],
        "idea": idea,
        "method": idea,
        "route": chain,
        "approach": (facts[0][:60] if facts else chain[:60]),
        "wins": 1,
        "fails": 0,
        "uses": 1,
        "confidence": max(0.0, min(1.0, float(confidence or 0.5))),
        "source_episode_ids": [],
        "success_count": 1,
    }


def selftest() -> int:
    fails = 0

    def ck(name, cond, extra=""):
        nonlocal fails
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        if not cond:
            fails += 1

    # 可迁移 vs 本题特化
    ck("通用结论保留", transferable_fact("PHP 宽松比较可被 JSON 布尔 true 绕过") != "")
    # 特化片段被替换而非整句丢弃（P27 改进）
    with_ip = transferable_fact("10.0.189.188:80 暴露完整源码与 docker-compose")
    ck("IP 被替换成占位", "某主机" in with_ip and "10.0.189" not in with_ip, with_ip)
    with_flag = transferable_fact("攻击成功：把 13 选 1 噪声线性化成 one-hot 变量")
    ck("纯手法描述保留", with_flag != "", with_flag)
    ck("全是占位符的丢弃", transferable_fact("10.0.1.1 9999") == "")
    # P28：脱敏后没剩手法的句子也丢弃
    ck("脱敏后无手法的丢弃",
       transferable_fact("flag{3b2e7533-08d8-4d17} 在 app 的 env 里") == "",
       repr(transferable_fact("flag{3b2e7533-08d8-4d17} 在 app 的 env 里")))
    ck("有手法动词的保留",
       transferable_fact("用 mmh3 多碰撞绕过管理员校验") != "")

    ledger = (
        "# FINDINGS\n\n## 已确认\n\n"
        "- [CONFIRMED] RCBC CBC-MAC 长度扩展伪造导致签名复用 | 证据: 无长度编码 | 时刻: 12:00\n"
        "- [CONFIRMED] 10.0.1.2:8080 是 tomcat | 证据: 指纹 | 时刻: 12:01\n"
        "- [REJECTED] gopher 走 SSRF | 证据: WAF | 时刻: 12:02\n"
        "- [CONFIRMED] 布隆过滤器 mmh3 通用多碰撞可绕过管理员校验 | 证据: 32B | 时刻: 12:03\n"
    )
    facts = facts_from_ledger(ledger)
    ck("台账只取 CONFIRMED 且可迁移", len(facts) == 2, f"got={facts}")
    ck("REJECTED 不进", not any("gopher" in f for f in facts))
    ck("含 IP 的行被过滤", not any("10.0.1.2" in f for f in facts))

    # 骨架链
    graph = {
        "nodes": [
            {"key": "target:t", "type": "target"},
            {"key": "svc:80/http", "type": "service"},
            {"key": "vuln:path-traversal", "type": "vuln"},
            {"key": "goal:flag1", "type": "goal"},
        ],
        "edges": [
            {"from": "target:t", "to": "svc:80/http"},
            {"from": "svc:80/http", "to": "vuln:path-traversal"},
            {"from": "vuln:path-traversal", "to": "goal:flag1"},
        ],
    }
    chain = winning_chain(graph)
    ck("骨架链非空", bool(chain), chain)
    ck("骨架链含 goal", "goal" in chain)

    ck("无素材不产 lesson", build_success_lesson() is None)
    lesson = build_success_lesson(facts=facts, chain=chain)
    ck("有素材产 lesson", lesson is not None)
    if lesson:
        ck("lesson 带 chain", bool(lesson.get("chain")))
        ck("wins=1 fails=0", lesson["wins"] == 1 and lesson["fails"] == 0)
        _scrub = None
        try:
            from .methodology import scrub_lesson as _scrub  # type: ignore
        except Exception:
            try:
                import os
                import sys
                sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
                from memory.methodology import scrub_lesson as _scrub  # type: ignore
            except Exception:
                _scrub = None
        if _scrub is None:
            ck("能过 scrub_lesson", False, "无法导入 methodology")
        else:
            got = _scrub(lesson)
            ck("能过 scrub_lesson", got is not None, "" if got else "被丢弃")

    print(f"\n[{'SELFTEST PASS' if not fails else 'SELFTEST FAIL'}] fails={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(selftest())