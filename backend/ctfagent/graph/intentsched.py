"""意图调度分（P45-2，借鉴 PentestGPT 的 PTT 优先级职责）。

## 为什么

实测（BCTF 那轮）：全局生成意图 **2824** 条，open 1690（60%），
真正被执行 **120** 条（**4.2%**），verified 只有 9。
排序信号是 `est_success`——实测中位 0.66、81% > 0.5，**没有区分度**，
等于"随机抽 8 条喂给模型"。

PentestGPT 的核心结构是 Pentesting Task Tree：任务树节点带状态，
由推理模块负责生成 / 验证 / 更新 / **按优先级排序**。
我们缺的正是最后这一环：**把排序当成一个独立、可解释的职责**。

## 调度分（五项，全部可解释）

    分 = 0.40·战术先验     该战术族在本项目的历史命中率（verified / verified+disproved，Laplace 平滑）
       + 0.25·新鲜度       最近 10 分钟内有更新（新证据 → 该重排）
       + 0.20·来源风险     来源节点是 vuln/foothold/credential → 高；service → 中；其它 → 低
       + 0.15·低成本       定向验证（有具体路径/参数）→ 高；"全端口/爆破/字典" → 低
       - 0.30·重试惩罚     已经试过还没成
       - 0.50·同族否证     同战术族已有 ≥2 条被否证

输出带 `_score` 与 `_why`（一句话说明凭什么排这儿），便于复盘与 prompt 展示。
"""
from __future__ import annotations

import re

from ..host_triage import intent_hosts, triage_hosts

# 战术族（按描述关键词粗分；strategy_key 长于 120 字符时会被哈希，不能依赖它）
_TACTIC_FAMILIES: list[tuple[str, re.Pattern]] = [
    ("scan", re.compile(r"全端口|端口扫描|目录(?:扫描|枚举)|子域枚举|爆破|字典|fuzz|暴力", re.I)),
    ("inject", re.compile(r"注入|sqli|sqlmap|命令注入|模板|ssti|ldap注入|xpath", re.I)),
    ("file", re.compile(r"文件读取|任意文件|下载|上传|包含|include|path\s*traversal|目录穿越", re.I)),
    ("deser", re.compile(r"反序列化|pickle|unserialize|objectinputstream|yaml\.load", re.I)),
    ("auth", re.compile(r"认证|登录|口令|密码|jwt|token|session|越权|idor|权限", re.I)),
    ("config", re.compile(r"配置|环境变量|debug|actuator|swagger|管理后台|默认口令", re.I)),
    ("proto", re.compile(r"协议|gopher|dict://|redis|mysql|fastcgi|grpc|websocket", re.I)),
    ("ssrf", re.compile(r"ssrf|内网|跳板|代理|元数据|169\.254", re.I)),
    ("crypto", re.compile(r"加密|解密|签名|哈希|rsa|aes|ecb|cbc|padding|oracle", re.I)),
    ("pwn", re.compile(r"栈溢出|堆|格式化字符串|rop|任意地址|泄漏|libc", re.I)),
]

_SRC_RISK = (
    (re.compile(r"\b(vuln|foothold|credential|danger):", re.I), 1.0, "已确认漏洞/立足点/凭据"),
    (re.compile(r"\b(service|svc):", re.I), 0.6, "开放服务"),
)
_COST_RE = re.compile(r"全端口|目录(?:扫描|枚举)|爆破|字典|fuzz|暴力|大范围|1-65535", re.I)
_HIGH_COST = 0.0
_LOW_COST = 1.0

_W_PRIOR, _W_FRESH, _W_RISK, _W_COST = 0.40, 0.25, 0.20, 0.15
_P_RETRY, _P_DUP = 0.30, 0.50
_FRESH_SEC = 600.0


def tactic_family(intent: dict) -> str:
    text = " ".join([
        str(intent.get("description") or ""),
        str(intent.get("rationale") or ""),
        str(intent.get("strategy_key") or ""),
    ])
    for name, rx in _TACTIC_FAMILIES:
        if rx.search(text):
            return name
    return "misc"


def tactic_stats(intents: list[dict]) -> dict[str, dict]:
    """按战术族统计本项目的历史结果（Laplace 平滑）。"""
    out: dict[str, dict] = {}
    for it in intents or []:
        st = str(it.get("status") or "")
        if st not in ("verified", "disproved"):
            continue
        fam = tactic_family(it)
        row = out.setdefault(fam, {"v": 0, "d": 0})
        row["v" if st == "verified" else "d"] += 1
    for fam, row in out.items():
        row["prior"] = (row["v"] + 1.0) / (row["v"] + row["d"] + 2.0)
    return out


def _source_risk(intent: dict) -> tuple[float, str]:
    keys = intent.get("from_keys")
    if isinstance(keys, (list, tuple)):
        text = " ".join(str(k) for k in keys)
    else:
        text = str(keys or "")
    for rx, score, why in _SRC_RISK:
        if rx.search(text):
            return score, why
    return 0.3, "来源未知"


def score_intent(
    intent: dict, *, stats: dict[str, dict], disproved_by_family: dict[str, int],
    now: float,
) -> tuple[float, str]:
    fam = tactic_family(intent)
    prior = float((stats.get(fam) or {}).get("prior") or 0.5)
    try:
        updated = float(intent.get("updated_at") or intent.get("created_at") or 0)
    except Exception:
        updated = 0.0
    fresh = 1.0 if (now and updated and (now - updated) <= _FRESH_SEC) else 0.0
    risk, risk_why = _source_risk(intent)
    desc = f"{intent.get('description') or ''} {intent.get('rationale') or ''}"
    low_cost = _HIGH_COST if _COST_RE.search(desc) else _LOW_COST
    retried = 1.0 if int(intent.get("attempt_count") or 0) > 0 else 0.0
    dup = 1.0 if int(disproved_by_family.get(fam) or 0) >= 2 else 0.0

    score = (_W_PRIOR * prior + _W_FRESH * fresh + _W_RISK * risk + _W_COST * low_cost
             - _P_RETRY * retried - _P_DUP * dup)
    bits = [f"战术={fam}", f"先验={prior:.2f}", risk_why]
    if fresh:
        bits.append("近期有更新")
    if low_cost == _HIGH_COST:
        bits.append("高成本(扫描类)")
    if retried:
        bits.append("试过未成")
    if dup:
        bits.append(f"同族已否证{disproved_by_family.get(fam)}条")
    return round(score, 3), " · ".join(bits)


def rank_intents(
    intents: list[dict], *, all_intents: list[dict] | None = None, now: float = 0.0,
    graph: dict | None = None,
) -> list[dict]:
    """按调度分排序，并把 `_blocked` 的排到最后（不丢，供 prompt 显示计数）。

    多主机图只额外施加 [-0.06, +0.12] 的小幅价值偏置；scope、依赖、
    既有调度分与同族否证仍由原逻辑决定，单主机/无图完全保持旧行为。
    """
    pool = all_intents if all_intents is not None else intents
    triages = triage_hosts(graph) if isinstance(graph, dict) else []
    if len(triages) < 2:
        triages = []
    triage_by_host = {str(t["host"]): t for t in triages}
    stats = tactic_stats(pool)
    disproved_by_family: dict[str, int] = {}
    for it in pool or []:
        if str(it.get("status") or "") == "disproved":
            fam = tactic_family(it)
            disproved_by_family[fam] = disproved_by_family.get(fam, 0) + 1
    ranked: list[dict] = []
    for it in intents or []:
        score, why = score_intent(
            it, stats=stats, disproved_by_family=disproved_by_family, now=now or 0.0)
        row = dict(it)
        host_bias = 0.0
        hosts = intent_hosts(it, graph, triages=triages) if triages else []
        if hosts:
            values = [float(triage_by_host[h]["score"]) for h in hosts if h in triage_by_host]
            if values:
                value = sum(values) / len(values)
                host_bias = max(-0.06, min(0.12, (value - 50.0) * 0.003))
                score = round(score + host_bias, 3)
                why += f" · 主机价值={value:.1f}(bias {host_bias:+.3f})"
                row["_host_value_hosts"] = list(hosts)
                row["_host_value_bias"] = round(host_bias, 3)
        row["_score"] = score
        row["_why"] = why
        ranked.append(row)
    ready = [r for r in ranked if not r.get("_blocked")]
    blocked = [r for r in ranked if r.get("_blocked")]
    ready.sort(key=lambda r: -float(r.get("_score") or 0))
    blocked.sort(key=lambda r: -float(r.get("_score") or 0))
    return ready + blocked
