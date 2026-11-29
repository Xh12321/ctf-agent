"""失败蒸馏：把「试过 A/B/C 都不行」沉淀成可复用教训。

## 为什么要有它（2026-11-17 审计）

`memory/evolve.py` 的蒸馏触发条件是
`EVOLVE_MILESTONES = {getflag, high_critical_finding}` —— **只在成功时蒸馏**。
但 SOP 自己的战役数据说：未解题吞掉 46% 的靶场时长。失败经验的复用价值
不比成功低：「这个形状上 SSRF 走 file:// 不通、Gopher 被 WAF 拦」这种结论
下次遇到同形状能直接跳过 30 分钟。

`intents` 表其实已经逐条存了 `failure_fingerprint`（`graph/store.py`），
只是从没有任何代码把它汇总成 lesson。本模块补上这条路径：
按 strategy_key 聚合失败，够多次数就写成一条 `avoid` 教训。

## 设计约束（与 evolve 保持一致）

1. **不写题名/题号**：只写「形状 → 不work 的手法」，跨题复用；
2. **要够样本**：同一策略失败 >= MIN_FAILS 次才写，避免一次偶然就下结论；
3. **会衰减**：走 evolve 现有 `_merge_lesson`，wins/fails 累计，confidence 自动算；
4. **失败不否定整类**：教训文本明确「此手法在该形状上不work」，不是「该类已死」。
"""
from __future__ import annotations

import re

MIN_FAILS = 2  # 同一策略至少失败这么多次才沉淀（防一次偶然定论）

_NOISE = re.compile(r"(?i)^(502|503|504|timeout|connection refused|"
                    r"interrupted|aborted|cancelled|no such file|"
                    r"module not found|command not found)\b")


def _clean(text: str, limit: int = 160) -> str:
    s = " ".join(str(text or "").split())
    return s[:limit]


def is_infra_failure(fingerprint: str) -> bool:
    """基础设施故障不是「手法不work」——不能沉淀成技术教训。

    P14 实测：某题 40 分钟里 373 次 502 全烧在同一个上游挂掉的反代上。
    把这种记成「某手法无效」会误导后续决策。
    """
    return bool(_NOISE.match(str(fingerprint or "").strip()))


def _import_keep_tactic():
    """取 methodology.keep_tactic（包内/独立运行两种导入方式都兼容）。"""
    try:
        from .methodology import keep_tactic
        return keep_tactic
    except Exception:
        pass
    try:
        import os
        import sys
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from memory.methodology import keep_tactic  # type: ignore
        return keep_tactic
    except Exception:
        return None


def _import_scrub_lesson():
    """取 methodology.scrub_lesson（包内/独立运行两种导入方式都兼容）。"""
    try:
        from .methodology import scrub_lesson
        return scrub_lesson
    except Exception:
        pass
    try:
        import os
        import sys
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from memory.methodology import scrub_lesson  # type: ignore
        return scrub_lesson
    except Exception:
        return None


def _tactic_of(strategy_key: str) -> str:
    """从 strategy_key 里取战术名。

    2026-11-18 修复：真实格式是 `source::tactic`（见 graph/hypothesize.py
    的 strategy_key()，用 `::` 分隔），原实现按 `|` 切分会把整串
    `vuln:xx::ssrf_as_gateway` 当成战术名，导致 avoid 永远无法通过
    keep_tactic 的白名单校验。两种分隔符都兼容。
    """
    raw = str(strategy_key or "").strip().lower()
    if not raw:
        return ""
    for sep in ("::", "|"):
        if sep in raw:
            tail = raw.rsplit(sep, 1)[-1].strip()
            if tail:
                return tail
    return raw


def aggregate_failures(intents: list[dict], *, min_fails: int = MIN_FAILS) -> list[dict]:
    """把失败 intent 按策略聚合。返回可交给 evolve 的 lesson 草稿列表。"""
    buckets: dict[str, dict] = {}
    for it in intents or []:
        status = str(it.get("status") or "").lower()
        if status not in ("failed", "disproved", "abandoned", "closed"):
            continue
        fp = str(it.get("failure_fingerprint") or it.get("result_summary") or "").strip()
        if not fp or is_infra_failure(fp):
            continue
        key = str(it.get("strategy_key") or "").strip()
        if not key:
            continue
        b = buckets.setdefault(key, {
            "strategy_key": key,
            "count": 0,
            "samples": [],
            "cues": [],
        })
        b["count"] += 1
        c = _clean(fp)
        if c and c not in b["samples"]:
            b["samples"].append(c)
        for tag in (it.get("tags") or []):
            t = _clean(str(tag), 40)
            if t and t not in b["cues"]:
                b["cues"].append(t)

    out: list[dict] = []
    for key, b in buckets.items():
        if b["count"] < min_fails:
            continue
        tactic = _tactic_of(key)
        samples = b["samples"][:3]
        # 2026-11-18 修复（此前 100% 失效）：
        #   `avoid` 原本写成 "tactic：具体样本"，但 methodology.scrub_lesson 对 avoid
        #   只接受**纯战术名**（keep_tactic 对带中文细节的串返回 None），
        #   于是整条 lesson 在 evolve.upsert_lesson 里被静默丢弃 —— 蒸馏执行了，
        #   产物一条都没进库（线上 3 条 lesson 全来自成功蒸馏，avoid 全空）。
        # 现在：avoid = 纯战术名（过 keep_tactic），细节移到 samples（进 idea/method）。
        avoid = [tactic] if tactic else []
        detail = "；".join(samples) if samples else "该形状上多次不work"
        out.append({
            "when": b["cues"][:6],
            "do": [],
            "avoid": avoid,
            "failed_techniques": avoid,
            # 自由文本：keep_thought 只丢 IP/题面，长度 8..240 才留
            "idea": _clean(detail, 200) if len(_clean(detail, 200)) >= 8 else "",
            "method": _clean(detail, 200) if len(_clean(detail, 200)) >= 8 else "",
            "chain": "",
            "tech": b["cues"][:6],
            "cues": b["cues"][:6],
            "techniques": [],
            "samples": samples,
            "approach": f"手法 {tactic}",
            "wins": 0,
            "fails": b["count"],
            "uses": 0,
            "confidence": 0.0,
            "source_episode_ids": [],
            "failure_count": b["count"],
        })
    return out


def selftest() -> int:
    fails = 0

    def ck(name, cond, extra=""):
        nonlocal fails
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        if not cond:
            fails += 1

    rows = [
        {"status": "failed", "strategy_key": "web::ssrf", "failure_fingerprint": "gopher 被 WAF 拦",
         "tags": ["ssrf"]},
        {"status": "failed", "strategy_key": "web::ssrf", "failure_fingerprint": "file:// 未回显",
         "tags": ["ssrf"]},
        {"status": "failed", "strategy_key": "web::sqli", "failure_fingerprint": "时间盲注无差分",
         "tags": ["sqli"]},  # 只有 1 次 → 不沉淀
        {"status": "failed", "strategy_key": "web::ssrf", "failure_fingerprint": "502 Bad Gateway"},
        {"status": "verified", "strategy_key": "web::ssrf", "failure_fingerprint": ""},
    ]
    got = aggregate_failures(rows)
    ck("达到次数的策略被沉淀", len(got) == 1, f"got={len(got)}")
    if got:
        g = got[0]
        ck("只汇总 ssrf", g["approach"].endswith("ssrf"))
        ck("失败次数=2(不含502)", g["fails"] == 2, f"fails={g['fails']}")
        ck("avoid 是纯战术名(不带细节)", g["avoid"] == ["ssrf"], f"avoid={g['avoid']}")
        ck("具体样本移到 samples", any("gopher" in s for s in g.get("samples") or []))
        ck("不含基础设施噪声", not any("502" in str(x) for x in (g["avoid"] + g.get("samples") or [])))
        ck("cues 有标签", "ssrf" in g["cues"])
        # 2026-11-18 回归锁：avoid 必须是 keep_tactic 能认的纯战术名，
        # 否则 scrub_lesson 整条丢弃 → 蒸馏白做（此前线上 3 条 lesson 无一来自失败蒸馏）
        keep_tactic = _import_keep_tactic()
        if keep_tactic is None:
            ck("avoid 过 keep_tactic 白名单", False, "无法导入 methodology")
        else:
            ck("avoid 过 keep_tactic 白名单", keep_tactic(g["avoid"][0]) is not None)
        scrub_lesson = _import_scrub_lesson()
        if scrub_lesson is None:
            ck("整条 lesson 能通过 scrub_lesson(不被丢弃)", False, "无法导入 methodology")
        else:
            s = scrub_lesson(g)
            ck("整条 lesson 能通过 scrub_lesson(不被丢弃)", s is not None)
            if s:
                # keep_tactic 会把 'ssrf' 归一成 'ssrf_as_gateway'（战术词表归一），
                # 所以这里断言"avoid 非空且仍是该族的战术名"，而不是字面相等。
                av = s.get("avoid") or []
                ck("avoid 保留在产物里", bool(av) and "ssrf" in av[0], f"avoid={av}")

    # strategy_key 真实格式是 source::tactic（不是 |）—— 战术名必须切对
    ck(":: 分隔的 strategy_key 切出正确战术名", _tactic_of("vuln:http-api::ssrf_as_gateway") == "ssrf_as_gateway")
    ck("| 分隔的旧格式也兼容", _tactic_of("web|ssrf") == "ssrf")

    ck("502 不算技术失败", is_infra_failure("502 Bad Gateway"))
    ck("timeout 不算技术失败", is_infra_failure("timeout after 120s"))
    ck("真失败不算基础设施", not is_infra_failure("gopher 被 WAF 拦截"))

    empty = aggregate_failures([])
    ck("空输入安全", empty == [])
    print(f"\n[{'SELFTEST PASS' if not fails else 'SELFTEST FAIL'}] fails={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(selftest())