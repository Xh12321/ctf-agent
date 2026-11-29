"""P45-2 回归：意图调度分 + 状态机（借鉴 PentestGPT PTT，2026-11-28）。

## 背景

BCTF 那轮实测：意图生成 **2824** 条、open 1690（60%）、**实际执行 120（4.2%）**、
verified 9。排序信号 `est_success` 中位 0.66、81% > 0.5 —— **没有区分度**，
等于随机抽 8 条给模型。

PentestGPT 的关键结构是 Pentesting Task Tree：状态 + **优先级排序作为独立职责**。
本文件锁死：

1. 调度分五项可解释（战术先验 / 新鲜度 / 来源风险 / 成本 / 重试与同族否证惩罚）；
2. 高成本扫描类、试过未成的排后面；
3. 同战术族已被否证 ≥2 次的继续压后；
4. `active` 僵尸意图会被放回 `open`（状态机卫生）；
5. 依赖未就绪的意图不再静默丢弃，而是标注计数。
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.graph.intentsched import (  # noqa: E402
    rank_intents,
    score_intent,
    tactic_family,
    tactic_stats,
)


def _it(desc, *, status="open", attempts=0, from_keys=None, updated=None, rationale="", sk=""):
    return {"id": "i_" + str(abs(hash(desc)) % 10000), "description": desc,
            "status": status, "attempt_count": attempts,
            "from_keys": from_keys or ["vuln:x"], "rationale": rationale,
            "updated_at": updated or 0.0, "strategy_key": sk}


def test_tactic_family_buckets():
    assert tactic_family(_it("对 /admin 做全端口扫描与目录爆破")) == "scan"
    assert tactic_family(_it("order 参数 SQL 注入")) == "inject"
    assert tactic_family(_it("git 目录任意文件读取")) == "file"
    assert tactic_family(_it("pickle 反序列化 RCE")) == "deser"
    assert tactic_family(_it("SSRF 打内网元数据")) == "ssrf"


def test_tactic_prior_uses_history():
    hist = [_it("SQL 注入", status="verified"), _it("SQL 注入 2", status="verified"),
            _it("SQL 注入 3", status="disproved")]
    stats = tactic_stats(hist)
    # (2+1)/(2+1+2) = 0.6
    assert 0.55 < stats["inject"]["prior"] < 0.65


def test_scan_is_penalized_vs_targeted():
    now = time.time()
    stats = {"scan": {"prior": 0.5}, "inject": {"prior": 0.5}}
    scan = _it("全端口扫描 + 目录爆破", updated=now)
    targeted = _it("登录接口 SQL 注入（已拿到报错）", updated=now)
    s_scan, why_scan = score_intent(scan, stats=stats, disproved_by_family={}, now=now)
    s_t, _ = score_intent(targeted, stats=stats, disproved_by_family={}, now=now)
    assert s_t > s_scan, (s_t, s_scan)
    assert "高成本" in why_scan


def test_retry_and_dup_penalties():
    now = time.time()
    stats = {"inject": {"prior": 0.5}}
    fresh = _it("SQL 注入 A", updated=now)
    retried = _it("SQL 注入 B", updated=now, attempts=2)
    s_fresh, _ = score_intent(fresh, stats=stats, disproved_by_family={}, now=now)
    s_ret, _ = score_intent(retried, stats=stats, disproved_by_family={}, now=now)
    assert s_fresh > s_ret
    s_dup, why = score_intent(fresh, stats=stats, disproved_by_family={"inject": 3}, now=now)
    assert s_dup < s_fresh and "否证" in why


def test_rank_puts_blocked_last_and_sorted_by_score():
    now = time.time()
    items = [
        {"id": "a", "description": "全端口扫描", "status": "open", "attempt_count": 0,
         "from_keys": ["svc:80"], "updated_at": now, "_blocked": False},
        {"id": "b", "description": "登录接口 SQL 注入", "status": "open", "attempt_count": 0,
         "from_keys": ["vuln:x"], "updated_at": now, "_blocked": False},
        {"id": "c", "description": "SSRF 打内网", "status": "open", "attempt_count": 0,
         "from_keys": ["vuln:x"], "updated_at": now, "_blocked": True},
    ]
    out = rank_intents(items, all_intents=items, now=now)
    assert [r["id"] for r in out][-1] == "c", "依赖未就绪的应排最后"
    assert out[0]["_score"] >= out[1]["_score"]
    assert out[0]["_why"], "调度分必须带可解释理由"


def test_source_risk_prefers_confirmed_primitive():
    now = time.time()
    vuln = _it("读文件", from_keys=["vuln:ssrf"], updated=now)
    svc = _it("读文件", from_keys=["svc:80@h"], updated=now)
    s_v, _ = score_intent(vuln, stats={}, disproved_by_family={}, now=now)
    s_s, _ = score_intent(svc, stats={}, disproved_by_family={}, now=now)
    assert s_v > s_s


def test_state_machine_and_prompt_wiring():
    store = (REPO / "backend/ctfagent/graph/store.py").read_text(encoding="utf-8")
    assert "async def reap_stale_active_intents" in store
    seg = store[store.index("async def list_open_intents"):]
    assert "rank_intents" in seg, "list_open_intents 没接调度分"
    assert '"_blocked"' in seg, "依赖未就绪没有标注"
    loop = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    seg2 = loop[loop.index("def _intents_text"):]
    seg2 = seg2[: seg2.index("async def _recent_events_text")]
    assert "_score" in seg2, "prompt 没展示调度分"
    assert "依赖未就绪" in seg2
