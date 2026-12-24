"""M3 失败台账注入 + M5 三层停损（2026-12-11 机制移植）。

## 移植依据（来自 9 个开源 Agent 的机制清单）

- **M3**：Ncode 的「双记忆」——一条记成果，另一条**记失败尝试并跨 worker 传承**。
  我们早就有 `intents.failure_fingerprint`，`memory/faildistill.py` 也把它蒸馏成跨局
  `avoid` 教训，但**从没进过回合指令**：同一条死路会被下一回合、下一个从者、下一遍
  重走一遍（三遍制 = 3 倍浪费）。
- **M5**：CHYing-agent 的三层停损（关键词层 / 调用签名层 / CVE 层）。我们只有
  `antispin`（自造观测 + 空转 + **整条命令**重复）和 `cmdcache`（命令去重）——
  模型每次改一个参数就能绕过「重复」判定。

## 本文件锁死

1. `excluded_paths()`：只取同一失败指纹累计 **≥2 次**、且**不是基础设施噪声**的方向，
   单次失败不写「不要再试」（与 faildistill 的 MIN_FAILS=2 同源）；
2. 签名归一化**不带 IP/域名**（CHYing 踩坑：带 IP 会把跨目标探测误杀），
   数字 id / 长 hex 打码；
3. 停损只**提示 + 建议换维度**，不拦截、不打断（antispin 初版误报 533 次的教训）；
4. 两个块都真的进了 lead 与 worker 的回合指令。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import stoploss as S  # noqa: E402


# ---------------------------------------------------------------- M5 纯函数

def test_classify_failure_layers():
    assert S.classify_failure("HTTP/1.1 403 Forbidden") == "denied"
    assert S.classify_failure("Access Denied by WAF") == "denied"
    assert S.classify_failure("404 Not Found") == "notfound"
    assert S.classify_failure("curl: (7) Connection refused") == "refused"
    assert S.classify_failure("Operation timed out after 10000 ms") == "timeout"
    assert S.classify_failure("hello world") == ""


def test_infra_noise_not_counted_as_failure():
    assert S.is_infra_noise("502 Bad Gateway") is True
    assert S.is_infra_noise("timeout") is True
    assert S.is_infra_noise("403 Forbidden") is False


def test_normalize_path_strips_host_query_and_ids():
    assert S.normalize_path("http://10.0.180.32/admin/user/12345?x=1") == "/admin/user/<n>"
    # 同一个路径在不同主机上归一化后相同（签名不带 IP）
    a = S.failure_signature("http_request", {"url": "http://10.0.180.32/admin/x"})
    b = S.failure_signature("http_request", {"url": "http://10.0.180.35/admin/x"})
    assert a == b, "签名里混进了主机，跨目标会误杀"


def test_signature_ignores_query_values():
    a = S.failure_signature("http_request", {"url": "http://h/a?q=1"})
    b = S.failure_signature("http_request", {"url": "http://h/a?q=2"})
    assert a == b


def test_stop_note_silent_below_threshold():
    sig = S.collect_signals([
        {"type": "tool_result", "payload": {"tool": "http_request",
                                           "stdout_preview": "403 Forbidden", "url": "http://h/a"}},
    ])
    assert S.stop_note(sig) == ""


def test_stop_note_fires_on_repeated_same_kind():
    rows = [
        {"type": "tool_result", "payload": {"tool": "http_request",
                                           "stdout_preview": "403 Forbidden", "url": "http://h/admin"}}
        for _ in range(5)
    ]
    note = S.stop_note(S.collect_signals(rows))
    assert "停损信号" in note
    assert "换维度" in note
    assert "禁止调用" not in note and "已拦截" not in note, "停损只提示、不硬拒调用"


def test_stop_note_fires_on_repeated_signature_even_if_keyword_varies():
    rows = [
        {"type": "tool_result", "payload": {"tool": "http_request", "url": "http://h/login",
                                           "stdout_preview": "401"}},
        {"type": "tool_result", "payload": {"tool": "http_request", "url": "http://h/login",
                                           "stdout_preview": "403 blocked"}},
        {"type": "tool_result", "payload": {"tool": "http_request", "url": "http://h/login",
                                           "stdout_preview": "404"}},
        {"type": "tool_result", "payload": {"tool": "http_request", "url": "http://h/login",
                                           "stdout_preview": "Access Denied"}},
    ]
    sig = S.collect_signals(rows)
    assert sig["repeat_count"] >= 4
    assert "换参数不算换方向" in S.stop_note(sig)


def test_unclassifiable_infra_noise_does_not_trigger_stop_note():
    """认不出失败类型的 502/503/连接拒绝之类，仍算环境抖动（不算「手法无效」）。

    2026-12-15 审计 §9.3-① 改了判定顺序：**先分类，再判 infra**。
    原来 infra 直接 `continue`，于是 `timeout after 90s` 这类
    （run_cmd 撞墙钟，最常见的墙）根本不产生失败类型 → M5 对整类墙失明。

    现在能分类的（timeout/refused/denied/notfound）一律算失败类型；
    只有**认不出类型**的才当环境抖动。
    """
    rows = [
        {"type": "tool_result", "payload": {"tool": "run_cmd", "command": "curl x",
                                           "stdout_preview": "502 Bad Gateway"}}
        for _ in range(6)
    ]
    sig = S.collect_signals(rows)
    assert sig["infra"] == 6, "认不出类型的 502 仍应是 infra 噪声"
    assert S.stop_note(sig) == "", "环境抖动不该被写成「手法无效」"


def test_timeout_after_ns_is_now_a_real_failure_kind():
    """回归（2026-12-15 审计 §9.3-①）：`timeout after 90s` 必须能被识别。

    这是 run_cmd 撞墙钟最常见的形态；修之前 kinds={}、stop_note=''，
    M5 对这一整类墙全程失明（71% 换战术的样本只覆盖了 http_request 类失败）。
    """
    rows = [
        {"type": "tool_result", "payload": {"tool": "run_cmd", "command": "curl http://h/",
                                           "stdout_preview": "timeout after 90s"}}
        for _ in range(6)
    ]
    sig = S.collect_signals(rows)
    assert sig["kinds"].get("timeout") == 6, sig
    assert sig["infra"] == 0, "能分类的 timeout 不该再算 infra"
    assert S.stop_note(sig) != "", "超时类墙现在必须能出停损信号"


# ---------------------------------------------------------------- M3 查询

def test_excluded_paths_groups_by_tactic_and_kind(monkeypatch):
    """按 (战术, 失败类型) 聚合，不是按指纹原文。

    实测：四局库里 137 条带指纹的失败意图，指纹原文几乎全不重复（都是模型自由散文），
    按原文分组永远聚不出来；而其中绝大多数还不是技术失败（顾问搁置 89 条、
    入口换址 27 条），当「不要再试」注入会反着教模型。
    """
    from backend.ctfagent.graph import store as store_mod

    rows = [
        {"strategy_key": "0-10-0-0-5-80::web_inject",
         "failure_fingerprint": "[denied] sqlmap 打 login 被 403", "status": "disproved",
         "attempt_count": 1},
        {"strategy_key": "0-10-0-0-6-80::web_inject",
         "failure_fingerprint": "[denied] 换 POST 还是 403", "status": "disproved",
         "attempt_count": 1},
        {"strategy_key": "0-10-0-0-7-80::web_inject",
         "failure_fingerprint": "[denied] 去掉 payload 还是 403", "status": "disproved",
         "attempt_count": 1},
        {"strategy_key": "0-10-0-0-8-80::auth_surface",
         "failure_fingerprint": "ai-supervisor defer family=auth_surface", "status": "deferred",
         "attempt_count": 1},
        {"strategy_key": "0-10-0-0-8-80::content_enum",
         "failure_fingerprint": "入口换址：旧地址不是新主机", "status": "deferred",
         "attempt_count": 1},
        {"strategy_key": "0-10-0-0-9-80::protocol_model",
         "failure_fingerprint": "[timeout] 协议握手 30s 无响应", "status": "disproved",
         "attempt_count": 1},
    ]

    class FakeDb:
        async def fetchall(self, sql, params=()):
            return [dict(r) for r in rows]

    monkeypatch.setattr(store_mod, "db", FakeDb())
    out = asyncio.run(store_mod.excluded_paths("p1", limit=5))
    got = {(x["strategy"], x["kind"]): x["count"] for x in out}
    # 统一阈值后是 3（原 M3 的 2 与 M5 的 4 已合并为 stop_threshold=3）
    assert got.get(("web_inject", "denied")) == 3, f"同类失败没聚合起来：{out}"
    assert not any(k[0] == "auth_surface" for k in got), "顾问搁置不是「技术失败」，不能注入"
    assert not any(k[0] == "content_enum" for k in got), "入口换址不是「技术失败」，不能注入"
    assert not any(k[0] == "protocol_model" for k in got), "只失败一次的方向不判死"


def test_failure_kind_prefix_roundtrip():
    """resolve_intent 写的前缀要能被 classify_failure 读回来（数据链闭合）。"""
    for kind in ("denied", "notfound", "refused", "timeout"):
        assert S.classify_failure(f"[{kind}] 模型写的散文") == kind
    assert S.classify_failure("ai-supervisor defer family=x") == ""


# ---------------------------------------------------------------- 接线

def test_both_blocks_wired_into_lead_and_worker():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert src.count("_excluded_text") >= 3, "已排除路径块没接进 coverage"
    assert src.count("_stopsig_text") >= 3, "停损块没接进 coverage"
    lo = src.index('_excluded_text = ""')
    lead = src.index("_build_instruction(", lo)
    assert src.index("_excluded_text) if _excluded_text", lead) > 0
    # lead 与 worker 两条链都要有
    assert src.count("+ ((\"\\n\" + _excluded_text) if _excluded_text else \"\")") == 2
    assert src.count("+ ((\"\\n\" + _stopsig_text) if _stopsig_text else \"\")") == 2

# ---------------------------------------------------------------- M5 → M3 落账

def test_signals_expose_top_kind_and_path():
    rows = [
        {"type": "tool_result", "payload": {"tool": "http_request", "url": "http://h/x/12345",
                                           "stdout_preview": "403 Forbidden"}},
        {"type": "tool_result", "payload": {"tool": "http_request", "url": "http://h/y/9",
                                           "stdout_preview": "403 Forbidden"}},
    ]
    sig = S.collect_signals(rows)
    assert sig["top_kind"] == "denied"
    assert sig["top_path"].startswith("/"), f"路径没归一化：{sig['top_path']}"
    assert "10." not in sig["top_path"] and "h" not in sig["top_path"].split("/")[0]


def test_record_stoploss_ledger_accumulates(monkeypatch):
    from backend.ctfagent.graph import store as store_mod
    import backend.ctfagent.projects as projmod

    cfg = {"benchmark": {"unique_code": "pace-01"}}
    saved = []
    async def fake_get(pid):
        return {"id": pid, "config": dict(cfg)}
    async def fake_update(pid, c):
        cfg.clear(); cfg.update(c); saved.append(dict(c))
    monkeypatch.setattr(projmod, "get_project", fake_get)
    monkeypatch.setattr(projmod, "update_config", fake_update)

    asyncio.run(store_mod.record_stoploss_ledger("p1", tactic="web_inject",
                                                kind="denied", path="/login"))
    item = asyncio.run(store_mod.record_stoploss_ledger("p1", tactic="web_inject",
                                                       kind="denied", path="/admin"))
    assert item["count"] == 2, f"台账没累加：{item}"
    assert item["path"] == "/admin", "路径没更新成最近一次"
    ledger = saved[-1][store_mod.STOPLOSS_LEDGER_KEY]
    assert "web_inject|denied" in ledger


def test_record_stoploss_ledger_rejects_bad_kind(monkeypatch):
    from backend.ctfagent.graph import store as store_mod
    import backend.ctfagent.projects as projmod
    called = {"n": 0}
    async def fake_get(pid): return {"id": pid, "config": {}}
    async def fake_update(pid, c): called["n"] += 1
    monkeypatch.setattr(projmod, "get_project", fake_get)
    monkeypatch.setattr(projmod, "update_config", fake_update)
    assert asyncio.run(store_mod.record_stoploss_ledger("p1", tactic="t", kind="weird")) is None
    assert called["n"] == 0


def test_excluded_paths_merges_ledger(monkeypatch):
    """台账必须能单独喂出「已排除路径」，不依赖 intents。"""
    from backend.ctfagent.graph import store as store_mod
    import backend.ctfagent.projects as projmod

    class FakeDb:
        async def fetchall(self, sql, params=()):
            return []      # 没有任何被否证的 Intent

    async def fake_get(pid):
        return {"id": pid, "config": {store_mod.STOPLOSS_LEDGER_KEY: {
            "web_inject|denied": {"count": 3, "path": "/login", "last": 1.0},
            "content_enum|notfound": {"count": 1, "path": "/x", "last": 1.0},
        }}}
    monkeypatch.setattr(store_mod, "db", FakeDb())
    monkeypatch.setattr(projmod, "get_project", fake_get)

    out = asyncio.run(store_mod.excluded_paths("p1", limit=5))
    got = {(x["strategy"], x["kind"]): x for x in out}
    assert ("web_inject", "denied") in got, f"台账没被合并：{out}"
    assert got[("web_inject", "denied")]["count"] == 3
    assert got[("web_inject", "denied")]["fingerprint"] == "/login"
    assert ("content_enum", "notfound") not in got, "只命中 1 次不该判死"


def test_loop_records_ledger_when_stop_fires():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "record_stoploss_ledger" in src, "停损命中没有落台账"
    i_note = src.index("_stopsig_text = _stop_note(_stop_sig)")
    i_rec = src.index("record_stoploss_ledger")
    assert i_rec > i_note

def test_tool_wrapper_samples_stoploss_every_call():
    """回合边界每 5~10 分钟才采一次，阈值跨越常落在两次采样之间。

    实测（2026-12-11 p93run）：用真实数据复算 pace-24 明明已有「5 次同类失败 → 换维度」，
    但日志里 0 条停损命中 —— 因为只在回合边界采样。改成工具层每次返回都判一次。
    """
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    seg = src[src.index("_trace.append("):][:3000]
    assert "collect_signals" in seg, "工具包装器没有实时采样"
    assert "pending_stoploss" in seg, "采样结果没挂到 ctx 上"
    assert "ctx.pending_stoploss = _pend" in seg
    # 必须同时镜像到项目级（ctx 会随会话重开换对象，实测回合装配时是空的）
    assert "_PENDING_STOPLOSS[_pid_sl] = _pend" in seg
    assert "_RECENT_TRACE.setdefault" in seg


def test_loop_consumes_pending_stoploss_before_ledger():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    i_pend = src.index('_pend = getattr(agent.ctx, "pending_stoploss", None)')
    i_rec = src.index("record_stoploss_ledger")
    assert i_pend < i_rec, "应该先消费实时信号，再落账"
    seg = src[i_pend:i_rec + 200]
    assert "_stopsig_text = str(_pend.get(\"note\"))" in seg
    assert "pending_stoploss = None" in seg, "消费后没清标记（会每回合重复注入）"


def test_context_has_pending_stoploss_field():
    from backend.ctfagent.agents.context import AgentContext
    import dataclasses
    names = {f.name for f in dataclasses.fields(AgentContext)}
    assert "pending_stoploss" in names
    assert "recent_trace" in names

def test_wrapper_sets_pending_stoploss_end_to_end():
    """功能级验证：包一层假工具，连喂 5 个 403，ctx.pending_stoploss 必须被置上。

    这条是"实时采样真的工作"的确定性证据 —— 平台上很难凑出连续撞墙
    （本轮 pace-19 hard 题 5 分钟就出旗了），所以这里用真实包装器跑一遍。
    """
    import os
    import tempfile

    from backend.ctfagent.agents.context import AgentContext
    from backend.ctfagent.agents.tools import _with_evidence_record
    from backend.ctfagent.exec.guard import Guard
    from backend.ctfagent.scope import Scope

    ws = tempfile.mkdtemp()
    sc = Scope(targets=["10.0.0.5"], mode="strict")
    ctx = AgentContext(project_id="p_stop", workspace_dir=ws,
                       loot_dir=os.path.join(ws, "loot"), scope=sc, guard=Guard(sc))

    async def fake(args):
        return {"content": [{"type": "text", "text": "HTTP/1.1 403 Forbidden"}]}
    fake._ctfagent_name = "http_request"

    wrapped = _with_evidence_record(ctx, fake)

    async def run():
        for _ in range(5):
            await wrapped({"url": "http://10.0.0.5/login"})
    asyncio.run(run())

    pend = ctx.pending_stoploss
    assert isinstance(pend, dict), "实时采样没挂到 ctx.pending_stoploss"
    assert pend.get("kind") == "denied", pend
    assert "停损信号" in str(pend.get("note")), pend
    assert len(ctx.recent_trace) == 5


def test_stop_threshold_is_single_source():
    """回归（2026-12-12 审计核验）：M3 与 M5 必须共用同一个阈值。

    原状：M3 `count >= 2`、M5 `min_kind=4/min_repeat=4` —— 同一件事两个门槛，
    模型会看到互相矛盾的指令（"≥2 就别试" vs "≥4 才算"）。
    """
    from backend.ctfagent.config import settings
    assert int(settings.stop_threshold) == 3
    src = (REPO / "backend/ctfagent/graph/store.py").read_text(encoding="utf-8")
    assert "stop_threshold" in src, "M3 没读统一阈值"
    src2 = (REPO / "backend/ctfagent/agents/stoploss.py").read_text(encoding="utf-8")
    assert "stop_threshold" in src2, "M5 没读统一阈值"
    # 不许再出现写死的旧阈值
    assert 'if v["count"] >= 2' not in src


def test_loop_suppresses_m5_text_when_m3_present():
    """M3 有内容时不再单独注入 M5 文本（省 120 字/回合，消除自相矛盾）。"""
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_stopsig_text = \"\"" in src
    assert "停损文本已并入" in src
