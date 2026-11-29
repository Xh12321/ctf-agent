"""P24-3 工人差异化分工 + lease 工具化的回归测试（2026-11-18）。

## 防的回归

1. **工人又拿同一份 instruction**：P15 实测 74/108 会话是工人、动作重复率
   25%-70%，根因之一就是所有工人共享同一 instruction。拆分器必须：
   - 按 strategy_key 尾段 tactic 与角色亲和度认领（每条意图只给一个角色）；
   - 没人认领的意图兜底分派（不能没人负责）；
   - 无 assigned 意图时返回空（不硬拆，守住既有行为）。
2. **lease 工具又从工具表里消失**：此前提示词要求模型自己 run_cmd 跑
   tools/lease.py，但工具表里没有它（grep lease = 0）——「并发先抢工位」
   这条纪律实际执行不了。工具必须同时进两处白名单（tools 列表 +
   tool_names，它们是双写的）。
3. **lease 的 release 参数**：lease.py 的 release 子命令不带 --ttl，
   组装错了会 rc=2。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine.loop import build_worker_splits  # noqa: E402
from backend.ctfagent.agents.tools import build_ctfagent_tools, tool_names  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402


# --------------------------------------------------------------------------
# 1. 拆分器
# --------------------------------------------------------------------------

def _mk_assigned():
    return [
        {"id": "i1", "description": "打 LFI 读文件", "strategy_key": "vuln:http::lfi"},
        {"id": "i2", "description": "SSRF 探内网", "strategy_key": "vuln:http::ssrf"},
        {"id": "i3", "description": "RCE 武器化", "strategy_key": "vuln:http::rce"},
    ]


def test_splits_assign_by_affinity():
    sp = build_worker_splits(_mk_assigned(), ["web-exploit", "rce-hunt"])
    mine_web = sp.get("web-exploit", "")
    mine_rce = sp.get("rce-hunt", "")
    assert "lfi" in mine_web.lower() or "LFI" in mine_web
    assert "SSRF" in mine_web
    assert "RCE" in mine_rce
    # 正交：web-exploit 的块里要标明 RCE 归别人
    assert "别人负责" in mine_web and "rce-hunt" in mine_web


def test_splits_each_intent_has_exactly_one_owner():
    """每条意图只给一个角色（正交，不许两个工人打同一条）。"""
    roles = ["web-exploit", "rce-hunt", "recon", "flag-hunt", "privesc", "lateral"]
    sp = build_worker_splits(_mk_assigned(), roles)
    owners = 0
    for r, txt in sp.items():
        if "专属任务" in txt and "待命" not in txt:
            owners += 1
    # 3 条意图分给了若干角色；每条意图的 id 只能出现在一个"有专属任务"的块里
    assert owners >= 2
    for intent_id in ("i1", "i2", "i3"):
        hit = sum(1 for txt in sp.values() if f"[{intent_id}]" in txt)
        assert hit == 1, f"意图 {intent_id} 被 {hit} 个角色认领（应恰好 1 个）"


def test_splits_unclaimed_get_fallback_owner():
    """没人亲和的意图也要有人认领（兜底分派，不能悬空）。"""
    assigned = [{"id": "i9", "description": "未知形态", "strategy_key": "vuln:x::totally_new"}]
    sp = build_worker_splits(assigned, ["web-exploit", "recon"])
    claimed = any("[i9]" in txt and "待命" not in txt for txt in sp.values())
    assert claimed, "兜底分派失败：意图悬空"


def test_splits_idle_role_told_to_standby():
    """没领到任务的角色必须明确待命 —— 这是防重复的关键（别自己另开一面）。"""
    sp = build_worker_splits(_mk_assigned(), ["web-exploit", "flag-hunt"])
    idle = sp.get("flag-hunt", "")
    assert "待命" in idle, "空闲角色没有被要求待命"


def test_splits_empty_when_no_assigned():
    """无 assigned 意图 → 空（不硬拆，守住既有行为）。"""
    assert build_worker_splits([], ["web-exploit"]) == {}
    assert build_worker_splits(None, ["web-exploit"]) == {}
    assert build_worker_splits(_mk_assigned(), []) == {}


def test_splits_require_lease_claim():
    """分工块里必须带 lease claim 指引（否则抢工位纪律落不了地）。"""
    sp = build_worker_splits(_mk_assigned(), ["web-exploit"])
    assert "lease.py claim" in sp.get("web-exploit", "")


# --------------------------------------------------------------------------
# 2. lease 工具化
# --------------------------------------------------------------------------

def _mk_ctx(tmp_path):
    return AgentContext(
        project_id="p_p24_lease_test", workspace_dir=str(tmp_path),
        loot_dir=str(tmp_path / "loot"),
        scope=Scope(targets=["10.0.0.5"], ports=[80]),
        guard=None, objective="flag",
    )


def test_lease_tool_registered_in_both_whitelists(tmp_path):
    """工具必须同时进 tools 列表与 tool_names（双写清单必须同步）。"""
    ctx = _mk_ctx(tmp_path)
    tools = {t._ctfagent_name for t in build_ctfagent_tools(ctx)}
    assert "lease_workspace" in tools
    assert "lease_workspace" in tool_names("flag")


def test_lease_tool_all_actions(tmp_path):
    """claim → 续租 → refresh → release → list 全链路可用。"""
    import asyncio
    ctx = _mk_ctx(tmp_path)
    lw = {t._ctfagent_name: t for t in build_ctfagent_tools(ctx)}["lease_workspace"]

    def tx(r):
        c = r.get("content")
        if isinstance(c, list):
            return "".join(x.get("text", "") for x in c)
        return str(r)

    async def run():
        r1 = tx(await lw({"action": "claim", "key": "sqli|h|/login|u"}))
        assert "[OK]" in r1, r1
        r2 = tx(await lw({"action": "refresh", "key": "sqli|h|/login|u"}))
        assert "[OK]" in r2, r2
        r3 = tx(await lw({"action": "release", "key": "sqli|h|/login|u"}))
        assert "[OK]" in r3, r3
        r4 = tx(await lw({"action": "list"}))
        assert "无活跃租约" in r4, r4

    asyncio.run(run())


def test_lease_release_needs_no_ttl(tmp_path):
    """release 子命令不带 --ttl —— 组装错会 rc=2（此前踩过）。"""
    import asyncio
    ctx = _mk_ctx(tmp_path)
    lw = {t._ctfagent_name: t for t in build_ctfagent_tools(ctx)}["lease_workspace"]

    def tx(r):
        c = r.get("content")
        if isinstance(c, list):
            return "".join(x.get("text", "") for x in c)
        return str(r)

    async def run():
        await lw({"action": "claim", "key": "k9"})
        r = tx(await lw({"action": "release", "key": "k9"}))
        assert "[OK]" in r and "unrecognized" not in r, r

    asyncio.run(run())


def test_lease_requires_key_for_non_list(tmp_path):
    import asyncio
    ctx = _mk_ctx(tmp_path)
    lw = {t._ctfagent_name: t for t in build_ctfagent_tools(ctx)}["lease_workspace"]

    def tx(r):
        c = r.get("content")
        if isinstance(c, list):
            return "".join(x.get("text", "") for x in c)
        return str(r)

    async def run():
        r = tx(await lw({"action": "claim"}))
        assert "key" in r.lower()

    asyncio.run(run())


def test_session_run_turn_accepts_worker_splits():
    """run_turn 必须真的接 worker_splits 参数并按角色分发。"""
    src = (REPO / "backend/ctfagent/agents/session.py").read_text(encoding="utf-8")
    assert "worker_splits: dict[str, str] | None = None" in src, "run_turn 未接 worker_splits"
    assert "(worker_splits or {}).get(role)" in src, "worker 指令未按角色取分工"


def test_loop_passes_worker_splits():
    """loop 侧必须真的调用 build_worker_splits 并传给 _run_turn_guarded。"""
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "build_worker_splits(" in src
    assert "worker_splits=worker_splits" in src, "_run_turn_guarded 未透传"
