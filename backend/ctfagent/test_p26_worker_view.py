"""P26 工人角色错配 + 亲和度修正的回归测试（2026-11-19）。

## 背景（本场 tsecbench 实战暴露）

### 缺陷 1：把从者的回合指令原样发给了工人

`session.run_turn` 里 `worker_instr = instruction + worker_note`，而
`instruction` 的「本轮任务」段写死着
「你是从者：规划 → 调度并发角色工人 → …」。
工人同时收到这句 **和** P24-3 分工块的「本轮没有你的专属任务：待命」。

本场实测后果（21323 条事件里）：
- 分工块命中 41 次：「有专属任务」4 次、「待命」**37 次**（全是 recon）；
- **25 条 thought 里模型明确写下指令矛盾**（"the prompt is contradictory"、
  "Wait, there's contradiction"）；
- g-04 甚至推理出「There's no subagent tool available anyway.
  So I should do the work myself as a single agent.」
  —— **工人绕过角色定位，按从者身份单干**。

### 缺陷 2：亲和度先到先得，专精角色被抢活

`build_worker_splits` 按 `roles` 顺序遍历 `break`，而 `web-exploit` 排在
`recon` 前且词表重叠（都含 `content_enum`），导致 recon 恒常领不到任务。
`protocol_model` 同样被 `web-exploit` 抢走（应归 `protocol-model`）。

## 本文件锁死的行为

1. 工人指令**不得**含「你是从者：规划 → 调度并发角色工人」；
2. 工人指令**必须**含自己的角色名与「不要再派工人」；
3. 从者指令不受影响（仍含从者任务段）；
4. 亲和度按**命中词数**选角色（专精优先），不是先到先得；
5. `protocol_model` 归 `protocol-model`，`auth_surface`/`info_to_danger` 归 recon。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.prompts import build_turn_instruction  # noqa: E402
from backend.ctfagent.engine.loop import (  # noqa: E402
    _ROLE_TACTIC_AFFINITY,
    build_worker_splits,
)

LEAD_SENTENCE = "你是从者：规划 → 调度并发角色工人"


# --------------------------------------------------------------------------
# 缺陷 1：工人视角指令
# --------------------------------------------------------------------------

def _lead() -> str:
    return build_turn_instruction(turn=3, target="h", graph_summary="g", intents="i")


def _worker(role: str = "recon") -> str:
    return build_turn_instruction(
        turn=3, target="h", graph_summary="g", intents="i", worker_view=role,
    )


def test_lead_keeps_lead_sentence():
    """从者指令必须保留「你是从者：规划 → 调度…」（不能误伤）。"""
    assert LEAD_SENTENCE in _lead()


def test_worker_has_no_lead_sentence():
    """工人指令绝不能含从者任务段 —— 这是本场 25 条矛盾吐槽的根因。"""
    w = _worker("recon")
    assert LEAD_SENTENCE not in w, "工人指令里仍出现从者视角句子"


def test_worker_states_own_role_and_no_delegation():
    """工人指令要明确自己是工人、且不许再派工人。"""
    for role in ("recon", "web-exploit", "reverse", "flag-hunt"):
        w = _worker(role)
        assert f"你是 `{role}` 工人" in w, f"{role} 工人指令缺角色自述"
        assert "不要再派工人" in w, f"{role} 工人指令缺「不要再派工人」"
        assert "只做从者委派给你的那一面" in w


def test_worker_keeps_shared_situation():
    """工人必须仍能看到局面（图/台账/意图）—— 只换任务段，不能丢共享信息。"""
    w = _worker("recon")
    assert "## 当前目标" in w
    assert "## 当前攻击图快照" in w
    assert "## 开放意图" in w


def test_worker_explains_lead_oriented_lines():
    """工人指令要解释「委派/并行拉起」这类句子是写给从者的，避免二次困惑。"""
    w = _worker("recon")
    assert "都是写给从者的" in w


# --------------------------------------------------------------------------
# 缺陷 2：亲和度按专精度分配
# --------------------------------------------------------------------------

def _owner(tactic: str, roles: list[str]) -> list[str]:
    it = {"id": "i1", "description": tactic, "strategy_key": f"vuln:http::{tactic}"}
    sp = build_worker_splits([it], roles)
    return [r for r, t in sp.items() if "专属任务" in t and "待命" not in t]


def test_protocol_model_goes_to_protocol_model_role():
    """protocol_model 曾被子串匹配抢给 web-exploit（web-exploit 词表无此词，
    但旧实现先到先得会误判）；必须归 protocol-model。"""
    assert _owner("protocol_model", ["web-exploit", "recon", "protocol-model"]) == ["protocol-model"]


def test_recon_gets_recon_family_tactics():
    """本场实测 auth_surface(72)/info_to_danger(13) 高频，必须能派给 recon。"""
    for tac in ("auth_surface", "info_to_danger", "fingerprint"):
        assert _owner(tac, ["web-exploit", "recon"]) == ["recon"], tac


def test_recon_affinity_covers_ctf_tactics():
    """recon 词表要覆盖 CTF 单目标题的侦察面（此前只有红队侦断面）。"""
    aff = _ROLE_TACTIC_AFFINITY["recon"]
    for need in ("auth_surface", "info_to_danger", "api_contract", "source_leak"):
        assert need in aff, f"recon 词表缺 {need}"


def test_each_intent_single_owner():
    """每条意图仍只给一个角色（正交性不能因改分配逻辑而破坏）。"""
    assigned = [
        {"id": "i1", "description": "指纹", "strategy_key": "v::fingerprint"},
        {"id": "i2", "description": "auth", "strategy_key": "v::auth_surface"},
        {"id": "i3", "description": "注入", "strategy_key": "v::web_inject"},
    ]
    roles = ["web-exploit", "recon", "rce-hunt"]
    sp = build_worker_splits(assigned, roles)
    for iid in ("i1", "i2", "i3"):
        hit = sum(1 for t in sp.values() if f"[{iid}]" in t)
        assert hit == 1, f"{iid} 被 {hit} 个角色认领"


def test_unclaimed_still_assigned():
    """没人亲和的 tactic 仍要兜底分派（不能悬空）。"""
    assert _owner("totally_new_tactic", ["web-exploit", "recon"]) != []


# --------------------------------------------------------------------------
# 接线检查
# --------------------------------------------------------------------------

def test_session_run_turn_accepts_worker_instruction():
    src = (REPO / "backend/ctfagent/agents/session.py").read_text(encoding="utf-8")
    assert "worker_instruction: str = \"\"" in src
    assert "worker_base = str(worker_instruction or \"\").strip() or instruction" in src


def test_loop_passes_worker_instruction():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "worker_view=\"worker\"" in src, "loop 未生成工人视角指令"
    assert "worker_instruction=worker_instruction" in src, "未透传给 _run_turn_guarded"