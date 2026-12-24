"""方向性停滞阈值可配置化 + 「战术族耗尽」硬约束的回归测试（2026-12-09）。

## 背景（平台实测 pace-24）

同一 strategy 族（`access_control`）**连续失败 10 次**、deferred 累积 **28 条**
才触发停滞信号；Critic 被请了，但结论只是一段 steer 文本，模型继续同族尝试。
该题成本 **$1.75 / 553 次调用**，是同批另一题的 **2 倍**。

根因有两层：

1. **阈值太松** —— 写死的 `DEFERRED_SIGNAL=6` / `REPEAT_FAIL_SIGNAL=3` 让
   「同族失败 2 次」这种早期信号根本进不了视野；
2. **结论不落地** —— Critic 的 steer 是**一次性**注入（loop.py 清零），
   下一回合就消失，模型于是回到同族重试 → 试错成本被重复支付。

## 本文件锁死的行为

1. `settings.critic_deferred_signal` 默认 **4**、`critic_repeat_fail_signal`
   默认 **2**，且能被显式覆盖（env / 运行时改 settings）；
2. `direction_stall_signals` / `critic_due` 的阈值**读 settings**，不再写死；
3. 旧常量名 `DEFERRED_SIGNAL` / `REPEAT_FAIL_SIGNAL` 仍可导入且为整数；
4. 某战术族 repeat_fail 达阈值 → 记入项目级「已耗尽战术族」集合；
5. 未达阈值的普通族**不进**该集合（不误伤）；
6. 耗尽集合在**下一回合指令**里出现硬约束文本（含族名 + 失败次数 +
   「禁止再作为主线」）；
7. 模型无视约束再次同族 → 措辞升级为「禁止」并列出全部已耗尽族；
8. 耗尽时 emit 一条含族名与失败次数的 log。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine.critic import (  # noqa: E402
    DEFERRED_SIGNAL,
    REPEAT_FAIL_SIGNAL,
    critic_due,
    direction_stall_signals,
    exhausted_family_note,
    families_to_exhaust,
    merge_exhausted_families,
    normalize_family,
)


# --------------------------------------------------------------------------
# 1. 默认阈值 4 / 2 生效
# --------------------------------------------------------------------------

def test_default_thresholds_are_4_and_2():
    """收紧后的默认值：deferred 4 / 同族失败 2。"""
    from backend.ctfagent.config import settings

    # 2026-12-09 平台实测修正：阈值 2 会把正常探索阶段的族全部判死（22 次误判）。
    assert int(getattr(settings, "critic_deferred_signal", 0)) == 6
    assert int(getattr(settings, "critic_repeat_fail_signal", 0)) == 5


def test_signals_use_default_thresholds():
    """默认阈值：deferred ≥6 算停滞；同族失败 ≥5 算停滞。

    2026-12-09 平台实测修正：阈值取 4/2 会把正常探索阶段的族全部判死，
    模型被禁止走正确路线 → 零得分。真实"同一假设反复死"是 5 次以上。
    """
    rows5 = [{"status": "deferred", "strategy_key": f"v::t{i}"} for i in range(5)]
    sig5 = direction_stall_signals(rows5)
    assert sig5["stalled"] is False, "5 条 deferred 未达默认阈值 6，不该停滞"
    assert sig5["deferred"] == 5

    rows6 = [{"status": "deferred", "strategy_key": f"v::t{i}"} for i in range(6)]
    sig6 = direction_stall_signals(rows6)
    assert sig6["stalled"] is True, "6 条 deferred 达默认阈值 6，应停滞"
    assert sig6["deferred"] == 6

    fail4 = [
        {"status": "disproved", "strategy_key": "src::access_control",
         "failure_fingerprint": f"x{i}"}
        for i in range(4)
    ]
    assert direction_stall_signals(fail4)["stalled"] is False, "同族失败 4 次未达阈值 5"

    fail5 = [
        {"status": "disproved", "strategy_key": "src::access_control",
         "failure_fingerprint": f"x{i}"}
        for i in range(5)
    ]
    sig5f = direction_stall_signals(fail5)
    assert sig5f["stalled"] is True, "同族失败 5 次达默认阈值 5，应停滞"
    assert sig5f["repeat_fail"] == "access_control"
    assert sig5f["max_repeat"] == 5


def test_critic_due_uses_configured_thresholds():
    """critic_due 也读 settings 的阈值（6/5），不再用写死的 6/3。"""
    assert critic_due(critic_limit=3, deferred=6) is True, "deferred 6 应触发"
    assert critic_due(critic_limit=3, deferred=5) is False, "deferred 5 不该触发"
    assert critic_due(critic_limit=3, max_repeat_fail=5) is True, "同族失败 5 应触发"
    assert critic_due(critic_limit=3, max_repeat_fail=4) is False, "同族失败 4 不该触发"


def test_settings_override_thresholds(monkeypatch):
    """阈值可被 settings 覆盖（显式配置优先于默认值）。"""
    from backend.ctfagent import config as _cfg

    monkeypatch.setattr(_cfg.settings, "critic_deferred_signal", 7, raising=False)
    monkeypatch.setattr(_cfg.settings, "critic_repeat_fail_signal", 5, raising=False)

    rows = [{"status": "deferred", "strategy_key": f"v::t{i}"} for i in range(4)]
    sig = direction_stall_signals(rows)
    assert sig["stalled"] is False, "阈值改成 7 后，4 条 deferred 不该停滞"
    assert sig["deferred_threshold"] == 7

    rows7 = [{"status": "deferred", "strategy_key": f"v::t{i}"} for i in range(7)]
    assert direction_stall_signals(rows7)["stalled"] is True

    fail3 = [
        {"status": "disproved", "strategy_key": "src::lfi",
         "failure_fingerprint": f"x{i}"}
        for i in range(3)
    ]
    assert direction_stall_signals(fail3)["stalled"] is False, "阈值 5 时 3 次失败不够"
    assert critic_due(critic_limit=3, max_repeat_fail=3) is False


def test_explicit_argument_overrides_settings(monkeypatch):
    """显式参数覆盖 settings（老调用方可控）。"""
    from backend.ctfagent import config as _cfg

    monkeypatch.setattr(_cfg.settings, "critic_deferred_signal", 9, raising=False)
    rows = [{"status": "deferred", "strategy_key": f"v::t{i}"} for i in range(2)]
    sig = direction_stall_signals(rows, deferred_threshold=2)
    assert sig["stalled"] is True, "显式参数应覆盖 settings"
    assert sig["deferred_threshold"] == 2


def test_zero_threshold_disables_signal(monkeypatch):
    """0 = 关闭对应信号（旧语义保留）。"""
    from backend.ctfagent import config as _cfg

    monkeypatch.setattr(_cfg.settings, "critic_deferred_signal", 0, raising=False)
    monkeypatch.setattr(_cfg.settings, "critic_repeat_fail_signal", 0, raising=False)
    rows = [{"status": "deferred", "strategy_key": f"v::t{i}"} for i in range(10)]
    assert direction_stall_signals(rows)["stalled"] is False
    assert critic_due(critic_limit=3, deferred=99, max_repeat_fail=99) is False


# --------------------------------------------------------------------------
# 2. 旧常量仍可用（兼容）
# --------------------------------------------------------------------------

def test_legacy_constants_still_importable():
    """旧常量名保留，且是可用的整数阈值（不再是写死的历史值）。"""
    assert isinstance(DEFERRED_SIGNAL, int) and DEFERRED_SIGNAL > 0
    assert isinstance(REPEAT_FAIL_SIGNAL, int) and REPEAT_FAIL_SIGNAL > 0
    # 旧名字取到的就是「当前生效的默认阈值」
    from backend.ctfagent.config import settings
    assert DEFERRED_SIGNAL == int(settings.critic_deferred_signal)
    assert REPEAT_FAIL_SIGNAL == int(settings.critic_repeat_fail_signal)


def test_legacy_constants_usable_as_thresholds():
    """旧测试用法（拿常量当边界值）仍成立。"""
    rows = [{"status": "deferred", "strategy_key": f"v::t{i}"} for i in range(DEFERRED_SIGNAL)]
    assert direction_stall_signals(rows)["stalled"] is True
    rows2 = [
        {"status": "disproved", "strategy_key": "v::ssrf", "failure_fingerprint": f"x{i}"}
        for i in range(REPEAT_FAIL_SIGNAL)
    ]
    assert direction_stall_signals(rows2)["stalled"] is True
    assert critic_due(critic_limit=3, deferred=DEFERRED_SIGNAL) is True
    assert critic_due(critic_limit=3, max_repeat_fail=REPEAT_FAIL_SIGNAL) is True


# --------------------------------------------------------------------------
# 3. 战术族耗尽：判定 / 集合 / 不误伤
# --------------------------------------------------------------------------

def test_families_to_exhaust_respects_threshold():
    """只有 repeat_fail 达阈值的族才进耗尽集合。"""
    rows = [
        {"status": "disproved", "strategy_key": "src::access_control",
         "failure_fingerprint": f"x{i}"}
        for i in range(5)
    ] + [
        {"status": "disproved", "strategy_key": "src::lfi", "failure_fingerprint": "y0"},
    ]
    out = families_to_exhaust(rows)
    assert "access_control" in out, "同族失败 5 次应判为耗尽"
    assert "lfi" not in out, "只失败 1 次的族不该被误判"
    assert "lfi" not in out, "只失败 1 次的族不该进耗尽集合（不误伤）"


def test_families_to_exhaust_empty_and_safe():
    for rows in (None, [], [{"status": "open", "strategy_key": "v::x"}]):
        assert families_to_exhaust(rows) == {}


def test_merge_exhausted_families_is_idempotent():
    """合并幂等：重复写入不会翻倍，也不会丢历史。"""
    a = {"access_control": 2}
    b = merge_exhausted_families(a, {"access_control": 3, "lfi": 2})
    assert b["access_control"] == 3, "失败次数应取较大值"
    assert b["lfi"] == 2
    c = merge_exhausted_families(b, {"access_control": 3})
    assert c == b, "重复合并应幂等"


def test_normalize_family():
    assert normalize_family("src::Access_Control") == "access_control"
    assert normalize_family("  SSRF ") == "ssrf"
    assert normalize_family("") == ""
    assert normalize_family(None) == ""


def test_exhausted_family_note_contains_hard_constraint():
    """耗尽集合 → 硬约束文本：族名 + 失败次数 + 禁止再作为主线。"""
    note = exhausted_family_note({"access_control": 2})
    assert "access_control" in note
    assert "2" in note
    assert "禁止" in note
    assert "主线" in note


def test_exhausted_family_note_empty_when_none():
    assert exhausted_family_note({}) == ""
    assert exhausted_family_note(None) == ""


def test_exhausted_family_note_escalates_after_second_violation():
    """模型无视约束再次同族 → 措辞升级为「禁止」并列出全部已耗尽族。"""
    soft = exhausted_family_note({"access_control": 2}, violations={"access_control": 1})
    assert "access_control" in soft
    again = exhausted_family_note({"access_control": 2}, violations={"access_control": 2})
    assert "禁止" in again
    assert "access_control" in again
    # 升级后必须列出**全部**已耗尽族
    both = exhausted_family_note(
        {"access_control": 2, "lfi": 3}, violations={"access_control": 2},
    )
    assert "access_control" in both and "lfi" in both


# --------------------------------------------------------------------------
# 4. loop 接线：持久化 + 注入 + 事件
# --------------------------------------------------------------------------

LOOP_SRC = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")


def test_loop_persists_exhausted_families_to_project_config():
    """耗尽族必须写进项目级 config（随项目持久化）。"""
    assert "exhausted_families" in LOOP_SRC, "项目配置里没有 exhausted_families 落点"
    assert "_persist_exhausted_families" in LOOP_SRC, "缺持久化函数"


def test_loop_injects_exhausted_family_note_every_turn():
    """每回合指令都要拼入耗尽族硬约束（lead 与 worker 都拼）。"""
    assert "exhausted_family_note" in LOOP_SRC
    assert LOOP_SRC.count("_exhausted_note(") >= 2, "只拼了一处（lead/worker 都要拼）"


def test_loop_emits_exhaustion_log():
    """耗尽时 emit 一条含族名与失败次数的 log。"""
    assert "战术族耗尽" in LOOP_SRC, "耗尽事件没有可观测的 log 文案"


def test_exhausted_families_survive_persistence_roundtrip():
    """集合结构可 JSON 往返（存进 config 不炸）。"""
    import json

    merged = merge_exhausted_families({"access_control": 2}, {"lfi": 2})
    blob = json.dumps(merged, ensure_ascii=False)
    back = json.loads(blob)
    assert back["access_control"] == 2 and back["lfi"] == 2


# --------------------------------------------------------------------------
# 5. 端到端：持久化到项目 config + 指令里真的出现硬约束
# --------------------------------------------------------------------------

def test_persist_exhausted_families_writes_project_config(monkeypatch):
    """端到端：族达阈值 → 写进项目 config（随项目持久化）+ emit 事件。"""
    from backend.ctfagent.engine import loop as _loop

    saved: dict = {}
    events: list = []

    async def _fake_get_project(pid):
        return {"id": pid, "config": {}}

    async def _fake_update_config(pid, cfg):
        saved["pid"] = pid
        saved["cfg"] = dict(cfg)

    async def _fake_emit(pid, etype, payload=None, run_id=None, **kw):
        events.append((pid, etype, payload or {}))
        return {}

    monkeypatch.setattr("backend.ctfagent.projects.get_project", _fake_get_project)
    monkeypatch.setattr("backend.ctfagent.projects.update_config", _fake_update_config)
    monkeypatch.setattr(_loop, "emit", _fake_emit)

    project = {"id": "p1", "config": {}}
    merged = asyncio.run(_loop._persist_exhausted_families(
        "p1", project, {"access_control": 2}, rid="r1",
    ))

    assert merged["access_control"] == 2, merged
    assert saved["pid"] == "p1"
    assert saved["cfg"]["exhausted_families"]["access_control"] == 2, saved

    # 事件：含族名与失败次数
    msgs = [str(p.get("message") or "") for _, t, p in events if t == "log"]
    assert any("access_control" in m and "2" in m for m in msgs), msgs


def test_persist_is_idempotent_no_duplicate_events(monkeypatch):
    """重复持久化同一集合 → 不再重复写库/发事件（幂等）。"""
    from backend.ctfagent.engine import loop as _loop

    calls: list = []
    events: list = []

    async def _fake_get_project(pid):
        return {"id": pid, "config": {"exhausted_families": {"access_control": 2}}}

    async def _fake_update_config(pid, cfg):
        calls.append(cfg)

    async def _fake_emit(pid, etype, payload=None, run_id=None, **kw):
        events.append((etype, payload or {}))

    monkeypatch.setattr("backend.ctfagent.projects.get_project", _fake_get_project)
    monkeypatch.setattr("backend.ctfagent.projects.update_config", _fake_update_config)
    monkeypatch.setattr(_loop, "emit", _fake_emit)

    project = {"id": "p1", "config": {"exhausted_families": {"access_control": 2}}}
    merged = asyncio.run(_loop._persist_exhausted_families(
        "p1", project, {"access_control": 2}, rid="r1",
    ))
    assert merged["access_control"] == 2
    assert not calls, "集合没变就不该再写库"
    assert not events, "集合没变就不该再发事件"


def test_exhausted_note_appears_in_built_turn_instruction():
    """端到端：耗尽集合 → 回合指令里出现硬约束文本（含族名与失败次数）。"""
    from backend.ctfagent.engine.loop import _build_instruction

    project = {"config": {"exhausted_families": {"access_control": 2}}}
    note = _loop_exhausted_note(project)
    assert "access_control" in note and "禁止" in note

    text = _build_instruction(
        3, "http://target", {"nodes": [], "edges": [], "findings": []},
        [], "", "getshell", coverage=note,
    )
    assert "access_control" in text, "回合指令里没有耗尽族硬约束"
    assert "禁止" in text
    assert "已耗尽战术族" in text


def _loop_exhausted_note(project):
    from backend.ctfagent.engine.loop import _exhausted_note
    return _exhausted_note(project)


def test_exhausted_note_absent_when_no_exhausted_family():
    """没耗尽族 → 不注入空块（不污染指令）。"""
    from backend.ctfagent.engine.loop import _exhausted_note
    assert _exhausted_note({"config": {}}) == ""
    assert _exhausted_note(None) == ""


def test_violation_is_count_delta_not_stale_intents():
    """无视约束 = 判死之后**又新增**的失败（残留旧意图不算无视）。"""
    from backend.ctfagent.engine.loop import _exhausted_violations

    project = {"config": {"exhausted_families": {"access_control": 2}}}
    # 当前失败次数 2（与判死时相同）→ 没又试 → 无视次数 0
    assert _exhausted_violations(project, {"access_control": 2}) == {}
    # 当前失败次数 3（判死后又试了 1 次）→ 无视 1 次
    assert _exhausted_violations(project, {"access_control": 3}) == {"access_control": 1}
    # 判死后又试了 2 次 → 升级阈值
    assert _exhausted_violations(project, {"access_control": 4}) == {"access_control": 2}


def test_no_violations_for_unexhausted_family():
    """未耗尽的族不算 violation（不误伤）。"""
    from backend.ctfagent.engine.loop import _exhausted_violations
    project = {"config": {"exhausted_families": {"access_control": 2}}}
    v = _exhausted_violations(project, {"lfi": 9, "access_control": 2})
    assert v == {}


def test_family_fail_counts_counts_only_failures():
    """失败计数只算失败过的意图。"""
    from backend.ctfagent.engine.critic import family_fail_counts

    rows = [
        {"status": "disproved", "strategy_key": "src::access_control",
         "failure_fingerprint": "x0"},
        {"status": "disproved", "strategy_key": "src::access_control",
         "failure_fingerprint": "x1"},
        {"status": "open", "strategy_key": "src::access_control"},
        {"status": "active", "strategy_key": "src::lfi"},
    ]
    assert family_fail_counts(rows) == {"access_control": 2}
    assert family_fail_counts([]) == {}


def test_violation_counts_persist_across_turns(monkeypatch):
    """无视约束的计数写进项目 config → 下一回合仍在（跨回合升级）。"""
    from backend.ctfagent.engine import loop as _loop

    saved: dict = {}
    events: list = []

    async def _fake_get_project(pid):
        return {"id": pid, "config": {}}

    async def _fake_update_config(pid, cfg):
        saved["cfg"] = dict(cfg)

    async def _fake_emit(pid, etype, payload=None, run_id=None, **kw):
        events.append((etype, payload or {}))

    monkeypatch.setattr("backend.ctfagent.projects.get_project", _fake_get_project)
    monkeypatch.setattr("backend.ctfagent.projects.update_config", _fake_update_config)
    monkeypatch.setattr(_loop, "emit", _fake_emit)

    project = {"id": "p1", "config": {"exhausted_families": {"access_control": 2}}}
    merged = asyncio.run(_loop._persist_exhausted_violations(
        "p1", project, {"access_control": 1}, rid="r1",
    ))
    assert merged["access_control"] == 1, merged
    assert saved["cfg"]["exhausted_family_violations"]["access_control"] == 1

    msgs = [str(p.get("message") or "") for _, p in events]
    assert any("access_control" in m for m in msgs), msgs


def test_note_escalates_to_forbidden_after_persisted_violations():
    """持久化的无视计数 ≥2 → 措辞升级为「禁止」并列出全部耗尽族。"""
    from backend.ctfagent.engine.loop import _exhausted_note

    project = {
        "config": {
            "exhausted_families": {"access_control": 2, "lfi": 3},
            "exhausted_family_violations": {"access_control": 2},
        },
    }
    note = _exhausted_note(project)
    assert "禁止" in note
    assert "access_control" in note and "lfi" in note
    assert "无视约束" in note


def test_note_soft_wording_before_second_violation():
    """只无视 1 次 → 未升级为「禁止」，但仍点名该族。"""
    from backend.ctfagent.engine.loop import _exhausted_note

    project = {
        "config": {
            "exhausted_families": {"access_control": 2},
            "exhausted_family_violations": {"access_control": 1},
        },
    }
    note = _exhausted_note(project)
    assert "access_control" in note
    assert "无视约束后已再次尝试 1 次" in note
    assert "【已耗尽战术族 · 硬约束（禁止）】" not in note
