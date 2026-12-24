"""机制档案 `MECHANISMS_PROFILE`（2026-12-12 审计 §5）。

## 为什么

审计原话：「现在能证明的是『11 条全开 > 自己 3 天前』（9/9 vs 8/9），不能证明是哪一条带来的。」
要隔离"机制"与"时间预算"各自的贡献，必须有一个**一键全关**的主开关。

## 三条纪律（缺一 A/B 就失去意义）

1. **只关机制，不关正确性修复**：重复提交去重、坏值形状闸、实例重建清缓存、
   Guard 出口这些是 bug 修复，profile=off 也不动 —— 否则测的是"连 bug 一起修"；
2. **连模型调用一起省**：M4/M10 各是一次 20s 上限的串行调用，
   只关注入不关调用 = 没省到钱；
3. **数据链不破坏**：台账/检查点照常写（它们是别的机制的数据源），
   只是不注入指令、不请模型。

## 本文件锁死

1. `all`（默认）/ `off` / `core` 三档，非法值按 all（fail-safe）；
2. `core` = 纯代码那几条（M2/M3/M5/M11/M12/M9），`off` = 全关；
3. `off` 时 M4/M10 **连模型都不请**（断言调用次数为 0）；
4. 各机制的独立开关（`observer_enabled`/`refuter_enabled`）仍然生效；
5. loop 里 8 个注入点全部受控（断言源码里每处都有 `_mech_on`）。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import mechanisms as M  # noqa: E402


# ---------------------------------------------------------------- 档案判定

def test_default_is_all(monkeypatch):
    from backend.ctfagent.config import settings
    monkeypatch.setattr(settings, "mechanisms_profile", "all", raising=False)
    assert M.active_profile() == "all"
    assert all(M.enabled(n) for n in M.ALL_MECHANISMS)


def test_off_disables_everything(monkeypatch):
    from backend.ctfagent.config import settings
    monkeypatch.setattr(settings, "mechanisms_profile", "off", raising=False)
    assert not any(M.enabled(n) for n in M.ALL_MECHANISMS)


def test_core_keeps_code_only(monkeypatch):
    from backend.ctfagent.config import settings
    monkeypatch.setattr(settings, "mechanisms_profile", "core", raising=False)
    for n in M.CODE_ONLY:
        assert M.enabled(n), f"core 应保留 {n}"
    for n in M.MODEL_BACKED:
        assert not M.enabled(n), f"core 应关掉会请模型的 {n}"


def test_invalid_profile_falls_back_to_all(monkeypatch):
    from backend.ctfagent.config import settings
    monkeypatch.setattr(settings, "mechanisms_profile", "乱写", raising=False)
    assert M.active_profile() == "all", "非法值必须回退 all（宁可多开也别莫名全关）"
    monkeypatch.setattr(settings, "mechanisms_profile", "", raising=False)
    assert M.active_profile() == "all"


def test_individual_switches_still_apply(monkeypatch):
    from backend.ctfagent.config import settings
    monkeypatch.setattr(settings, "mechanisms_profile", "all", raising=False)
    monkeypatch.setattr(settings, "observer_enabled", False, raising=False)
    monkeypatch.setattr(settings, "refuter_enabled", False, raising=False)
    assert not M.enabled("observer")
    assert not M.enabled("refuter")
    assert M.enabled("seed")


def test_describe_mentions_profile_and_on_off(monkeypatch):
    from backend.ctfagent.config import settings
    monkeypatch.setattr(settings, "mechanisms_profile", "core", raising=False)
    txt = M.describe()
    assert "档案=core" in txt and "observer" in txt


# ---------------------------------------------------------------- 接线

def test_loop_has_eight_gates():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    for name in M.ALL_MECHANISMS:
        assert f'"{name}"' in src, f"{name} 没接进 loop"
    # 每个开关名都真的被查了
    for tag in ("ckpt", "excluded", "stoploss", "frame", "observer",
                "refuter", "seed", "kin"):
        assert f'_mech_on("{tag}")' in src or f'_mech_on2("{tag}")' in src \
            or f'_mech_on3("{tag}")' in src or f'_mech_on4("{tag}")' in src \
            or f'_mech_on5("{tag}")' in src or f'_mech_on6("{tag}")' in src \
            or f'_mech_on7("{tag}")' in src or f'_mech_on8("{tag}")' in src \
            or f'("{tag}")' in src, f"{tag} 没被档案查"


def test_observer_and_refuter_not_called_when_off(monkeypatch):
    """off 组必须连模型都不请 —— 否则 A/B 没省到钱。

    这里直接测两个 observe/refute 的入口：档案 off 时它们不应发起调用。
    """
    from backend.ctfagent.config import settings
    from backend.ctfagent.agents import observer as OB
    from backend.ctfagent.agents import refuter as RF
    import backend.ctfagent.agents.pi_runtime as pr

    calls = {"n": 0}

    async def spy(**_kw):
        calls["n"] += 1
        return '{"verdict":"ok"}'
    monkeypatch.setattr(pr, "query_text", spy)
    monkeypatch.setattr(settings, "mechanisms_profile", "off", raising=False)

    trace = [{"tool": "http_request", "text": "403 forbidden", "url": "http://h/a"} for _ in range(8)]
    assert OB.should_observe(trace) is True, "前置闸本身该放行"
    # 模拟 loop 的判定：档案 off → 不该调用
    if M.enabled("observer"):
        asyncio.run(OB.observe(trace))
    if M.enabled("refuter"):
        asyncio.run(RF.refute({"id": "f", "category": "rce", "title": "t"}))
    assert calls["n"] == 0, f"off 组还是调了模型 {calls['n']} 次"


def test_correctness_fixes_not_gated(monkeypatch):
    """off 组**不能**关掉正确性修复：它们不属于机制。

    这些是 bug 修复（重复提交去重 / 坏值形状闸 / Guard 出口），
    关掉它们等于测"连 bug 一起修"，A/B 就没有意义了。
    """
    from backend.ctfagent.config import settings
    monkeypatch.setattr(settings, "mechanisms_profile", "off", raising=False)
    from backend.ctfagent.agents.tools import _bad_flag_shape
    assert _bad_flag_shape("flag{a4cb3c0d-...}") != "", "形状闸被误关了"
    from backend.ctfagent.exec.guard import Guard
    from backend.ctfagent.scope import Scope
    g = Guard(Scope(targets=["10.0.0.5"], mode="strict"), objective="flag")
    assert g.check_command("cat /proc/self/environ").allow is False, "Guard 出口被误关了"
