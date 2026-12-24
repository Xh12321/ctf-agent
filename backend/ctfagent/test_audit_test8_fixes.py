"""test8 审计的 6 条修复（2026-12-15）。

对应 `AUDIT-VERIFY-2026-12-15.md`：

| # | 报告条目 | 修法 |
|---|---|---|
| P0 | `_obs_gate` 未绑定 → 观察者静默消失 | 抽纯函数 `_observer_gate` / `_refuter_enabled` |
| §9.3-① | 停损对 `timeout after Ns` 全程失明 | infra 判定顺序反过来：先分类再判 infra |
| §9.3-② | 台账 tactic 取 `open_intents[0]`（与本次失败无关） | 取最近真正失败过的意图 |
| §9.3-③ | `thinking_grace_sec=900 > 回合闸 420` | 夹到回合闸以内 |
| §9.3-⑥ | 观察者+反驳者串行 await（最坏 40s） | 起协程 + `asyncio.gather` |
| §5.1 | 资源冻结题无限复活 | 复活上限 + 冷却期 + 不清失败计数 |
| §5.2 | `pwnkit info` 无非 pwntools 兜底 | readelf/objdump 兜底 |

P0 另有 `test_observer_gate_behavior.py`（行为级断言）。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import stoploss as S  # noqa: E402
from backend.ctfagent.config import settings  # noqa: E402


# ---------------------------------------------------------------- §9.3-① infra 顺序

def _rows(text: str, n: int = 6, tool: str = "run_cmd"):
    return [{"type": "tool_result", "payload": {"tool": tool, "command": "curl http://h/",
                                                "stdout_preview": text}} for _ in range(n)]


def test_timeout_after_ns_is_counted_as_failure():
    """`timeout after 90s` 必须能产生失败类型（M5 对这类墙原本全程失明）。"""
    sig = S.collect_signals(_rows("timeout after 90s"))
    assert sig["kinds"].get("timeout") == 6, sig
    assert sig["infra"] == 0
    assert S.stop_note(sig) != ""


def test_unclassifiable_502_stays_infra():
    """认不出类型的 502 仍算环境抖动（别写成"手法无效"）。"""
    sig = S.collect_signals(_rows("502 Bad Gateway"))
    assert sig["infra"] == 6
    assert sig["kinds"] == {}
    assert S.stop_note(sig) == ""


def test_connection_refused_is_environment_noise():
    """D-3（2026-12-16 审计修正）：`connection refused` 是靶机/容器没起好，
    属于环境抖动，不该进 by_kind（不参与 tactic exhausted）。

    2026-12-15 的顺序修复把它当成了战术失败——那是误报方向。
    """
    sig = S.collect_signals(_rows("connection refused"))
    assert sig["kinds"] == {}, sig
    assert sig["infra"] == 6
    assert S.stop_note(sig) == ""


def test_denied_and_notfound_unaffected():
    assert S.collect_signals(_rows("HTTP/1.1 403 Forbidden"))["kinds"].get("denied") == 6
    assert S.collect_signals(_rows("HTTP/1.1 404 Not Found"))["kinds"].get("notfound") == 6


# ---------------------------------------------------------------- §9.3-③ thinking grace

def test_thinking_grace_not_larger_than_turn_cap(monkeypatch):
    """保护期不该长于它要保护的那个回合（900 > 420 ＝ 够不着的保护）。"""
    from backend.ctfagent.agents import session as SS
    monkeypatch.delenv("CTF_AGENT_THINKING_GRACE_SEC", raising=False)
    monkeypatch.setattr(settings, "thinking_grace_sec", 900.0, raising=False)
    monkeypatch.setattr(settings, "turn_must_close_sec", 420, raising=False)
    assert SS._thinking_grace_sec() <= 420


def test_thinking_grace_env_override_still_works(monkeypatch):
    from backend.ctfagent.agents import session as SS
    monkeypatch.setenv("CTF_AGENT_THINKING_GRACE_SEC", "120")
    assert SS._thinking_grace_sec() == 120.0


def test_thinking_grace_zero_means_no_protection(monkeypatch):
    from backend.ctfagent.agents import session as SS
    monkeypatch.setenv("CTF_AGENT_THINKING_GRACE_SEC", "0")
    assert SS._thinking_grace_sec() == 0.0


# ---------------------------------------------------------------- §9.3-⑥ 并行

def test_observer_and_refuter_use_gather():
    """两个模型调用必须并行（串行最坏 40s = 回合的 9.5%）。"""
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "asyncio.gather(" in src, "没用 gather"
    assert "asyncio.ensure_future(_obs(" in src, "观察者没起协程"
    assert "asyncio.ensure_future(" in src and "_rf_call(" in src, "反驳者没起协程"
    # 不许再有直接 await 模型调用
    assert "await _obs(" not in src, "观察者仍在串行 await"
    assert "await _rf_call(" not in src, "反驳者仍在串行 await"


def test_gather_returns_both_results():
    """并行语义验证：两个耗时协程总耗时 ≈ max 而非 sum。"""
    import time

    async def slow(tag, delay):
        await asyncio.sleep(delay)
        return tag

    async def run():
        t0 = time.monotonic()
        done = await asyncio.gather(slow("a", 0.2), slow("b", 0.2),
                                    return_exceptions=True)
        return time.monotonic() - t0, done

    elapsed, done = asyncio.run(run())
    assert done == ["a", "b"], done
    assert elapsed < 0.35, f"并行没生效（耗时 {elapsed:.2f}s）"


def test_gather_handles_exception():
    async def boom():
        raise RuntimeError("x")

    async def ok():
        return "fine"

    async def run():
        return await asyncio.gather(boom(), ok(), return_exceptions=True)

    done = asyncio.run(run())
    assert isinstance(done[0], BaseException)
    assert done[1] == "fine"


# ---------------------------------------------------------------- §5.1 无限复活

def test_resource_revival_has_limit_and_cooldown():
    assert int(settings.benchmark_resource_revival_limit) >= 1
    assert int(settings.benchmark_resource_revival_cooldown_sec) >= 0
    src = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    assert "resource_revivals" in src, "没记复活次数"
    assert "benchmark_resource_revival_limit" in src
    assert "benchmark_resource_revival_cooldown_sec" in src
    # 关键：复活时**不能**清零 resource_failures（否则计数器被重置 → 无限循环）
    i = src.index("async def sweep_resource_blocked")
    seg = src[i:i + 3000]
    assert 'cfg["resource_failures"] = 0' not in seg, "复活时清了失败计数 → 无限复活"


# ---------------------------------------------------------------- §5.2 pwnkit 兜底

def test_pwnkit_has_readelf_fallback():
    src = (REPO / "tools/pwnkit.py").read_text(encoding="utf-8")
    assert "_run_readelf_fallback" in src, "info 没有非 pwntools 兜底"
    assert "readelf" in src


def test_pwnkit_fallback_returns_protection_bits():
    import importlib.util
    spec = importlib.util.spec_from_file_location("pk", REPO / "tools/pwnkit.py")
    pk = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pk)
    out = pk._run_readelf_fallback("/bin/ls")
    assert out, "兜底没输出"
    for key in ("PIE", "NX", "Canary", "RELRO"):
        assert key in out, f"兜底缺 {key}"
