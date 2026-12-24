"""观察者闸门的行为测试（2026-12-15 P0 修复）。

## 这条 P0 的形态

test8 审计发现：`_obs_gate` **只在"档案关闭"分支里赋值**，
默认档案 `all` 走到读取时它是未绑定的局部变量 → `NameError`
→ 被外层 `except Exception: _observer_text = ""` 吞掉
→ **观察者静默消失**（功能打开反而崩，关闭时才正常）。

而当时的测试抓不到它，因为两条断言都是"代码里有这行"而不是"跑起来是这个行为"：

```python
if M.enabled("observer"):            # ← 测试自己在模拟 loop 的 if
    asyncio.run(OB.observe(trace))
assert calls["n"] == 0
assert '_mech_on5("observer")' in src  # ← 只 grep 字符串存在
```

## 本文件的纪律

1. **断言行为，不断言源码文本** —— 直接调用抽出来的纯函数；
2. 三种档案 × 两种门槛，各测一遍；
3. **回归锁**：默认档案 `all` + 门槛满足 → 必须 True（这条就是 P0 本身）；
4. 额外锁 `refuter` 侧同样不能有"只在关闭分支赋值"的形态。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.config import settings  # noqa: E402
from backend.ctfagent.engine.loop import _observer_gate  # noqa: E402

HOT_TRACE = [{"tool": "http_request", "text": "HTTP/1.1 403 Forbidden",
              "url": "http://10.0.0.5/a"} for _ in range(8)]
COLD_TRACE = [{"tool": "http_request", "text": "200 OK page",
               "url": f"http://10.0.0.5/p{i}"} for i in range(8)]


# ---------------------------------------------------------------- 行为

def test_default_profile_all_hot_trace_is_true(monkeypatch):
    """P0 本体：默认档案 all + 门槛满足 → 必须 True。

    修之前这一条会抛 NameError（被外层吞掉 → 观察者静默消失）。
    """
    monkeypatch.setattr(settings, "mechanisms_profile", "all", raising=False)
    assert _observer_gate(HOT_TRACE) is True


def test_core_profile_blocks_observer(monkeypatch):
    monkeypatch.setattr(settings, "mechanisms_profile", "core", raising=False)
    assert _observer_gate(HOT_TRACE) is False


def test_off_profile_blocks_observer(monkeypatch):
    monkeypatch.setattr(settings, "mechanisms_profile", "off", raising=False)
    assert _observer_gate(HOT_TRACE) is False


def test_all_profile_cold_trace_is_false(monkeypatch):
    """门槛不满足时即使全开也不请（别白花钱）。"""
    monkeypatch.setattr(settings, "mechanisms_profile", "all", raising=False)
    assert _observer_gate(COLD_TRACE) is False


def test_short_trace_is_false(monkeypatch):
    monkeypatch.setattr(settings, "mechanisms_profile", "all", raising=False)
    assert _observer_gate(HOT_TRACE[:2]) is False


def test_empty_trace_is_false(monkeypatch):
    monkeypatch.setattr(settings, "mechanisms_profile", "all", raising=False)
    assert _observer_gate([]) is False
    assert _observer_gate(None) is False


def test_gate_never_raises(monkeypatch):
    """任何输入都不能抛 —— 抛了就会被外层吞掉变成"静默消失"。"""
    monkeypatch.setattr(settings, "mechanisms_profile", "all", raising=False)
    for bad in (None, [], [{}], [{"tool": None}], "not-a-list", 123):
        assert _observer_gate(bad) in (True, False), bad


def test_individual_observer_switch_still_applies(monkeypatch):
    monkeypatch.setattr(settings, "mechanisms_profile", "all", raising=False)
    monkeypatch.setattr(settings, "observer_enabled", False, raising=False)
    assert _observer_gate(HOT_TRACE) is False


# ---------------------------------------------------------------- 反回归：形态检查

def test_no_unbound_gate_pattern_in_loop():
    """反回归：`_obs_gate` 不许再出现"只在关闭分支赋值"的形态。

    这条不是同义反复——它检查的是**赋值是否覆盖所有路径**，
    而行为断言（上面那几条）只能覆盖我们想得到的输入组合。
    """
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_observer_gate(" in src, "判定应走纯函数"
    # 旧形态：'if not _mech_on5("observer"):\n    _obs_gate = False'
    assert 'if not _mech_on5("observer")' not in src, "旧的未绑定写法还在"
    # 纯函数内部必须先判档案再判门槛，且没有裸赋值后直接读取
    i = src.index("def _observer_gate(")
    seg = src[i:i + 1200]
    assert "if not _mech_on(\"observer\"):" in seg
    assert "return False" in seg


def test_refuter_has_no_same_pattern():
    """反驳者侧同样检查：不允许"只在关闭分支赋值"的形态。"""
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert 'if not _mech_on6("refuter"):' not in src, \
        "反驳者侧出现了同样的未绑定形态"
    # 它现在是「关掉就置 None」，读的地方用 is not None 判
    assert "_rf_claim = None" in src
