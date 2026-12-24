"""机制档案（2026-12-12 审计 §5）：一个开关关掉全部机制注入。

## 为什么要有

审计原话：「现在能证明的是『11 条全开 > 自己 3 天前』（9/9 vs 8/9），不能证明是哪一条带来的。」
要隔离"机制"与"时间预算"各自的贡献，必须有一个**一键全关**的主开关。

## 三条纪律

1. **只关机制，不关修好的 bug**：重复提交去重、坏值形状闸、实例重建清缓存、
   Guard 出口这些是**正确性修复**，不属于机制，profile=off 也不动它们
   （否则 A/B 测的是"连 bug 一起修"而不是"机制有没有用"）。
2. **profile=off 必须连模型调用一起省**：M4 观察者与 M10 反驳者各是一次 20s 上限的
   串行模型调用。只关注入不关调用 = 没省到钱，A/B 就失去意义。
3. **不破坏数据链**：台账/检查点该写还是写（它们是机制的**数据源**，
   别的机制也要读），只是不再**注入**到指令里、不再**请模型**。

## 档案取值

| 值 | 含义 |
|---|---|
| `all`（默认） | 11 条机制全开（现状） |
| `off` | 全部机制注入与模型调用都关 |
| `core` | 只留"纯代码、零模型调用"的那几条（M2/M3/M5/M11/M12） |

## 名字与代码块的对应

| 名字 | 代码块 | 有模型调用 |
|---|---|---|
| `ckpt` | M2 确定性检查点 | 否 |
| `excluded` | M3 已排除路径 | 否 |
| `stoploss` | M5 停损 | 否 |
| `frame` | M12 本遍反向开局 | 否 |
| `seed` | M11 候选意图 | 否 |
| `kin` | M9 同族派卡 | 否 |
| `observer` | M4 观察者 | **是** |
| `refuter` | M10 反驳者 | **是** |
| `challenger` | 挑战者（Muteki 拆解 L2） | **是** |
"""
from __future__ import annotations

PROFILE_ALL = "all"
PROFILE_OFF = "off"
PROFILE_CORE = "core"
PROFILES = (PROFILE_ALL, PROFILE_OFF, PROFILE_CORE)

# 纯代码块（不请模型）
CODE_ONLY = ("ckpt", "excluded", "stoploss", "frame", "seed", "kin")
# 会请模型的块
MODEL_BACKED = ("observer", "refuter", "challenger")
ALL_MECHANISMS = CODE_ONLY + MODEL_BACKED


def active_profile() -> str:
    """当前档案名；非法值按 all 处理（fail-safe：宁可多开也不要莫名全关）。"""
    try:
        from .config import settings
        raw = str(getattr(settings, "mechanisms_profile", PROFILE_ALL) or PROFILE_ALL).strip().lower()
    except Exception:
        raw = PROFILE_ALL
    return raw if raw in PROFILES else PROFILE_ALL


def enabled(name: str) -> bool:
    """某条机制在当前档案下是否启用（还要叠加各自的独立开关）。"""
    prof = active_profile()
    if prof == PROFILE_OFF:
        return False
    if prof == PROFILE_CORE and name not in CODE_ONLY:
        return False
    if name == "observer":
        try:
            from .config import settings
            if not bool(getattr(settings, "observer_enabled", True)):
                return False
        except Exception:
            pass
    if name == "refuter":
        try:
            from .config import settings
            if not bool(getattr(settings, "refuter_enabled", True)):
                return False
        except Exception:
            pass
    if name == "challenger":
        try:
            from .config import settings
            if not bool(getattr(settings, "challenger_enabled", True)):
                return False
        except Exception:
            pass
    return True


def describe() -> str:
    """一行描述，写进启动日志 —— A/B 时能从库里确认跑的是哪组。"""
    prof = active_profile()
    on = [n for n in ALL_MECHANISMS if enabled(n)]
    off = [n for n in ALL_MECHANISMS if n not in on]
    return f"档案={prof} 开启={','.join(on) or '(无)'} 关闭={','.join(off) or '(无)'}"
