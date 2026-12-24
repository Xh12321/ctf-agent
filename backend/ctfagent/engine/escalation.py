"""stall 触发的模型升级（2026-11-18 新增，P24）。

## 动机（对标 planner-directed multi-agent 的消融）

那篇论文的受控消融给出四个数字：

| 条件 | genuine solves / 80 |
|---|---|
| M0 单体，无升级 | 3.5 |
| M1 单体，**开升级** | **20.5** |
| P0 规划者，无升级 | 3.5 |
| P1 规划者，开升级 | 14.5 |

**架构本身只值 3.5，升级机制值 17。** 另有统计：91.9% 的专家回合会
触发升级，升级回合平均多发 14.93 次大模型调用。

本仓此前**只在模型报错时切模型链**（`model_chain.advance_model_chain`，
由 `looks_like_model_failure` 触发）。那覆盖的是"模型挂了"，不覆盖
"模型活着但解不动" —— 后者才是 CTF 场景的主要失败模式
（P8 战役数据：最贵的一题空烧 72 min 全在同一个假设上空转）。

## 本模块做什么

在**判定卡住**的当口，不要直接暂停整个 run，而是：
1. 看 `model_chain` 还有没有下一档；
2. 有 → 切到下一档模型 + **重开会话**（让新模型从当前攻击图接手，
   而不是带着旧模型的历史包袱），重置空转计数，给新模型一个公平窗口；
3. 没有（已在最后一档 / 没配链）→ 交回原判定（暂停 run）。

## 边界（刻意不做的事）

- **不重置 `model_chain_index`**：否则"卡住→升级→还卡→降级→再升级"会来回跳，
  浪费预算且模型上下文反复重置。升级只进不退。
- **不跳过用户配置**：未配置时只有项目或控制台 provider 是 DeepSeek 才使用
  默认链；显式空链仍表示关闭升级；当前 provider 不是 deepseek 时不会把
  deepseek-reasoner 跨厂拼上去。
- **不重启容器**：环境还在，换模型继续打；重启是 rebind 的职责。
- **不覆盖御主的判断**：本模块只换执行模型，不改战术偏好与意图状态。
- **可关闭**：设置项 `escalation_on_stall`（默认开），关掉即完全回到旧行为。
"""
from __future__ import annotations

from ..config import DEFAULT_MODEL_CHAIN, DEFAULT_MODEL_PROVIDER
from ..db import db, now
from ..projects import get_project, update_config

# 升级理由（写进事件日志，便于复盘"这次升级有没有用"）
REASON_STALL = "stall"
REASON_GRAPH_IDLE = "graph_idle"
REASON_EMPTY_STREAK = "empty_streak"


def escalation_enabled(cfg: dict | None) -> bool:
    """是否启用 stall 升级（默认开；显式 false 才关）。"""
    try:
        v = (cfg or {}).get("escalation_on_stall", True)
    except Exception:
        return True
    if isinstance(v, str):
        return str(v).strip().lower() not in ("0", "false", "off", "no", "disabled")
    return bool(v)


def _configured_provider(config: dict) -> str:
    """项目当前/链上 provider。优先 model_chain_provider，其次 model_provider。"""
    return str(
        config.get("model_chain_provider") or config.get("model_provider") or ""
    ).strip()


def _console_default_provider() -> str:
    """控制台 pi-models.json 的 defaultProvider；读不到返回空串。

    延迟导入 ``agents.pi_runtime``：``engine`` 与 ``agents`` 互相引用
    （pi_runtime 依赖 engine.turn_close，loop 又依赖本模块），模块级导入容易
    形成 import 环。这个读取只在真正需要判定默认链时发生。
    """
    try:
        from ..agents.pi_runtime import console_default_provider
    except Exception:
        return ""
    try:
        return str(console_default_provider() or "").strip()
    except Exception:
        return ""


def _console_provider_allows_default() -> bool:
    """控制台没有声明 provider（未知）或声明为 deepseek 时才允许默认链。"""
    provider = _console_default_provider()
    return not provider or provider.lower() == DEFAULT_MODEL_PROVIDER


def _default_chain_allowed(config: dict) -> bool:
    """未显式配链时，只有当前 provider 是 deepseek 才能用默认 DeepSeek 链。

    项目没显式 provider 时，控制台 pi-models.json 的 defaultProvider 就是实际
    路由；控制台选了 openai/anthropic 却回落到 deepseek-reasoner 会跨厂拼接，
    模型名必然不可用。控制台文件缺失时沿用旧默认（未知不改变行为）。
    """
    provider = _configured_provider(config)
    if provider:
        return provider.lower() == DEFAULT_MODEL_PROVIDER
    return _console_provider_allows_default()


def chain_models(cfg: dict | None) -> list[str]:
    """取模型链（去空去重保序）。

    - 显式 model_chain（含空列表）优先：空列表仍表示用户关闭链升级；
    - 未配置时只有当前 provider 是 deepseek 才回落到默认链；
    - 当前 provider 是其它厂商时不返回默认链，避免跨厂拼接。
    """
    config = cfg or {}
    if "model_chain" in config:
        raw = config.get("model_chain")
    elif _default_chain_allowed(config):
        raw = DEFAULT_MODEL_CHAIN
    else:
        raw = []
    out: list[str] = []
    for x in raw or []:
        s = str(x or "").strip()
        if s and s not in out:
            out.append(s)
    return out


def chain_provider(cfg: dict | None) -> str:
    """返回模型链 provider；显式声明的 provider 始终尊重。"""
    config = cfg or {}
    explicit = _configured_provider(config)
    if explicit:
        return explicit
    if chain_models(config) == list(DEFAULT_MODEL_CHAIN):
        return DEFAULT_MODEL_PROVIDER
    return ""


def current_chain_index(cfg: dict | None) -> int:
    try:
        return max(0, int((cfg or {}).get("model_chain_index") or 0))
    except (TypeError, ValueError):
        return 0


def next_escalation_route(cfg: dict | None) -> tuple[str, str] | None:
    """返回下一档 (provider, model)，默认链绝不产生空 provider 或跨厂商拼接。"""
    chain = chain_models(cfg)
    if len(chain) < 2:
        return None
    idx = current_chain_index(cfg)
    if idx + 1 >= len(chain):
        return None
    model = str(chain[idx + 1] or "").strip()
    if not model:
        return None
    return chain_provider(cfg), model


def next_escalation_model(cfg: dict | None) -> str | None:
    """返回下一个该用的模型；没有下一档返回 None（只进不退）。"""
    route = next_escalation_route(cfg)
    return route[1] if route else None


async def escalate_model(
    project_id: str,
    *,
    reason: str = REASON_STALL,
    detail: str = "",
) -> str | None:
    """把项目切到模型链的下一档。成功返回新模型名，失败返回 None。

    只改项目 config 的 model / model_provider / model_chain_index（以及首次默认链
    持久化）；**已写进图里的意图保持原状态**（与 `advance_model_chain` 同样的纪律）。
    """
    try:
        proj = await get_project(project_id)
    except Exception:
        return None
    if not proj:
        return None
    cfg = dict(proj.get("config") or {})
    if not escalation_enabled(cfg):
        return None
    nxt = next_escalation_model(cfg)
    if not nxt:
        return None
    idx = current_chain_index(cfg)
    chain = chain_models(cfg)
    provider = chain_provider(cfg)
    cfg["model_chain_index"] = idx + 1
    cfg["model"] = nxt
    if "model_chain" not in cfg:
        cfg["model_chain"] = list(chain)
    if provider:
        # ProjectAgent 路由读取同一字段，provider/model 原子切换。
        cfg["model_provider"] = provider
    try:
        await update_config(project_id, cfg)
    except Exception:
        return None
    try:
        await db.execute(
            "UPDATE projects SET updated_at=? WHERE id=?",
            (now(), project_id),
        )
    except Exception:
        pass
    # 审计：升级必须可追溯，否则事后无法判断"升级到底有没有用"
    try:
        from ..events import emit
        await emit(
            project_id,
            "log",
            {
                "level": "info",
                "message": (
                    f"stall 升级：模型 {chain[idx]} → {nxt}"
                    f"（第 {idx + 2}/{len(chain)} 档）"
                    + (f"；原因 {reason}" if reason else "")
                    + (f"；{detail}" if detail else "")
                    + "。已写进图的意图保持原状态，新模型从当前攻击图接手。"
                ),
                "escalation": {
                    "from": chain[idx] if idx < len(chain) else "",
                    "to": nxt,
                    "provider": provider,
                    "index": idx + 1,
                    "chain_len": len(chain),
                    "reason": str(reason or ""),
                    "detail": str(detail or "")[:300],
                },
            },
        )
    except Exception:
        pass
    return nxt
