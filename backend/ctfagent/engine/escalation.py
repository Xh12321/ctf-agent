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
- **不跳过用户配置**：没配 `model_chain` 就没有升级，直接沿用原行为。
- **不重启容器**：环境还在，换模型继续打；重启是 rebind 的职责。
- **不覆盖御主的判断**：本模块只换执行模型，不改战术偏好与意图状态。
- **可关闭**：设置项 `escalation_on_stall`（默认开），关掉即完全回到旧行为。
"""
from __future__ import annotations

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


def chain_models(cfg: dict | None) -> list[str]:
    """取模型链（去空去重保序）。"""
    raw = (cfg or {}).get("model_chain") or []
    out: list[str] = []
    for x in raw:
        s = str(x or "").strip()
        if s and s not in out:
            out.append(s)
    return out


def current_chain_index(cfg: dict | None) -> int:
    try:
        return max(0, int((cfg or {}).get("model_chain_index") or 0))
    except (TypeError, ValueError):
        return 0


def next_escalation_model(cfg: dict | None) -> str | None:
    """返回下一个该用的模型；没有下一档返回 None。

    注意：**不回退**。已经在最后一档 → None（交回原判定）。
    """
    chain = chain_models(cfg)
    if len(chain) < 2:
        return None
    idx = current_chain_index(cfg)
    if idx + 1 >= len(chain):
        return None
    return chain[idx + 1]


async def escalate_model(
    project_id: str,
    *,
    reason: str = REASON_STALL,
    detail: str = "",
) -> str | None:
    """把项目切到模型链的下一档。成功返回新模型名，失败返回 None。

    只改项目 config 的 model / model_chain_index；**已写进图里的意图保持原状态**
    （与 `advance_model_chain` 同样的纪律）。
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
    cfg["model_chain_index"] = idx + 1
    cfg["model"] = nxt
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
