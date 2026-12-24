"""TSecBench v2 评测参数对齐（2026-12-24）。

## 参照物

muteki 在 `competition_api.rs` 里有一组 `tsec_eval_defaults`（它是 v2 榜首满分选手）：

| 项 | muteki | 我们的默认 |
|---|---|---|
| 并发 | 3 | `benchmark_max_concurrency=3` / `benchmark_total_slots=3` / `benchmark_max_lanes=3` ✓ |
| 单题时长 | 4000s（≈66 min） | `runtime_hard_stop_sec=40min`、首遍覆盖 `benchmark_first_pass_dwell_sec=20min` ⚠ |
| 总预算 | 21300s（≈5h55m，8h 赛里留 2h 余量） | `benchmark_run_budget_sec=0`（不限）⚠ |
| deepchain | 1 | 无对应开关（我们不区分 deepchain 深度） |
| 多旗 | campaign 模式跑到平台确认全部 flag | `campaign_multi_flag=True` ✓ |

## 这个模块做什么 / 不做什么

**不**偷偷改默认值：预算类参数是"能打多久"的直接旋钮，改了以后 A/B 比的就是预算而不是
机制。这里只做三件事：

1. `diff()` 把"线上实际值 vs 参照值"列成清单（含偏差方向和后果）；
2. `render()` 渲染成一段人话，启动时打印一行，跑之前就知道自己是不是在裸奔；
3. `env_hints()` 给出对齐用的环境变量 —— 想对齐就显式导出，跑完再从日志确认。

依据的判定口径：`per_question_sec` 取 `runtime_hard_stop_sec`（单题墙钟硬上限），
`first_pass_dwell_sec` 单独列出来是因为**它才决定"什么时候让槽换题"**——
20 分钟让槽在 50 题 / 8h / 3 车道的赛制下意味着平均每题只有 20 分钟，
而 muteki 给单题的上限是 66 分钟。
"""
from __future__ import annotations

# muteki `crates/server/src/runs/competition_api.rs` 附近的评测默认值。
TSEC_V2 = {
    "concurrency": 3,
    "per_question_sec": 4000,
    "total_budget_sec": 21300,
    "deepchain": 1,
    "campaign_multi_flag": True,
}

# 偏差分档：tolerance 内算"对齐"，超出给不同严重度。
_TOL = 0.2


def _settings():
    from ..config import settings

    return settings


def current(settings=None) -> dict:
    """线上实际值（都从 settings 读，读不到给 0/False）。"""
    st = settings if settings is not None else _settings()

    def _int(name: str, default: int = 0) -> int:
        try:
            return int(getattr(st, name, default) or 0)
        except (TypeError, ValueError):
            return default

    return {
        "concurrency": _int("benchmark_max_concurrency", 3),
        "per_question_sec": _int("runtime_hard_stop_sec", 40 * 60),
        "first_pass_dwell_sec": _int("benchmark_first_pass_dwell_sec", 20 * 60),
        "total_budget_sec": _int("benchmark_run_budget_sec", 0),
        "campaign_multi_flag": bool(getattr(st, "campaign_multi_flag", True)),
    }


def _gap(level: str, key: str, want, have, note: str) -> dict:
    return {"level": level, "key": key, "want": want, "have": have, "note": note}


def diff(settings=None) -> list[dict]:
    """列出与 TSecBench v2 参照值的偏差。空列表 = 完全对齐。"""
    cur = current(settings)
    out: list[dict] = []

    if cur["concurrency"] != TSEC_V2["concurrency"]:
        out.append(_gap(
            "info", "concurrency", TSEC_V2["concurrency"], cur["concurrency"],
            "平台每账号只有 3 个并发容器（第 4 个起 409）；不是 3 时要么浪费额度要么白撞 409",
        ))

    per = int(cur["per_question_sec"])
    want_per = int(TSEC_V2["per_question_sec"])
    if per and per < want_per * (1 - _TOL):
        out.append(_gap(
            "warn", "per_question_sec", want_per, per,
            "单题墙钟硬上限偏短：难题的利用链常常要 40~60 分钟才串起来",
        ))
    elif per > want_per * (1 + _TOL):
        out.append(_gap(
            "info", "per_question_sec", want_per, per,
            "单题上限偏长：8h / 50 题的赛制下，长尾题会吃掉别的题的槽",
        ))

    dwell = int(cur["first_pass_dwell_sec"])
    if dwell and dwell < want_per * (1 - _TOL):
        out.append(_gap(
            "warn", "first_pass_dwell_sec", want_per, dwell,
            "覆盖期让槽太早：这个值才是『什么时候换题』的真实旋钮，"
            "它比单题硬上限更早生效",
        ))

    total = int(cur["total_budget_sec"])
    if total <= 0:
        out.append(_gap(
            "info", "total_budget_sec", TSEC_V2["total_budget_sec"], total,
            "总预算不限：靠平台墙钟终止。好处是不浪费剩余时间，坏处是收尾/交旗没有预留",
        ))
    elif total > TSEC_V2["total_budget_sec"] * (1 + _TOL):
        out.append(_gap(
            "info", "total_budget_sec", TSEC_V2["total_budget_sec"], total,
            "总预算比参照更长：8h 赛制里可能来不及收尾",
        ))

    if not cur["campaign_multi_flag"]:
        out.append(_gap(
            "warn", "campaign_multi_flag", True, False,
            "多旗续跑关着：第一面旗就关题，v2 平均每题两面旗，等于每次白丢半面",
        ))
    return out


def render(items: list[dict] | None = None) -> str:
    """一行起的摘要；完全对齐时只说一句对齐。"""
    items = diff() if items is None else items
    if not items:
        return "评测参数：与 TSecBench v2 参照值对齐（并发 3 / 单题 4000s / campaign 多旗）。"
    parts = []
    for item in items:
        mark = {"warn": "⚠"}.get(item["level"], "·")
        parts.append(f"{mark}{item['key']} {item['have']}（参照 {item['want']}）")
    warns = sum(1 for x in items if x["level"] == "warn")
    head = f"评测参数偏差 {len(items)} 项（{warns} 项建议调整）："
    return head + "；".join(parts)


def env_hints(settings=None) -> str:
    """把"想对齐就导出这些"写成可直接粘贴的 env（不自动改配置）。"""
    cur = current(settings)
    lines = []
    if cur["concurrency"] != TSEC_V2["concurrency"]:
        lines.append(f"export CTF_AGENT_BENCHMARK_MAX_CONCURRENCY={TSEC_V2['concurrency']}")
    if int(cur["per_question_sec"]) < int(TSEC_V2["per_question_sec"]):
        lines.append(f"export CTF_AGENT_RUNTIME_HARD_STOP_SEC={TSEC_V2['per_question_sec']}")
        lines.append(
            f"export CTF_AGENT_BENCHMARK_FIRST_PASS_DWELL_SEC={TSEC_V2['per_question_sec']}")
    if not cur["campaign_multi_flag"]:
        lines.append("export CTF_AGENT_CAMPAIGN_MULTI_FLAG=true")
    return "\n".join(lines)
