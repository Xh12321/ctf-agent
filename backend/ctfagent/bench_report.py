"""跑分复盘：把一次评测的"分数 / 时间 / token / 调用"算成一张可对比的表（2026-12-25）。

## 为什么要有它

2026-12-25 的首跑报告是手写的：6 道题的墙钟、调用数、输入输出 token、
每千输出 token 换多少分，全是人工从 `events` / `runs` / `flags` 里抠出来的。
手算有三个问题：

1. **慢且易错**：一轮 A/B 五组，就是五遍手算；
2. **口径会漂**：这次用"总墙钟"，下次用"平均单回合"，两次数据就不可比了；
3. **看不出浪费**：手算表只列了做了的题，没列"花了很多 token 却零分"的题 ——
   而那才是该优化的地方。

所以口径写死在这里，一次生成、组组可比：

| 指标 | 口径 |
|---|---|
| 墙钟 | 该题所有 run 的 `ended_at - started_at` 之和；run 未收口则用当前时间 |
| 回合 | 该题的 run 条数（续跑 = 多个 run） |
| 模型调用 | `usage` 事件条数（pi 每条 assistant 消息记一次） |
| 输入/输出 token | `usage` 事件的 `input` / `output` 求和（cache_read 单列，不计入输入） |
| 得分 | `flags.correct=1` 的 `awarded` 求和 |
| 分/千输出tok | 得分 ÷ (输出 token / 1000) |
| 分/调用 | 得分 ÷ 模型调用数 |

## 它替你判断的三件事

- **零分高消耗**：输出 token ≥ 阈值却 0 分 → 这是真正该优化的题（不是慢题）；
- **疑似被让槽切断**：未通关且墙钟接近/T超让槽线，或回合数 ≥ 2 仍未通关；
- **缺件拖累**：该题工具输出里出现 `command not found` 一类痕迹的次数。

用法：
    python3 -m backend.ctfagent.bench_report --db <ctfagent.db> --parent <父项目id>
    python3 -m backend.ctfagent.bench_report --db <db> --parent <id> --json
    python3 -m backend.ctfagent.bench_report --db <db>            # 自动挑最近的评测父项目
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

def _loads(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        got = json.loads(raw)
    except Exception:
        return {}
    return got if isinstance(got, dict) else {}


def _num(v) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


@dataclass
class QuestionStats:
    project_id: str
    code: str = ""
    difficulty: str = ""
    total_score: int = 0
    awarded: float = 0.0
    flags_correct: int = 0
    flag_count: int = 0
    completed: bool = False
    wall_sec: float = 0.0
    rounds: int = 0
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read: int = 0
    cost_usd: float = 0.0
    missing_hits: int = 0
    last_status: str = ""
    # 环境账：本题命中的缺件名字（已归一），以及"失败且被缺件绊到"的判定
    env_hit_names: list[str] = field(default_factory=list)
    env_blocked: bool = False
    # 判定标记
    flags_notes: list[str] = field(default_factory=list)

    def finish(self, *, dwell_sec: int = 0, waste_tokens: int = 30_000) -> None:
        self.flags_notes = []
        if self.awarded <= 0 and self.output_tokens >= waste_tokens:
            self.flags_notes.append("零分高消耗")
        if dwell_sec > 0 and not self.completed and self.wall_sec >= dwell_sec * 0.8:
            self.flags_notes.append("疑似被让槽切断")
        if not self.completed and self.rounds >= 2 and self.awarded <= 0:
            self.flags_notes.append("多回合零分")
        if self.missing_hits >= 3:
            self.flags_notes.append("缺件拖累")
        if self.env_blocked:
            names = "、".join(self.env_hit_names[:2])
            self.flags_notes.append(f"环境受限（缺 {names}）" if names else "环境受限")

    @property
    def points_per_1k_out(self) -> float:
        return (self.awarded / (self.output_tokens / 1000.0)) if self.output_tokens else 0.0

    @property
    def points_per_call(self) -> float:
        return (self.awarded / self.calls) if self.calls else 0.0

    @property
    def cache_hit_ratio(self) -> float:
        """缓存命中占比 = cache_read / (input + cache_read)。

        为什么单独看它：系统提示 19–27KB、每回合固定注入，如果 provider 的上下文缓存
        在起作用，这部分几乎不花时间也不花钱；命中率突然掉下去，通常意味着**会话被重开**
        或提示词前缀被改动了（前者丢 KV，后者打穿缓存）——两种都是速度问题。
        """
        total = int(self.input_tokens or 0) + int(self.cache_read or 0)
        return (self.cache_read / total) if total > 0 else 0.0

    @property
    def calls_per_flag(self) -> float:
        """每面旗花了几次模型调用 —— 速度的北极星指标（比"分/调用"更直观）。"""
        return (self.calls / self.flags_correct) if self.flags_correct else 0.0

    def as_dict(self) -> dict:
        return {
            "project_id": self.project_id, "code": self.code, "difficulty": self.difficulty,
            "total_score": self.total_score, "awarded": self.awarded,
            "flags_correct": self.flags_correct, "flag_count": self.flag_count,
            "completed": self.completed, "wall_sec": round(self.wall_sec, 1),
            "rounds": self.rounds, "calls": self.calls,
            "input_tokens": self.input_tokens, "output_tokens": self.output_tokens,
            "cache_read": self.cache_read, "cost_usd": round(self.cost_usd, 4),
            "container_status": self.last_status,
            "missing_hits": self.missing_hits,
            "env_hit_names": list(self.env_hit_names),
            "env_blocked": self.env_blocked,
            "points_per_1k_out": round(self.points_per_1k_out, 2),
            "points_per_call": round(self.points_per_call, 2),
            "cache_hit_ratio": round(self.cache_hit_ratio, 3),
            "calls_per_flag": round(self.calls_per_flag, 1),
            "notes": list(self.flags_notes),
        }


def _child_projects(conn: sqlite3.Connection, parent_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT id, name, config, status, target FROM projects WHERE parent_id=? ORDER BY name",
        (parent_id,),
    ).fetchall()
    out = []
    for pid, name, cfg_raw, status, target in rows:
        cfg = _loads(cfg_raw)
        bm = cfg.get("benchmark") if isinstance(cfg.get("benchmark"), dict) else {}
        out.append({
            "id": pid, "name": name, "config": cfg, "bm": bm,
            "status": status, "target": target,
        })
    return out


def _usage_of(conn: sqlite3.Connection, pid: str) -> dict:
    """聚合 usage 事件。cache_read 单列：它便宜但量大，混进 input 会让成本口径失真。"""
    total = {"calls": 0, "input": 0, "output": 0, "cache_read": 0, "cost_usd": 0.0}
    rows = conn.execute(
        "SELECT payload FROM events WHERE project_id=? AND type='usage'", (pid,)
    ).fetchall()
    for (payload_raw,) in rows:
        p = _loads(payload_raw)
        total["calls"] += 1
        total["input"] += _num(p.get("input"))
        total["output"] += _num(p.get("output"))
        total["cache_read"] += _num(p.get("cache_read"))
        try:
            total["cost_usd"] += float(p.get("cost_usd") or 0.0)
        except (TypeError, ValueError):
            pass
    return total


def _runs_of(conn: sqlite3.Connection, pid: str) -> dict:
    rows = conn.execute(
        "SELECT started_at, ended_at, turns, goal_reached, status FROM runs WHERE project_id=?",
        (pid,),
    ).fetchall()
    wall = 0.0
    now = time.time()
    for started_at, ended_at, _turns, _goal, _status in rows:
        try:
            start = float(started_at or 0)
        except (TypeError, ValueError):
            start = 0.0
        try:
            end = float(ended_at) if ended_at else now
        except (TypeError, ValueError):
            end = now
        wall += max(0.0, end - start)
    return {"wall_sec": wall, "rounds": len(rows)}


def _rotation_summary(conn: sqlite3.Connection, pids: list[str]) -> dict:
    """这棵树的轮换次数与冷启动税（口径见 rotation_census）。

    放在复盘表里只为一个理由：轮换是**唯一一个"我们自己造成的慢"**——
    它在其它读数里看不出来（调用数正常、token 看着也不多），只表现为"每次重开都要
    重新发一遍 19–27KB 系统提示"。数字放在这里，人才会去点 rotation_census 看明细。
    """
    if not pids:
        return {"rotations": 0, "cold_extra_total": 0}
    from .rotation_census import census

    marks = ",".join("?" for _ in pids)
    rows = conn.execute(
        f"SELECT project_id, ts, type, payload FROM events "
        f"WHERE project_id IN ({marks}) AND type IN ('usage','session_rotation') "
        f"ORDER BY ts, id",
        tuple(pids),
    ).fetchall()
    data = census(rows)
    return {
        "rotations": int(data.get("rotations") or 0),
        "cold_extra_total": int(data.get("cold_extra_total") or 0),
    }


def _env_snapshot(conn: sqlite3.Connection, parent_id: str) -> dict:
    """开跑那一刻的环境快照（`start_all` 拍的 `env` 事件）。没有就是空 dict。"""
    row = conn.execute(
        "SELECT payload FROM events WHERE project_id=? AND type='env' "
        "ORDER BY ts DESC, id DESC LIMIT 1",
        (parent_id,),
    ).fetchone()
    if not row:
        return {}
    data = _loads(row[0])
    return data if isinstance(data, dict) else {}


def _snapshot_hit_names(snapshot: dict, ledger: dict) -> list[str]:
    """开跑清单里"真被绊到"的那批（hit 桶）。没有快照时退回"本轮绊到的全部"。"""
    if not snapshot:
        return [str(n) for n in (ledger.get("by_name") or {})]
    try:
        from .missing_tools import cross_check

        return list(cross_check(snapshot, ledger).get("hit") or [])
    except Exception:
        return []


def _question_env_hits(pid: str, ledger: dict, env_hit_set: set[str]) -> list[str]:
    """这一题自己绊到了哪些"真缺件"（按归一后的名字，去重保序）。"""
    from .missing_tools import canon

    names = list(((ledger.get("challenges") or {}).get(pid) or {}).get("names") or {})
    out: list[str] = []
    for raw in names:
        key = canon(raw)
        if key in env_hit_set and key not in out:
            out.append(key)
    return out


def _missing_tool_report(conn: sqlite3.Connection, pids: list[str]) -> dict:
    """整棵树的缺件账本（哪些题被环境绊住、补哪件最划算）。"""
    if not pids:
        return {}
    from .missing_tools import scan

    marks = ",".join("?" for _ in pids)
    rows = conn.execute(
        f"SELECT project_id, ts, type, payload FROM events "
        f"WHERE project_id IN ({marks}) AND type='tool_result' ORDER BY ts, id",
        tuple(pids),
    ).fetchall()
    return scan(rows)


def _display_status(bm: dict) -> str:
    """已通关的题按关闭算（平台不会替我们收容器，见 platform_stability）。"""
    from .platform_stability import display_container_status
    return display_container_status(bm)


def _pick(bm: dict, cfg: dict, key: str):
    """取题目元信息：`benchmark.*` 优先，回落到 config 顶层。

    `import_challenges` 把 `flag_count`/`total_score`/`difficulty`/`ctf_category`
    写在子项目 config **顶层**（`benchmark` 里只有 unique_code/base_url 那些平台侧字段），
    早先这里只读 `benchmark`，于是真数据跑出来的复盘表恒是 `1/0 旗`、难度 unknown。
    """
    if isinstance(bm, dict) and bm.get(key) not in (None, ""):
        return bm.get(key)
    return cfg.get(key) if isinstance(cfg, dict) else None


def _flags_of(conn: sqlite3.Connection, pid: str) -> dict:
    row = conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(awarded), 0) FROM flags WHERE project_id=? AND correct=1",
        (pid,),
    ).fetchone()
    return {"correct": int(row[0] or 0), "awarded": float(row[1] or 0.0)}


def _missing_hits(conn: sqlite3.Connection, pid: str) -> int:
    """工具输出里出现缺件信号的次数（口径见 missing_tools）。

    2026-12-24 换掉了原来的粗信号（`_MISSING_MARKERS` 直接在整段 payload 里找子串）。
    粗信号的假阳性太多 —— 404 页面正文一个 `Not Found`、日志里一句"no such file"
    都能记上一笔，于是"缺件拖累"这个标记最后没人信。现在只认高精度信号，且只数
    `tool_result`（模型复述报错不算又绊了一次）。
    """
    from .missing_tools import scan

    rows = conn.execute(
        "SELECT project_id, ts, type, payload FROM events "
        "WHERE project_id=? AND type='tool_result' ORDER BY ts, id",
        (pid,),
    ).fetchall()
    return int(scan(rows).get("signals") or 0)


# ---------------------------------------------------------------- 机制读数
# 这几行都是"机制到底有没有真的跑起来"的证据，口径写死在这里，避免每次手抠。
# 全部从 `events.payload.message` 里读 —— 它们本来就是人读的日志行，格式在
# `hint_trace` / `timebox_cap` / `tools._with_timebox_gate` 里定死。
TURN_HINT_PREFIX = "🛈 本回合提示："
SIDE_HINT_PREFIX = "🛈 回合中提示"
BLOCK_MARK = "⏱ 动作被时间盒闸挡回"
CLAMP_MARK = "⏱ 本回合只剩"
ZERO_STOP_MARK = "个回合没有任何工具调用"


def _hint_keys(text: str) -> list[str]:
    """从一行提示清单里拆出 key：`🛈 …（run_cmd）：a、b（合计 87 字）` → [a, b]。"""
    body = str(text or "")
    for mark in ("（合计", "(合计"):
        if mark in body:
            body = body.split(mark)[0]
            break
    if "：" in body:
        body = body.rsplit("：", 1)[1]
    if ":" in body:
        body = body.rsplit(":", 1)[1]
    out = []
    for raw in body.replace("，", "、").split("、"):
        key = raw.strip()
        if not key or key.startswith("等 ") or key.endswith("条"):
            continue
        out.append(key)
    return out


def _side_source(text: str) -> str:
    """括号里那一截的来源名。

    `🛈 回合中提示（run_cmd）：…` → `run_cmd`
    `⏱ 动作被时间盒闸挡回（run_cmd，本跑第 3 次）` → `run_cmd`（逗号后面是附注，不是工具名）
    """
    body = str(text or "")
    start = body.find("（")
    if start < 0:
        return ""
    end = body.find("）", start)
    if end <= start:
        return ""
    inner = body[start + 1:end]
    for sep in ("，", ","):
        if sep in inner:
            inner = inner.split(sep)[0]
            break
    return inner.strip()


def _mech_signals(conn: sqlite3.Connection, pids: list[str]) -> dict:
    """这几轮新加的机制在本轮各触发了几次（只数日志行，不猜语义）。"""
    from collections import Counter

    turn_hints: Counter = Counter()
    side_hints: dict[str, Counter] = {}
    blocked: Counter = Counter()
    mech = {"turn_hint_lines": 0, "side_hint_lines": 0, "blocked_hints": 0,
            "blocked_total": 0, "blocked_max": 0, "clamped": 0, "zero_action_stops": 0,
            "queued": 0, "hints": {}, "side_hints": {}, "blocked_by_tool": {}}
    if not pids:
        return mech
    marks = ",".join("?" * len(pids))
    rows = conn.execute(
        f"SELECT type, payload FROM events WHERE project_id IN ({marks}) "
        "AND type IN ('log','status') ORDER BY ts, id",
        pids,
    ).fetchall()
    for typ, raw in rows:
        try:
            payload = json.loads(raw or "{}")
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        if typ == "status":
            if str(payload.get("status") or "") == "queued":
                mech["queued"] += 1
            continue
        msg = str(payload.get("message") or "")
        if msg.startswith(TURN_HINT_PREFIX):
            mech["turn_hint_lines"] += 1
            turn_hints.update(_hint_keys(msg))
        elif msg.startswith(SIDE_HINT_PREFIX):
            mech["side_hint_lines"] += 1
            src = _side_source(msg) or "turn"
            side_hints.setdefault(src, Counter()).update(_hint_keys(msg))
        elif msg.startswith(BLOCK_MARK):
            mech["blocked_hints"] += 1
            src = _side_source(msg) or "?"
            blocked[src] += 1
            # "本跑第 N 次"：最大值就是这一跑一共撞了多少下（比行数更抗日志截断）
            digits = "".join(ch for ch in msg.split("第")[-1].split("次")[0] if ch.isdigit())
            if digits:
                mech["blocked_max"] = max(mech["blocked_max"], int(digits))
        elif msg.startswith(CLAMP_MARK):
            mech["clamped"] += 1
        elif ZERO_STOP_MARK in msg:
            mech["zero_action_stops"] += 1
    mech["hints"] = dict(turn_hints)
    mech["side_hints"] = {k: dict(v) for k, v in side_hints.items()}
    mech["blocked_by_tool"] = dict(blocked)
    mech["blocked_total"] = sum(blocked.values())
    return mech


def _mech_lines(mech: dict) -> list[str]:
    """把机制读数拼成一小节；一条都没触发时返回空（不占版面）。"""
    if not mech:
        return []

    def _top(counter: dict, limit: int = 4) -> str:
        items = sorted((counter or {}).items(), key=lambda kv: -kv[1])[:limit]
        return "、".join(f"{k}×{v}" for k, v in items)

    lines = []
    if mech.get("turn_hint_lines") or mech.get("side_hint_lines"):
        detail = []
        if mech.get("turn_hint_lines"):
            detail.append(f"回合开头 {mech['turn_hint_lines']} 行（{_top(mech.get('hints') or {})}）")
        if mech.get("side_hint_lines"):
            side = "；".join(f"{src}: {_top(cnt, 3)}"
                            for src, cnt in sorted((mech.get("side_hints") or {}).items()))
            detail.append(f"回合中 {mech['side_hint_lines']} 行（{side}）")
        lines.append("提示注入：" + "；".join(detail))
    if mech.get("blocked_total"):
        lines.append(
            f"时间盒闸：挡回 {mech['blocked_total']} 次"
            f"（{_top(mech.get('blocked_by_tool') or {}, 6)}）；"
            f"这一跑最多撞到第 {mech.get('blocked_max') or mech['blocked_total']} 次"
        )
    if mech.get("clamped"):
        lines.append(f"回合截止夹钳：{mech['clamped']} 次（命令被压进本回合剩余时间）")
    if mech.get("zero_action_stops"):
        lines.append(f"零工具回合停：{mech['zero_action_stops']} 次（先要动作，再收本遍）")
    if mech.get("queued"):
        lines.append(f"排队：{mech['queued']} 次 status=queued（等并发槽）")
    if not lines:
        return []
    return ["", "**机制读数**（本轮的日志行，一项一行）：", *[f"- {ln}" for ln in lines]]


READING_PREFIXES = (
    ("拒绝", "🛈 拒绝读数："),
    ("状态", "🛈 状态读数："),
    ("图形码", "🛈 图形码读数："),
    ("lead", "🛈 lead 读数："),
    ("满分后", "🛈 满分后读数："),
    ("多旗预算", "🛈 多旗预算读数："),
    ("回合用量", "🛈 回合用量读数："),
)


def _reading_signals(conn: sqlite3.Connection, pids: list[str]) -> dict:
    """把这一轮新加的四行读数收进复盘表（每种取**最后一次**，只照抄日志，不重算）。

    为什么不在报告里重算：这四行的计数活在进程内存里（拒绝/状态/图形码），
    各自还带节流与去重口径；报告重算会漂。**照抄运行时的那一行**才不会两套数打架。
    """
    out: dict[str, str] = {}
    if not pids:
        return out
    marks = ",".join("?" * len(pids))
    rows = conn.execute(
        f"SELECT payload FROM events WHERE project_id IN ({marks}) AND type='log' ORDER BY ts, id",
        pids,
    ).fetchall()
    for (raw,) in rows:
        try:
            payload = json.loads(raw or "{}")
        except json.JSONDecodeError:
            continue
        msg = str((payload or {}).get("message") or "")
        for label, prefix in READING_PREFIXES:
            if msg.startswith(prefix):
                out[label] = msg[len(prefix):].strip()
    return out


def _post_score_signals(conn: sqlite3.Connection, pids: list[str]) -> dict:
    """满分之后还剩多少发**有动作**调用（按 `tool` 事件数，不看结果）。

    为什么要它：满分硬闸读的是 `ctx.goal_reached`，那是**每个 agent 自己**的字段；
    benchmark 多会话并发时，收口 tick 只会打断拿到满分的那条会话，别的会话（常见是 lead）
    照样扣扳机。这一行就是量这个现象的规模 —— **纯读 events，不改任何闸**。
    """
    out: dict = {"n": 0, "tools": {}, "roles": {}, "ts": 0.0}
    if not pids:
        return out
    marks = ",".join("?" * len(pids))
    rows = conn.execute(
        f"SELECT ts, type, payload FROM events WHERE project_id IN ({marks}) "
        "AND type IN ('log','tool') ORDER BY ts, id",
        pids,
    ).fetchall()
    full_ts = 0.0
    for ts, typ, raw in rows:
        if typ != "log":
            continue
        try:
            payload = json.loads(raw or "{}")
        except json.JSONDecodeError:
            continue
        if "本题满分" in str((payload or {}).get("message") or ""):
            full_ts = float(ts or 0.0)
            break
    if not full_ts:
        return out
    from collections import Counter

    tools: Counter = Counter()
    roles: Counter = Counter()
    for ts, typ, raw in rows:
        if typ != "tool" or float(ts or 0.0) <= full_ts:
            continue
        try:
            payload = json.loads(raw or "{}")
        except json.JSONDecodeError:
            continue
        tools[str((payload or {}).get("tool") or "?")] += 1
        roles[str((payload or {}).get("role") or "?")] += 1
    out.update({"n": sum(tools.values()), "tools": dict(tools), "roles": dict(roles), "ts": full_ts})
    return out


def _reading_lines(rd: dict) -> list[str]:
    """对账小节：一局一张，四行读数并排；一条都没有就不占版面。"""
    if not rd:
        return []
    order = [label for label, _ in READING_PREFIXES]
    lines = [f"- {label}：{rd[label]}" for label in order if rd.get(label)]
    post = rd.get("_post_score") or {}
    if post.get("n"):
        def _top(counter: dict, limit: int = 3) -> str:
            items = sorted((counter or {}).items(), key=lambda kv: -kv[1])[:limit]
            return "、".join(f"{k} {v}" for k, v in items)

        tail = f"；角色 {_top(post['roles'])}" if post.get("roles") else ""
        lines.append(f"- 满分后：满分之后仍有 **{post['n']} 发**有动作调用"
                     f"（{_top(post['tools'])}）{tail} —— 满分闸按会话生效，别的会话不知道已经满分")
    if not lines:
        return []
    return ["", "**对账读数**（前几行照抄本轮日志的最后一次，不重算；`满分后` 由 events 现算）：", *lines,
            "", "对照着看：`拒绝` 多而 `图形码` 照做少 = 入口成本高；`状态` 有非零 = 实例可能被重建，"
                "旧结论按 stale 重验；`lead` 重复高且 `重活` 少 = 在空转调工具而不是打点。"]


def collect(db_path: str | Path, parent_id: str, *, dwell_sec: int = 0,
            waste_tokens: int = 30_000) -> dict:
    """读库，返回 {parent, questions[], aggregate{}}。"""
    path = Path(db_path)
    if not path.exists():
        raise FileNotFoundError(f"找不到数据库：{path}")
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        parent_row = conn.execute(
            "SELECT id, name, config FROM projects WHERE id=?", (parent_id,)
        ).fetchone()
        if not parent_row:
            raise KeyError(f"父项目不存在：{parent_id}")
        children = _child_projects(conn, parent_id)
        # 环境账要在逐题循环**之前**算：每题的"失败是否被缺件绊到"决定它进不进能力评估。
        snapshot = _env_snapshot(conn, parent_id)
        ledger = _missing_tool_report(conn, [c["id"] for c in children])
        env_hit_set = set(_snapshot_hit_names(snapshot, ledger))
        questions: list[QuestionStats] = []
        for child in children:
            bm, cfg = child["bm"], child["config"]
            st = QuestionStats(
                project_id=child["id"],
                code=str(bm.get("unique_code") or child["name"] or ""),
                difficulty=str(_pick(bm, cfg, "difficulty") or "unknown"),
                total_score=_num(_pick(bm, cfg, "total_score")),
                flag_count=_num(_pick(bm, cfg, "flag_count")),
                last_status=_display_status(bm),
                **_runs_of(conn, child["id"]),
            )
            usage = _usage_of(conn, child["id"])
            st.calls = usage["calls"]
            st.input_tokens = usage["input"]
            st.output_tokens = usage["output"]
            st.cache_read = usage["cache_read"]
            st.cost_usd = usage["cost_usd"]
            flags = _flags_of(conn, child["id"])
            st.flags_correct = flags["correct"]
            st.awarded = flags["awarded"]
            st.missing_hits = _missing_hits(conn, child["id"])
            hit_names = _question_env_hits(child["id"], ledger, env_hit_set)
            st.env_hit_names = hit_names
            # 完成判定：显式 is_completed 优先，其次"旗数齐了"
            explicit = bm.get("is_completed")
            if isinstance(explicit, bool):
                st.completed = explicit
            elif st.flag_count > 0:
                st.completed = st.flags_correct >= st.flag_count
            # 环境受限 = 没做出来 + 这次的缺件**真被它绊到**（不是"环境不干净"就算）
            st.env_blocked = bool(not st.completed and hit_names)
            st.finish(dwell_sec=dwell_sec, waste_tokens=waste_tokens)
            questions.append(st)
        questions.sort(key=lambda q: (-q.awarded, -q.wall_sec))
        agg = {
            "questions": len(questions),
            "completed": sum(1 for q in questions if q.completed),
            "flags_correct": sum(q.flags_correct for q in questions),
            "flag_count": sum(q.flag_count for q in questions),
            "awarded": sum(q.awarded for q in questions),
            "max_score": sum(q.total_score for q in questions),
            "wall_sec": sum(q.wall_sec for q in questions),
            "rounds": sum(q.rounds for q in questions),
            "calls": sum(q.calls for q in questions),
            "input_tokens": sum(q.input_tokens for q in questions),
            "output_tokens": sum(q.output_tokens for q in questions),
            "cache_read": sum(q.cache_read for q in questions),
            "cost_usd": round(sum(q.cost_usd for q in questions), 4),
            "waste_questions": [q.code for q in questions if "零分高消耗" in q.flags_notes],
            "cut_questions": [q.code for q in questions if "疑似被让槽切断" in q.flags_notes],
            "missing_affected": [q.code for q in questions if "缺件拖累" in q.flags_notes],
            "env_blocked": [q.code for q in questions if q.env_blocked],
        }
        graded = [q for q in questions if not q.env_blocked]
        agg["graded"] = {
            "questions": len(graded),
            "completed": sum(1 for q in graded if q.completed),
            "awarded": sum(q.awarded for q in graded),
            "max_score": sum(q.total_score for q in graded),
            "win_rate": round(sum(1 for q in graded if q.completed) / len(graded), 3) if graded else 0.0,
        }
        agg["points_per_1k_out"] = round(
            agg["awarded"] / (agg["output_tokens"] / 1000.0), 2
        ) if agg["output_tokens"] else 0.0
        agg["points_per_call"] = round(agg["awarded"] / agg["calls"], 2) if agg["calls"] else 0.0
        agg["calls_per_flag"] = (
            round(agg["calls"] / agg["flags_correct"], 1) if agg["flags_correct"] else 0.0
        )
        agg["missing_tools"] = ledger
        agg["env_snapshot"] = snapshot
        # 机制读数：与分数表同源同库，避免"分数一张表、机制另开一摊"。
        agg["mech"] = _mech_signals(conn, [q.project_id for q in questions])
        # 对账读数：拒绝 / 状态 / 图形码 / lead 四行的最后一次（照抄，不重算）
        # 注意：这四行是**父项目**上打的（benchmark 的回合边界），父子都要查，否则整节静默消失。
        _reading_pids = [parent_row[0], *[q.project_id for q in questions]]
        agg["readings"] = _reading_signals(conn, _reading_pids)
        # 满分后动作：不单独打提示行，并进同一节（LEVEL: 只读 events，不改闸）
        _post = _post_score_signals(conn, _reading_pids)
        if _post.get("n"):
            agg["readings"]["_post_score"] = _post
        rot = _rotation_summary(conn, [q.project_id for q in questions])
        agg["rotations"] = rot["rotations"]
        agg["rotation_cold_tokens"] = rot["cold_extra_total"]
        _cache_total = agg["input_tokens"] + agg["cache_read"]
        agg["cache_hit_ratio"] = round(agg["cache_read"] / _cache_total, 3) if _cache_total else 0.0
        return {
            "parent": {"id": parent_row[0], "name": parent_row[1]},
            "questions": [q.as_dict() for q in questions],
            "aggregate": agg,
            "dwell_sec": dwell_sec,
            "waste_tokens": waste_tokens,
        }
    finally:
        conn.close()


def verdict(agg: dict) -> str:
    """一句话结论：这轮该改什么。刻意只给一条 —— 清单越长越没人动。

    优先级按"改起来的性价比"排：缺件（补工具最便宜，而且是上游原因）
    > 零分高消耗（要先知道卡在哪）> 被让槽切断（才轮到调 dwell）。
    """
    if not agg.get("questions"):
        return "这棵树里没有子题，没什么可复盘的。"
    missing = agg.get("missing_affected") or []
    waste = agg.get("waste_questions") or []
    cut = agg.get("cut_questions") or []

    def _names(xs: list[str]) -> str:
        return "、".join(xs[:3]) + ("…" if len(xs) > 3 else "")

    blocked = agg.get("env_blocked") or []
    if blocked:
        graded = agg.get("graded") or {}
        return (f"{len(blocked)} 道题属于环境受限（缺件真被绊到：{_names(blocked)}）：能力评估只看其余 "
                f"{graded.get('questions', 0)} 题（通关 {graded.get('completed', 0)}/"
                f"{graded.get('questions', 0)}）。先把这几件工具补齐，"
                "否则比出来的是环境差异。")
    if missing:
        return (f"{len(missing)} 道题有缺件痕迹（{_names(missing)}）——"
                "但本轮没被它绊住，先别当借口；缺件补齐仍然划算。")
    if waste:
        return (f"{len(waste)} 道题消耗大却零分（{_names(waste)}）——"
                "先查这几道卡在哪一步，比调预算划算。")
    if cut:
        return (f"{len(cut)} 道题疑似被让槽切断（{_names(cut)}）——"
                "这时才值得讨论按题定 dwell。")
    if agg.get("completed") and agg["completed"] == agg["questions"]:
        return (f"全通关（{agg['completed']}/{agg['questions']}，{agg['awarded']:.0f} 分），"
                "没有浪费标记 —— 该换更难的题，不是改机制。")
    return "没有明显浪费信号；分数差距更可能来自题目难度，而不是机制。"


def render(data: dict) -> str:
    agg = data.get("aggregate") or {}
    lines = [
        f"# 跑分复盘：{data['parent']['name']}（{data['parent']['id']}）",
        "",
        "| 题 | 难度 | 分 | 旗 | 墙钟 | 回合 | 调用 | 调用/旗 | 缓存命中 | 输出 tok | 分/千tok | 标记 |",
        "|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for q in data.get("questions") or []:
        marks = "、".join(q.get("notes") or []) or ""
        lines.append(
            f"| {q['code']} | {q['difficulty']} | {q['awarded']:.0f} | "
            f"{q['flags_correct']}/{q['flag_count']} | {q['wall_sec']:.0f}s | {q['rounds']} | "
            f"{q['calls']} | {q['calls_per_flag']:.0f} | {q['cache_hit_ratio'] * 100:.0f}% | "
            f"{q['output_tokens']:,} | {q['points_per_1k_out']:.1f} | {marks} |"
        )
    lines += [
        "",
        f"**合计**：{agg.get('completed', 0)}/{agg.get('questions', 0)} 通关，"
        f"{agg.get('flags_correct', 0)}/{agg.get('flag_count', 0)} 旗，"
        f"{agg.get('awarded', 0):.0f}/{agg.get('max_score', 0)} 分，"
        f"墙钟 {agg.get('wall_sec', 0):.0f}s，"
        f"{agg.get('calls', 0)} 次模型调用，"
        f"输入 {agg.get('input_tokens', 0):,} / 输出 {agg.get('output_tokens', 0):,} tok，"
        f"{agg.get('points_per_1k_out', 0):.1f} 分/千输出tok，"
        f"{agg.get('points_per_call', 0):.1f} 分/调用，"
        f"{agg.get('calls_per_flag', 0):.0f} 次调用/旗，"
        f"缓存命中 {agg.get('cache_hit_ratio', 0) * 100:.0f}%。",
        "",
        *_capability_lines(agg),
        *([f"**轮换**：{agg['rotations']} 次会话重开，冷启动多付 "
           f"{agg.get('rotation_cold_tokens', 0):,} 输入 tok"
           f"（明细：`python3 -m backend.ctfagent.rotation_census --db <db> --project <pid>`）"]
          if agg.get("rotations") else []),
        "",
        *([_missing_section(agg["missing_tools"], agg.get("env_snapshot") or {})]
          if ((agg.get("missing_tools") or {}).get("signals") or agg.get("env_snapshot")) else []),
        *_reading_lines(agg.get("readings") or {}),
        *_mech_lines(agg.get("mech") or {}),
        f"**结论**：{verdict(agg)}",
    ]
    return "\n".join(lines)


def _capability_lines(agg: dict) -> list[str]:
    """能力口径：把"环境受限"的题从分母里拿掉，剩下的才是模型该被评的部分。

    为什么不算"本该得多少分"：那是编造。这里只做**换分母** —— 扣掉环境受限的题，
    其余题的通关率与得分占比照实报。
    """
    blocked = agg.get("env_blocked") or []
    graded = agg.get("graded") or {}
    if not blocked or not graded:
        return []
    max_score = float(graded.get("max_score") or 0)
    got = float(graded.get("awarded") or 0)
    share = f"，得 {got:.0f}/{max_score:.0f} 分（{got / max_score * 100:.0f}% 满分）" if max_score else ""
    return [
        f"**能力口径**：扣除 {len(blocked)} 道环境受限题（{'、'.join(blocked[:4])}），"
        f"其余 {graded.get('questions', 0)} 题通关 {graded.get('completed', 0)}/"
        f"{graded.get('questions', 0)}{share}—— 环境账不进能力评估。",
        "",
    ]


def _missing_section(data: dict, snapshot: dict | None = None) -> str:
    """缺件那一节：掉进复盘表里，是为了让"环境账"和"能力账"不再混着读。

    带上开跑快照，才能说清"缺了但没绊到"和"缺了且真绊到"的区别。
    """
    from .missing_tools import render as render_missing

    return render_missing(data, snapshot or {}) + "\n"


def latest_parent(db_path: str | Path) -> str | None:
    """没指定父项目时：取最近一个**有子项目**的 projects 行。"""
    if not Path(db_path).exists():
        raise FileNotFoundError(f"找不到数据库：{db_path}")
    conn = sqlite3.connect(f"file:{Path(db_path)}?mode=ro", uri=True)
    try:
        row = conn.execute(
            "SELECT p.id FROM projects p WHERE EXISTS "
            "(SELECT 1 FROM projects c WHERE c.parent_id=p.id) "
            "ORDER BY p.updated_at DESC LIMIT 1"
        ).fetchone()
        return row[0] if row else None
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="跑分复盘：分数/时间/token/调用 一张表")
    ap.add_argument("--db", default="backend/data/ctfagent.db", help="ctfagent.db 路径")
    ap.add_argument("--parent", default="", help="评测父项目 id；留空自动挑最近的")
    ap.add_argument("--dwell", type=int, default=None,
                    help="让槽线秒数；留空取 settings.benchmark_first_pass_dwell_sec")
    ap.add_argument("--waste-tokens", type=int, default=30_000, help="零分题的输出 token 阈值")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv if argv is not None else None)

    try:
        parent = args.parent or latest_parent(args.db)
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if not parent:
        print("找不到评测父项目（--parent 手工指定）", file=sys.stderr)
        return 2
    dwell = args.dwell
    if dwell is None:
        # 默认跟着线上真实让槽线走：否则"疑似被切断"要么永远不触发，要么按旧值误判。
        try:
            from .config import settings

            dwell = int(getattr(settings, "benchmark_first_pass_dwell_sec", 0) or 0)
        except Exception:
            dwell = 0
    try:
        data = collect(args.db, parent, dwell_sec=dwell, waste_tokens=args.waste_tokens)
    except (FileNotFoundError, KeyError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(data, ensure_ascii=False, indent=2) if args.json else render(data))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
