"""M2 确定性检查点：每遍结束由**代码**快照该保留什么（2026-12-12）。

## 出处与问题

清单 M2 的断言：我们靠模型自觉在指令里"记住"上一遍的结论，模型一换上下文就丢。
M12 已经给了「第 2/3 遍反向开局」的**框架文本**，但那份文本依赖：
① 台账里有数据、② 模型自己把已验证事实带过去。两样都不保证。

这里补的是**代码侧的确定性快照**：每遍结束时把「已经确定的东西」写进
`checkpoints` 表（旗/壳/凭据/未闭合意图/已排除路径/图规模），
下一遍开局直接读回来注入。因此：

- 不依赖模型记忆；崩溃重启也能读回；
- 快照是**只读聚合**（不调用模型、不改图），失败静默；
- 注入有上限（≤700 字），不能把指令顶大。

## 与相邻机制的分工

| 机制 | 作用 |
|---|---|
| M12 | 第 2 遍的**框架**（该换维度） |
| M3 | **禁区**（已排除路径） |
| **M2** | **确定性事实快照**（旗/壳/凭据/意图/规模），跨遍与跨重启都在 |
"""
from __future__ import annotations

import json
import time

from .db import _loads, db
from .events import emit


def _jloads(raw, default):
    if raw is None:
        return default
    if isinstance(raw, (list, dict)):
        return raw
    try:
        return _loads(raw) or default
    except Exception:
        return default


async def _snapshot(project_id: str) -> dict:
    """只读聚合：只用已有表，不调模型、不改图。"""
    out: dict = {"at": time.time(), "flags": [], "shells": [], "creds": [],
                 "open_intents": [], "excluded": [], "graph": {}, "entry": []}
    try:
        rows = await db.fetchall(
            "SELECT value, correct FROM flags WHERE project_id=? ORDER BY created_at", (project_id,)
        )
        # 只存旗的内层前 12 位（`flag{31f1844e-…}` → `31f1844e-…`），
        # 便于下一遍认出来"这面已经拿过"，又不把整旗写进指令。
        out["flags"] = [
            str(r.get("value") or "").strip().removeprefix("flag{").removesuffix("}")[:12]
            for r in rows or [] if str(r.get("value") or "").strip()
        ]
    except Exception:
        pass
    try:
        rows = await db.fetchall(
            "SELECT node_key, category, title FROM findings WHERE project_id=? "
            "ORDER BY created_at DESC LIMIT 12", (project_id,)
        )
        for r in rows or []:
            cat = str(r.get("category") or "").lower()
            title = str(r.get("title") or "")[:60]
            if cat in ("rce", "file_write", "shell", "code_exec"):
                out["shells"].append(title)
            elif cat in ("credential", "creds", "password"):
                out["creds"].append(title)
    except Exception:
        pass
    try:
        rows = await db.fetchall(
            "SELECT id, description FROM intents WHERE project_id=? AND status IN ('open','active') "
            "ORDER BY priority DESC LIMIT 8", (project_id,)
        )
        out["open_intents"] = [str(r.get("description") or "")[:70] for r in rows or []]
    except Exception:
        pass
    try:
        from .graph.store import excluded_paths
        out["excluded"] = [
            {"fp": str(x.get("fingerprint") or "")[:70], "n": int(x.get("count") or 0)}
            for x in (await excluded_paths(project_id, limit=4)) or []
        ]
    except Exception:
        pass
    try:
        rows = await db.fetchall(
            "SELECT type, COUNT(*) AS c FROM nodes WHERE project_id=? GROUP BY type", (project_id,)
        )
        out["graph"] = {str(r.get("type") or "?"): int(r.get("c") or 0) for r in rows or []}
    except Exception:
        pass
    try:
        rows = await db.fetchall(
            "SELECT key FROM nodes WHERE project_id=? AND type='target' LIMIT 6", (project_id,)
        )
        out["entry"] = [str(r.get("key") or "")[:40] for r in rows or []]
    except Exception:
        pass
    return out


async def capture(project_id: str, *, run_id: str = "", pass_n: int = 0,
                  reason: str = "") -> dict | None:
    """抓一次快照并落库；失败静默（检查点不该影响做题）。"""
    if not project_id:
        return None
    try:
        payload = await _snapshot(project_id)
    except Exception:
        return None
    payload["pass_n"] = int(pass_n or 0)
    payload["reason"] = str(reason or "")
    try:
        await db.execute(
            "INSERT INTO checkpoints(id, project_id, run_id, pass_n, reason, payload, created_at)"
            " VALUES(?,?,?,?,?,?,?)",
            (
                f"ck_{int(time.time() * 1000)}_{pass_n}",
                project_id, str(run_id or ""), int(pass_n or 0), str(reason or ""),
                json.dumps(payload, ensure_ascii=False), time.time(),
            ),
        )
        await emit(project_id, "log", {
            "level": "info",
            "message": (
                f"检查点已存：第 {pass_n} 遍（{reason or '-'}）"
                f" 旗 {len(payload['flags'])} / 壳 {len(payload['shells'])}"
                f" / 凭据 {len(payload['creds'])} / 未闭合意图 {len(payload['open_intents'])}"
                f" / 已排除 {len(payload['excluded'])}"
            ),
        }, run_id=run_id or None)
    except Exception:
        pass
    return payload


async def latest(project_id: str) -> dict | None:
    try:
        row = await db.fetchone(
            "SELECT payload FROM checkpoints WHERE project_id=? ORDER BY id DESC LIMIT 1",
            (project_id,),
        )
    except Exception:
        return None
    if not row:
        return None
    return _jloads(row.get("payload"), None)


def render_note(cp: dict | None, *, limit: int = 700) -> str:
    """把检查点渲染成交给下一遍的确定性事实块；没有内容返回空串。"""
    if not isinstance(cp, dict):
        return ""
    bits: list[str] = []
    flags = [x for x in (cp.get("flags") or []) if x]
    if flags:
        bits.append(f"已拿旗 {len(flags)}（尾号 {'、'.join(flags[:3])}）")
    shells = [x for x in (cp.get("shells") or []) if x]
    if shells:
        bits.append("已有 shell：" + "；".join(shells[:2]))
    creds = [x for x in (cp.get("creds") or []) if x]
    if creds:
        bits.append("已有凭据：" + "；".join(creds[:2]))
    intents = [x for x in (cp.get("open_intents") or []) if x]
    if intents:
        bits.append("未闭合意图：" + "；".join(intents[:3]))
    excl = [x for x in (cp.get("excluded") or []) if isinstance(x, dict)]
    if excl:
        bits.append("已排除：" + "；".join(f"{x.get('fp', '')[:40]}({x.get('n', 0)}次)" for x in excl[:2]))
    graph = cp.get("graph") if isinstance(cp.get("graph"), dict) else {}
    if graph:
        bits.append("图：" + "、".join(f"{k}={v}" for k, v in list(graph.items())[:5]))
    if not bits:
        return ""
    text = (
        f"【确定性检查点 · 第 {cp.get('pass_n') or '?'} 遍结束时（代码快照，不是模型自述）】\n- "
        + "\n- ".join(bits)
        + "\n以上是上一遍**已经确定**的事实：不要重新验证它，直接接着打；换维度时也要保住这些战果。"
    )
    return text[:limit]
