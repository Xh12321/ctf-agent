"""提交账本：每次平台判定后追加一条，把"N/9"这个数字换成"哪一面、什么回执"。

## 为什么要这个（来自 CourseCrack 43 份会话的复盘）

`COURSECRACK-COM2-001-LOG-ANALYSIS-2026-12-24.md` 里最贵的一笔开销不是打不动，而是
**不知道自己打没打过**：

- 简报每轮只给「已拿 6/9」一个数字，工作区只留了 3 个 flag 字面量，
  于是全部 thinking 里 **90 处**在判断"到底哪几面被接受了"（`6061896#46`、`6062528#35`）；
- 还出现过「平台记分牌已接受 **0/9**」与「图上 ✓ 带 +100」并存的换箱残留（`6058559#2`），
  监督者为此纠结了一整段；
- 更致命的是 `+0` 被读成"这一面采完了"：COS 桶里 `export-verify-key` 判诱饵之后，
  整个"备份"面被降权，而满分日志的第 6 面旗正来自这一面。

已接受旗值本身**已经有持久化**（`projects.accepted_flags`），缺的是**回执的形状**：
哪个面出的旗、哪个面只回了 `+0`、哪些值被判错、哪些是换箱前的旧值。

## 口径

- **`accepted`**：平台判对并加分。面进"已出旗"。
- **`duplicate`**：平台回重复/已接受 `+0`。只说明**这个值不新**，`summary_line()` 会明确
  写"不代表这些面采完"，并把面单列成 `zeroed`。
- **`rejected`**：平台判错（含诱饵）。面进"判错"，但也不等于整面关闭。
- **`error`**：平台/网络错误，什么都没证明。

面名来自 `report_flag` 的 `node_key` → `host` → 证据首段，取第一个非空的，截断到 32 字符。
账本存在项目 config 的 `flag_ledger` 里（上限 200 条），换箱时由 `instance_epoch` 标出旧值。
"""
from __future__ import annotations

import hashlib
import re
import time
from typing import Any

LEDGER_KEY = "flag_ledger"
MAX_ENTRIES = 200
VERDICTS = ("accepted", "duplicate", "rejected", "error")
SURFACE_MAX = 32


def value_hash(value: str) -> str:
    """值哈希，只留 10 位 —— 账本要能对账，但不必把旗原文再存一份。"""
    return hashlib.sha1(str(value or "").strip().encode("utf-8", "replace")).hexdigest()[:10]


_PATHY = re.compile(r"[/\\]")
_SUFFIXY = re.compile(r"\.(zip|tar|gz|tgz|7z|rar|pdf|csv|xlsx?|docx?|pptx?|log|bak|sql|json|ya?ml|txt|conf|ini|db|env|php|java|py)$", re.I)


def looks_like_extraction_artifact(value: str) -> str:
    """判错时先审「值边界」：这多半不是诱饵，是我们从长串里截错了一段。

    ## 为什么（CourseCrack 实测）

    参照解里 flag4 就是 `ListMultipartUploads` 返回的**对象键名**
    `backup/cred-backup-flag{...}.zip`，flag6 是 `students-full-2026.csv` 末行
    `# export-verify-key=flag{...}`。我们两次都摸到了正确来源，但提交被判错，
    然后台账里写成「平台已判错=诱饵」，**整面冻结 40 分钟**（`6059225#2`、`6064912#2`）。
    判错否证的是那个字符串，不是那一面；而字符串最常见的错法是边界：
    带上了 `backup/cred-backup-` 前缀、`.zip` 后缀、(`# `) 或 `export-verify-key=`
    这一段、或者把整行 399 字节当成旗。

    返回空串表示"形状看起来正常"，否则返回一句人话理由。
    """
    v = str(value or "").strip()
    if not v:
        return ""
    body = v[5:-1] if (v.startswith("flag{") and v.endswith("}")) else v
    if _PATHY.search(body):
        return "含路径分隔符（很可能连目录名/文件名一起交了）"
    if _SUFFIXY.search(body):
        return "结尾像文件名/扩展名（很可能把 `.zip`/`.csv` 之类一起交了）"
    if "=" in body or "#" in body:
        return "含 `=` 或 `#`（很可能把 `key=` 前缀或注释前缀一起交了）"
    if " " in body:
        return "含空格（很可能把整行/整段话当成了旗）"
    if len(body) > 96:
        return "过长（很可能把整行当成了旗）"
    return ""


# 交接/收尾里"我打完了"的说法。这些词本身不算错，错的是**没有记分牌支撑**。
_CLOSE_CLAIM = re.compile(
    r"(已满分|满分收工|已收工|已夺齐|flag\s*齐|旗已齐|全部完成|无需再打|本题结束)")
_CLOSE_NEGATED = re.compile(r"(未满分|没满分|不是满分|尚未|还没|未夺齐)")


def closing_claim_warning(text: str, ledger: dict, *, surface: str = "") -> str:
    """交接里自称"已满分/已收工"，但台账 `accepted=0` 时返回一句提醒，否则空串。

    ## 为什么（hideonbush 2026-12-12 `.106` 那题）

    wrap_up 会话读工作区 `FINDINGS.md` 的「本题已满分，立即收工换题」就收工写交接，
    而同一题的记分牌在 13:12 与 13:24 都是 `正确 flag：0/1`；那行**不在这 204 份
    日志的任何写入里** —— 是上一轮实例留下的工作区残留。工作区会跨轮复用，
    所以「台账说满分」只能当线索，收工依据只能是一条：**平台记分牌（accepted）**。

    `ledger` 传 `summary(project)` 的结果即可；`surface` 可选，用来点名是哪一面。
    """
    blob = str(text or "")
    if not blob or not _CLOSE_CLAIM.search(blob):
        return ""
    if _CLOSE_NEGATED.search(blob):
        return ""                      # "未满分/还没收工" 这类是被提醒过的写法，不重复唠叨
    try:
        accepted = int((ledger or {}).get("accepted") or 0)
    except (TypeError, ValueError):
        accepted = 0
    if accepted > 0:
        return ""
    where = f"（{surface}）" if surface else ""
    return ("⚠ 交接里写了「已满分/已收工」" + where + "，但本项目台账 `accepted=0`"
            "（记分牌 0 面）。工作区 `FINDINGS.md`/黑板里的「满分」可能是上一轮实例的残留 ——"
            "实测有一题就这样被劝停，记分牌 0/1。收工依据只有记分牌：先拉一次平台状态"
            "（`tsecbench_status`）或直接交旗，再写收尾。")


def surface_of(node_key: object = "", host: object = "", evidence: object = "") -> str:
    """旗是哪个面出的：优先节点，其次主机，最后证据首段。"""
    for raw in (node_key, host, evidence):
        text = str(raw or "").strip()
        if not text:
            continue
        head = text.splitlines()[0].strip()
        for sep in ("：", ":", "|", " ", "，", ","):
            if sep in head:
                head = head.split(sep, 1)[0].strip()
        if head:
            return head[:SURFACE_MAX]
    return ""


def _cfg_of(project: Any) -> dict:
    """既能吃项目 dict（含 config），也能直接吃 config。"""
    if not isinstance(project, dict):
        return {}
    cfg = project.get("config")
    if isinstance(cfg, dict):
        return cfg
    return project


def entries(project: Any) -> list[dict]:
    raw = _cfg_of(project).get(LEDGER_KEY)
    if not isinstance(raw, list):
        return []
    return [e for e in raw if isinstance(e, dict)]


def _epoch_of(cfg: dict) -> int | None:
    for src in (cfg, cfg.get("benchmark") if isinstance(cfg.get("benchmark"), dict) else {}):
        try:
            val = int(src.get("instance_epoch"))  # type: ignore[union-attr]
        except (TypeError, ValueError, AttributeError):
            continue
        return val
    return None


async def record(
    pid: str,
    *,
    value: str,
    verdict: str,
    surface: str = "",
    awarded: float = 0.0,
    source: str = "",
    now: float | None = None,
) -> None:
    """追加一条回执。任何异常都吞掉 —— 账本是观测设施，不能反过来弄挂交旗。"""
    if not pid or not str(value or "").strip():
        return
    verdict = verdict if verdict in VERDICTS else "error"
    try:
        from . import projects as _projects
        proj = await _projects.get_project(pid)
        if not proj:
            return
        cfg = dict(proj.get("config") or {})
        rows = [e for e in (cfg.get(LEDGER_KEY) or []) if isinstance(e, dict)]
        row = {
            "h": value_hash(value),
            "v": verdict,
            "surface": (surface or "")[:SURFACE_MAX],
            "awarded": float(awarded or 0.0),
            "ts": float(now if now is not None else time.time()),
        }
        epoch = _epoch_of(cfg)
        if epoch is not None:
            row["epoch"] = epoch
        if source:
            row["src"] = str(source)[:60]
        rows.append(row)
        cfg[LEDGER_KEY] = rows[-MAX_ENTRIES:]
        await _projects.update_config(pid, cfg)
    except Exception:
        return


def summary(project: Any) -> dict:
    """账本口径汇总（纯函数，给简报和测试用）。"""
    cfg = _cfg_of(project)
    rows = entries(cfg)
    epoch = _epoch_of(cfg)
    out = {"total": len(rows), "accepted": 0, "duplicate": 0, "rejected": 0, "error": 0,
           "surfaces": [], "zeroed": [], "wrong": [], "stale": 0}
    seen_ep: dict[str, set[int]] = {}
    for row in rows:
        verdict = str(row.get("v") or "")
        if verdict not in out:
            continue
        surfaced = str(row.get("surface") or "").strip()
        stale = epoch is not None and "epoch" in row and row.get("epoch") != epoch
        if stale:
            out["stale"] += 1
        if verdict == "accepted" and stale:
            continue                     # 换箱前拿到的旗不算当前进度，但记进 stale
        out[verdict] += 1
        if not surfaced:
            continue
        bucket = {"accepted": "surfaces", "duplicate": "zeroed", "rejected": "wrong"}.get(verdict)
        if bucket and surfaced not in out[bucket]:
            out[bucket].append(surfaced)
        if verdict == "accepted":
            seen_ep.setdefault(surfaced, set()).add(int(row.get("epoch") or 0))
    return out


def summary_line(project: Any) -> str:
    """给简报的一行。没有账本就返回空串（不打扰）。"""
    s = summary(project)
    if not s["total"]:
        return ""
    parts = [f"已接受 {s['accepted']}"]
    if s["surfaces"]:
        parts[0] += "（面：" + "、".join(s["surfaces"][:6]) + "）"
    if s["duplicate"]:
        dup = f"重复(+0) {s['duplicate']} 次"
        if s["zeroed"]:
            dup += "（面：" + "、".join(s["zeroed"][:6]) + "）"
        parts.append(dup + " —— 只说明值不新，不代表这些面采完")
    if s["rejected"]:
        rej = f"判错 {s['rejected']} 次"
        if s["wrong"]:
            rej += "（面：" + "、".join(s["wrong"][:6]) + "）"
        parts.append(rej)
    if s["error"]:
        parts.append(f"平台错误 {s['error']} 次")
    if s["stale"]:
        parts.append(f"旧实例值 {s['stale']} 条（换箱前，不作进度）")
    return "账本：" + " · ".join(parts) + "。"
