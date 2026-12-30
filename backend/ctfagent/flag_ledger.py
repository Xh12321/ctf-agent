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


# ---------------------------------------------------------------- 部分旗收口单（2026-12-24）
#
# T-Vuls 2026-12-08 那轮，四道 2 旗题都停在 1/2 或 0/2，而交接里**没有一处**写清
# 「下一面旗从哪个入口拿、手里已经握着哪条判据」：
#
#   6052343（0/2）：「唯一活体入口：http://10.0.181.144/ … 已知 admin/密保问题」——
#                    有现状、有恢复步骤，却没有一句「第二面旗在哪」；
#   6052959（005，0/2）：「两个 flag 均未拿到 … 唯一真实路由 GET /api/preview?url=」——
#                    把 relay 型 SSRF 判得很清楚，但没写成「下一面旗的入口」；
#   6053896（008，1/2）：「第二阶段 flag 仍缺」+ 内网邻居 .20/.30 —— 这条最接近合格。
#
# 后果是下一片会话从零重建入口。所以收口时两个字段必须显式存在：
#   remaining_entry    下一面旗从哪个入口拿（带地址/路径/链式命令）
#   remaining_judgement 已经握着哪条判据（"为什么相信它就在那儿"）
# 只写"未拿到第二面旗"不算 —— 那只是把事实抄了一遍。

_PARTIAL_NUM = re.compile(r"(?<![\d./])(\d{1,2})\s*/\s*(\d{1,2})(?![\d.])")
_PARTIAL_WORDS = re.compile(
    r"仍缺|还差|还剩|尚缺|未拿到|未夺|无\s*flag|没拿到|partial|仍\s*未\s*拿\s*到", re.I)
# 「入口」必须是**具名**的：`remaining_entry:` / 「下一面旗入口」这类标签。
# 只写「第二阶段 flag 在内部缓存节点（拿到壳之后从 10.0.181.144 去访问）」不算 ——
# 那是条件计划，不是这一片能立刻打的入口（001 就是这样停的）。
_ENTRY_LABEL = re.compile(
    r"(remaining[\s_]?entry|下一面旗?的?入口|下一面入口|下一阶段入口|第二面旗?的?入口|"
    r"下一个?\s*flag\s*的?入口)", re.I)
_REMAIN_LABEL = re.compile(
    r"(下一面|下一阶段|第二阶段|第二面|剩余\s*旗?|remaining[\s_]?entry|下一个?\s*flag|"
    r"flag\s*[2-9]|下一面\s*flag|下一步\s*(目标|入口))", re.I)
_ADDR = re.compile(
    r"https?://\S+|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b|"
    r"\b[a-z0-9][a-z0-9-]{1,30}(?:\.[a-z0-9-]{1,30}){1,3}\b|"
    r"/[\w.\-]+/[\w.\-/]+|\bport\s*:?\s*\d{2,5}\b|/\w+\.(?:php|jsp|aspx?)\b",
    re.I)
_JUDGE_WORDS = re.compile(
    r"判据|依据|CONFIRMED|已确认|已验证|证据|回执|命中|泄露|未授权|NOPASSWD|sudo|"
    r"版本|CVE-\d{4}|指纹|可写|可读|回显|未过滤|缺失|默认口令|弱口令", re.I)


def partial_state(text: str) -> tuple[int, int, str]:
    """这段交接是不是在说「拿了一部分旗」。返回 `(k, n, 原话)`；不是部分则为 `(0, 0, "")`。"""
    blob = str(text or "")
    if not blob:
        return 0, 0, ""
    pairs = [(int(m.group(1)), int(m.group(2)), m.group(0)) for m in _PARTIAL_NUM.finditer(blob)]
    for k, n, raw in pairs:
        if 0 < n and k < n:
            return k, n, raw
    if pairs:                                  # 写了完整的 k/n（k>=n）以数字为准，别看话术
        return 0, 0, ""
    hit = _PARTIAL_WORDS.search(blob)
    if hit:
        return 0, 2, hit.group(0)          # 只说"仍缺/未拿到"，n 未知，按 2 旗题的最小假设
    return 0, 0, ""


def _concrete(addr: str) -> bool:
    """算不算"能立刻打的地址"。

    - 主机部分是 `<端口>` / `{P}` 这类占位符 → 不算（那是下一步的草稿）；
      但 `http://10.0.0.5/api/fetch?url={P}` 这种**基址具体、只有参数是变量**的算；
    - `127.1` 这种缺段数字 → 不算（真要用就写全 `http://127.1:8080/`，别让人猜端口）。
    """
    a = str(addr or "").strip()
    if not a:
        return False
    core = re.sub(r"\{[^}]*\}|<[^>]*>", "", a).strip()
    m = re.match(r"(?i)^https?://([^/\s:]+)", core)
    host = m.group(1) if m else ""
    if host:
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            return True
        if re.fullmatch(r"[\d.]+", host):
            return False
        return bool(re.search(r"[a-z]", host, re.I))
    if re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b", core):
        return True
    if re.search(r"/[\w.\-]+/[\w.\-/]+|/\w+\.(?:php|jsp|aspx?)\b", core, re.I):
        return True
    return bool(re.search(r"\bport\s*:?\s*\d{2,5}\b", core, re.I))


def _first_addr(window: str) -> str:
    for m in _ADDR.finditer(window):
        if _concrete(m.group(0)):
            return m.group(0)
    return ""


def remaining_fields(text: str) -> tuple[str, str]:
    """返回交接里写下的 `(remaining_entry, remaining_judgement)`；缺哪个就是空串。"""
    blob = str(text or "")
    entry = ""
    # ① 具名标签（`remaining_entry:` / 「下一面旗入口」）后面跟着地址/路径
    for m in _ENTRY_LABEL.finditer(blob):
        window = blob[m.start(): m.start() + 220]
        if _first_addr(window):
            entry = window.split("\n")[0].strip()[:120]
            break
    # ② 「入口：<地址>」且这一行自己就提到 第二/剩余/仍缺/下一。
    #    只认短行：真交接里「现状」是一整段压成一行（600+ 字），在那种行长里
    #    "入口" 与 "未拿到" 同处一行纯属巧合，不能算写了下一面入口。
    if not entry:
        for line in blob.splitlines():
            if len(line.strip()) > 220:
                continue
            if not _first_addr(line) or not re.search(r"入口|entry|打点|落脚", line, re.I):
                continue
            if re.search(r"下一|第二|剩余|仍缺|还差|未拿", line):
                entry = line.strip()[:120]
                break
    judge = ""
    for line in blob.splitlines():
        if re.search(r"remaining[\s_]?judgement|判据[:：]", line, re.I):
            judge = line.strip()[:120]
            break
        if _JUDGE_WORDS.search(line) and len(line.strip()) >= 12:
            judge = line.strip()[:120]
            break
    return entry, judge


def partial_close_warning(text: str, ledger: dict | None = None) -> str:
    """k<n 收口时，`remaining_entry` / `remaining_judgement` 缺失就提醒。"""
    k, n, phrase = partial_state(text)
    if not n or k >= n:
        return ""
    entry, judge = remaining_fields(text)
    try:
        accepted = int((ledger or {}).get("accepted") or 0)
    except (TypeError, ValueError):
        accepted = 0
    if not phrase:
        phrase = f"{k}/{n}"
    elif accepted > k:
        k = accepted                          # 台账比交接新：以台账为准
    miss = []
    if not entry:
        miss.append("`remaining_entry`（下一面旗从哪个入口拿：地址/路径/端口/链式命令）")
    if not judge:
        miss.append("`remaining_judgement`（手里已经握着哪条判据，凭什么相信它在那儿）")
    if not miss:
        return ""
    return ("⚠ 部分旗收口（交接写的是「" + phrase + f"」，本题 {n} 面）：缺 " + "、".join(miss) + "。"
            "实测 T-Vuls 那轮四道 2 旗题全部停在 1/2 或 0/2，交接里只有「现状 + 恢复步骤」，"
            "下一片会话只能从零重建入口。收口时补两行即可：\n"
            "  - remaining_entry：例如 `GET http://H/api/fetch?url={P}` / `192.168.203.20:8080`；\n"
            "  - remaining_judgement：例如「relay 型 SSRF 已 CONFIRMED，内层 4096 截断但不影响读文本页」。\n"
            "只写「第二面旗未拿到」不算 —— 那只是把事实抄了一遍。")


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
    dedupe_s: float = 0.0,
) -> None:
    """追加一条回执。任何异常都吞掉 —— 账本是观测设施，不能反过来弄挂交旗。

    `dedupe_s > 0` 时，若上一条的身份（同值哈希 + 同 verdict）就在这么久以内，
    这次不写 —— 平台连续报错（网络抖动）不该把 200 条上限里的 accepted 挤掉。
    """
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
        if dedupe_s and rows:
            last = rows[-1]
            try:
                gap = row["ts"] - float(last.get("ts") or 0.0)
            except (TypeError, ValueError):
                gap = 1e9
            if (str(last.get("v") or "") == verdict
                    and str(last.get("h") or "") == row["h"] and gap < float(dedupe_s)):
                return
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


# ------------------------------------------------------ 记分牌对账（2026-12-31）
#
# 账本只记得住**经 `report_flag` 交出去的**回执。旗还有别的来路：平台侧提交、
# 上一片会话交的、人的手交、换箱前交的。这些面在账本里根本不存在，于是
# `summary_line` 说「已接受 6」，而平台记分牌是 9 —— 两边都不算错，错的是
# 没人指出这个差，读的人（模型或人）只能二选一，然后按错的那边做决定。
#
# 实测两种叫法都出现过：
#   「平台记分牌 0/9」+ 图上 ✓ +100  → 以为是换箱残留，其实旗是别的路径交的；
#   「账本 7 面」+ 记分牌 5 面     → 账本里有旧实例的值，差点按账本收工。
#
# 所以这里只做一件事：把两个数字摆在一起，说明缺的那几面**不是没拿到，是没记账**，
# 并指明以哪边为准。不改 `summary`、不动 `accepted_flags`、不伪造行。

def platform_correct(project: Any) -> int | None:
    """平台记分牌的「已接受面数」；项目里没有这个数就返回 None（不猜、不兜底）。"""
    cfg = _cfg_of(project)
    for src in (cfg.get("benchmark"), cfg):
        if not isinstance(src, dict):
            continue
        raw = src.get("correct_flag_count")
        if raw is None or isinstance(raw, bool):
            continue
        try:
            val = int(raw)
        except (TypeError, ValueError):
            continue
        if val >= 0:
            return val
    return None


def _observed_pending(project: Any, cfg: dict, project_id: str = "") -> list[dict]:
    """账本里没有、但工具输出里出现过的候选值（哈希 + 来处）。取不到就返回空列表。"""
    pid = str(project_id or "")
    if not pid and isinstance(project, dict):
        pid = str(project.get("id") or "")
    if not pid:
        return []
    try:
        from .engine import flag_seen

        known = {str(r.get("h") or "") for r in entries(cfg)}
        return flag_seen.pending(pid, known)
    except Exception:
        return []


def reconcile(project: Any, *, platform: int | None = None, project_id: str = "") -> str:
    """账本 accepted 与平台记分牌对不上时，返回一句说明；对得上（或没数据）返回空串。

    平台多出来的那几面，账本**补不出是哪一面**（它们没经过 `report_flag`）。能补的是
    另一类证据：工具输出里出现过、却从没交过的候选值（`engine/flag_seen.py` 记的哈希）。
    有就点名让它去核对原文；没有就直说"这轮没有能补的料"，别让人以为还有暗账。
    """
    pc = platform_correct(project) if platform is None else platform
    if pc is None:
        return ""
    try:
        pc = int(pc)
    except (TypeError, ValueError):
        return ""
    acc = int(summary(project).get("accepted") or 0)
    if pc > acc:
        gap = pc - acc
        msg = (f"⚠ 口径不一致：平台记分牌 **{pc} 面**已接受，本地账本只有 **{acc} 面**。"
               f"差的 {gap} 面不是没拿到，是**没记账**（平台侧交的 / 上一片会话交的 / 换箱前交的）。"
               "后果：账本里的「面」清单不完整，**不能拿它去排除还没打的面**。"
               "先从记分牌取「还缺哪几面」，再决定往哪打；以后交旗务必带 `node_key`，账本才补得回来。")
        cfg = _cfg_of(project)
        # 差距里能对上账的部分：判过重复的面（平台早就有了）+ 平台报错的面（重交就能补）。
        rows = entries(cfg)
        dup_surfaces = {str(r.get("surface") or "").strip() for r in rows
                        if str(r.get("v") or "") == "duplicate" and str(r.get("surface") or "").strip()}
        err_surfaces = {str(r.get("surface") or "").strip() for r in rows
                        if str(r.get("v") or "") == "error" and str(r.get("surface") or "").strip()}
        explained = dup_surfaces | err_surfaces
        if explained:
            dup_n, err_n = len(dup_surfaces), len(err_surfaces)
            left = max(0, gap - len(explained))
            bits = []
            if dup_n:
                bits.append(f"判过重复的 {dup_n} 面（平台早就有了，**别再打**）")
            if err_n:
                bits.append(f"平台报错的 {err_n} 面（**重交一次**就能补上账）")
            msg += ("\n对账：差的 %d 面里有 %d 面在账本里留过痕迹 —— %s；"
                    % (gap, len(explained), "；".join(bits)))
            if left:
                msg += f"剩下 {left} 面没有任何痕迹，只能靠自己打出来。"
        cand = _observed_pending(project, cfg, project_id)
        if cand:
            names = "、".join(
                f"`{c['h']}`" + (f"（{c['where']}）" if c.get("where") else "") for c in cand)
            msg += (f"\n补料：另有 **{len(cand)} 个候选值**在工具输出里出现过、却从没交过（哈希 {names}）——"
                    "它们很可能就是差的那几面。原文就在 `flag_hits` 与 raw 文件里：**先核对、再交**，"
                    "别照着哈希猜，也别为了对齐数字去补写账本行。")
        else:
            msg += ("\n补料：这一轮没有记录到未交的候选值（工具输出里没出现像旗的串），"
                    "差的那几面只能靠平台回执 —— 别自己编一个值去试。")
        return msg
    if acc > pc:
        return (f"⚠ 口径不一致：本地账本 **{acc} 面** accepted，平台记分牌只有 **{pc} 面**。"
                "账本里混进了旧实例/已被重置的值。**以记分牌为准** —— "
                "不要按账本判满分、写收尾或跳过还没拿的面；先拉一次平台状态再说话。")
    return ""


# ------------------------------------------------------ 换箱重打（2026-12-24）
#
# T-Vuls 那轮 22 分钟处换箱（`instance_epoch` 变了）：账本里上一实例的 accepted 全部作废，
# 但"作废"不等于"要重走全链"。实测的浪费有两种：
#   - 把旧值直接复交（判错 + 污染错旗账本）；
#   - 从入口把整条链重打一遍（明明壳/令牌还在，一发就能验回来）。
# 这里只补一句"先一发验证、别重走全链"，与 `engine/state_loss.py` 分工：
# 那条靠"文件读不到了"这个**信号**触发，讲的是"别信旧值"；这条靠 **epoch 变化**触发，
# 讲的是"旧值作废之后怎么以最低成本接上"。

def epoch_note(project: Any) -> str:
    """换箱（`instance_epoch` 变了 / 被清零）时返回一句"先一发验证、别重走全链"；否则空串。

    判据只用两个已有的东西：账本行上的 `epoch` 与配置里的 `flag_epoch_cleared`。
    没有 epoch 概念的项目（老库/非托管局）一律返回空串 —— 不猜。
    """
    cfg = _cfg_of(project)
    epoch = _epoch_of(cfg)
    if epoch is None:
        return ""
    rows = entries(cfg)
    stale = [r for r in rows if "epoch" in r and r.get("epoch") != epoch]
    cleared = bool(cfg.get("flag_epoch_cleared"))
    if not stale and not cleared:
        return ""
    if stale:
        head = (f"⚠ 换箱重打：账本里有 **{len(stale)} 条**上一实例的回执（当前 epoch={epoch}），"
                "这些值平台已经不认。")
    else:
        head = (f"⚠ 换箱重打：本题的账本在换箱时被清零（当前 epoch={epoch}），"
                "上一实例的进度一律作废。")
    return (head
            + "**不要重走全链**：先用**一发**验证旧立足点/旧入口还在不在"
            "（入口打一次指纹、壳上跑一条 `id` 或 `ls`），在就从上次的断点直取；"
            "不在才从入口重来。旧值不要直接复交 —— 会被判错，还会污染错旗账本。")


__all__ = ["LEDGER_KEY", "MAX_ENTRIES", "VERDICTS", "SURFACE_MAX", "value_hash",
           "looks_like_extraction_artifact", "closing_claim_warning", "partial_state",
           "remaining_fields", "partial_close_warning", "surface_of", "entries",
           "record", "summary", "summary_line", "platform_correct", "reconcile",
           "epoch_note"]
