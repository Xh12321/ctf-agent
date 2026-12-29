"""方法卡（P78）：把"查到的打法"变成**经过代码验收**的可执行条目。

## 为什么（rui-ctf-agent 的 research 验收，反过来给我们用）

我们的问题是"模型不查库"（上一轮实测 1369 次工具调用里 `kb_search` 0 次），
现在有了 `vuln_search`，但又出现第二个问题：**查回来的东西不一定是能用的**——
索引里 90% 是"某产品某版本的漏洞描述"，真正对题的往往是其中一行命令。
rui 的做法是专门一个研究员角色查库、再把结果**对着靶标核对**，由代码验收后才准
进任务书：只要具体可执行的；标了"已核对"的必须给工具返回原话；给了 PoC 路径的
路径必须存在；去重、限条数；交不上合格的就什么都不带。
依据 CRAKEN 2505.17107：知识注入给小量、对题、经核对的（21.0%），
不挑拣地混着塞只剩 15.5%，且 72.7% 的生成内容没通过幻觉校验。

我们不做"新角色"，把**验收闸 + 卡片存储 + 注入**做出来：
任何角色查到可执行的打法都可以交（`submit_methods`），代码验收后存成方法卡，
下一回合起所有角色都能在指令里看到（含 PoC 路径）。

## 存储

`<workspace>/methods.json`（一题一份，原子写）。条目：
`{title, applies, steps[], poc, verified, quote, source, ts}`（旧卡没有 applies 时按空串处理）
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

MAX_CARDS = 12
MAX_STEPS_PER_CARD = 6
MAX_TITLE = 80
MAX_STEP = 300
MAX_APPLIES = 300
MIN_TITLE = 4

# "具体可执行"的判据：命令 / URL / 参数 / 路径 / k=v 之一。
_CONCRETE_RE = re.compile(
    r"(?:^|[\s`'\"])(?:curl|wget|python3?|bash|sh|nmap|nc|ncat|ffuf|gobuster|dirsearch|"
    r"sqlmap|hydra|ssh|mysql|psql|redis-cli|openssl|java|jar|perl|ruby|node|php|gdb|"
    r"objdump|readelf|jadx|frida|mitmproxy|impacket|evil-winrm|checksec|r2|radare2|"
    r"ROPgadget|ropper|sage|tshark|binwalk|steghide|zsteg|foremost|bkcrack|exiftool|"
    r"pwntools|z3|angr|ghidra|uncompyle6|apktool)\b"
    r"|https?://|\bfile://|\bgopher://|--[a-z][a-z0-9-]{1,}"
    r"|[A-Za-z_][A-Za-z0-9_]{1,}=\S|(?:^|\s)/[A-Za-z0-9_.\-]+/",
    re.I,
)
_SQUASH_RE = re.compile(r"\s+")


def _squash(s: str) -> str:
    return _SQUASH_RE.sub(" ", str(s or "")).strip()


def _norm_title(s: str) -> str:
    return _squash(str(s or "")).lower().replace(" ", "")


def methods_path(workspace: str) -> Path:
    return Path(workspace or ".") / "methods.json"


def load(workspace: str) -> list[dict]:
    p = methods_path(workspace)
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8") or "[]")
    except Exception:
        return []
    return data if isinstance(data, list) else []


def _save(workspace: str, items: list[dict]) -> None:
    p = methods_path(workspace)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(items[-MAX_CARDS:], ensure_ascii=False, indent=1),
                       encoding="utf-8")
        tmp.replace(p)
    except Exception:
        pass


def _as_steps(raw) -> list[str]:
    if isinstance(raw, str):
        parts = [x.strip(" -*\t") for x in re.split(r"[\n\r]+", raw)]
    elif isinstance(raw, (list, tuple)):
        parts = [str(x).strip(" -*\t") for x in raw]
    else:
        return []
    return [p[:MAX_STEP] for p in parts if p][:MAX_STEPS_PER_CARD]


def _poi_exists(poc: str, workspace: str = "") -> tuple[bool, str]:
    """PoC 路径必须真实存在：工作区相对、仓库相对或绝对路径。"""
    raw = str(poc or "").strip()
    if not raw:
        return True, ""
    try:
        p = Path(raw)
        candidates = [p] if p.is_absolute() else [
            Path(workspace) / p if workspace else p,
            Path(__file__).resolve().parents[2] / p,
        ]
        for candidate in candidates:
            if candidate.exists():
                return True, str(candidate)
        return False, str(candidates[0])
    except Exception:
        return False, raw


def validate(items, *, quote_blob: str = "", workspace: str = "") -> tuple[list[dict], list[dict]]:
    """逐条验收。返回 (accepted, rejected)。rejected 里带 reason，便于回给模型。"""
    accepted: list[dict] = []
    rejected: list[dict] = []
    for raw in items or []:
        if not isinstance(raw, dict):
            rejected.append({"title": "(非对象)", "reason": "条目必须是对象"})
            continue
        title = _squash(raw.get("title") or "")[:MAX_TITLE]
        steps = _as_steps(raw.get("steps"))
        if len(title) < MIN_TITLE:
            rejected.append({"title": title, "reason": "标题太短（写清这是什么打法）"})
            continue
        if not steps:
            rejected.append({"title": title, "reason": "没有步骤（至少要一行命令/请求）"})
            continue
        concrete = [s for s in steps if _CONCRETE_RE.search(s)]
        if not concrete:
            rejected.append({"title": title,
                             "reason": "全是空泛描述，没有可执行内容（命令/URL/参数/路径/k=v）"})
            continue
        verified = bool(raw.get("verified"))
        quote = _squash(raw.get("quote") or "")
        downgrade = ""
        if verified:
            # 2026-12-24（T-Vuls F12）：verified 对不上**不整条退回**，降级成"未核对"照收。
            # 实测研究院 7 次 submit_methods 一条都没进卡，自述
            # "0 cards accepted due to verified quote mismatch（引文来自 read_file 而非工具返回）"——
            # 一个可以降级的字段把整张卡连同步骤一起废掉了。
            if len(quote) < 12:
                downgrade = "标了已核对却没给核对时的原话（quote），按未核对收下"
            elif not quote_blob:
                downgrade = "当前读不到工具输出，无法确认核对过程，按未核对收下"
            elif quote[:200] not in _squash(quote_blob):
                downgrade = ("quote 对不上任何工具返回（数了 read_file/kb 的引文？），按未核对收下 —— "
                             "下次把原话直接从工具返回里复制（含 stderr/响应体/文件内容）")
            if downgrade:
                verified = False
        ok_poc, resolved = _poi_exists(str(raw.get("poc") or ""), workspace)
        if not ok_poc:
            rejected.append({"title": title, "reason": f"PoC 路径不存在：{resolved}"})
            continue
        card = {
            "title": title,
            "applies": _squash(raw.get("applies") or "")[:MAX_APPLIES],
            "steps": steps,
            "poc": resolved if raw.get("poc") else "",
            "verified": verified,
            "quote": quote[:300],
            "source": _squash(raw.get("source") or "")[:40],
            "ts": time.time(),
        }
        if downgrade:
            card["downgraded"] = downgrade
        accepted.append(card)
    return accepted, rejected


def add(workspace: str, items, *, quote_blob: str = "") -> dict:
    """验收 + 去重 + 落盘。返回 {accepted:[...], rejected:[{title,reason}], existing:[...]}。"""
    accepted, rejected = validate(items, quote_blob=quote_blob, workspace=workspace)
    cur = load(workspace)
    seen = {_norm_title(c.get("title")) for c in cur}
    added: list[dict] = []
    dup: list[str] = []
    for item in accepted:
        key = _norm_title(item["title"])
        if key in seen:
            dup.append(item["title"])
            continue
        seen.add(key)
        added.append(item)
    if len(cur) + len(added) > MAX_CARDS:
        keep_new = added[-(MAX_CARDS - min(len(cur), MAX_CARDS // 2)):]
        cur = cur[-(MAX_CARDS - len(keep_new)):]
        added = keep_new
    if added:
        _save(workspace, cur + added)
    return {"accepted": added, "rejected": rejected, "existing": dup,
            "total": len(load(workspace))}


def render(workspace: str, *, limit: int = 5, max_chars: int = 1200) -> str:
    """渲染成提示词里的一段（新的在前；已验证优先）。"""
    cards = load(workspace)
    if not cards:
        return ""
    cards = sorted(cards, key=lambda c: (bool(c.get("verified")), float(c.get("ts") or 0)),
                   reverse=True)[:limit]
    lines = ["【方法卡（代码验收过的，可直接照抄；路径都是本地真实文件）】"]
    for c in cards:
        mark = "已核对" if c.get("verified") else "未核对"
        lines.append(f"· {c.get('title')}  [{mark}]")
        applies = _squash(c.get("applies") or "")[:MAX_APPLIES]
        if applies:
            lines.append(f"  依据/前提：{applies}")
        for s in (c.get("steps") or [])[:3]:
            lines.append(f"  - {s}")
        if c.get("poc"):
            lines.append(f"  PoC/原文：{c.get('poc')}（用 read_file 读）")
    text = "\n".join(lines)
    return text[:max_chars]


def stats(workspace: str) -> dict:
    cards = load(workspace)
    return {"total": len(cards), "verified": sum(1 for c in cards if c.get("verified"))}
