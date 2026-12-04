"""证据收据（P80）：工具输出按内容哈希落盘，重复出现就地折叠。

## 为什么（两件事一起解决）

1. **重复输出烧上下文**。我们实测过：42,263 次工具调用里 24.2% 是重复的，单个 URL 被打了
   246 次。模型把同一条输出又读一遍，除了占上下文没有任何信息增益。
   rui-ctf-agent 的做法是"内容寻址的证据收据 + 片内折叠"（Folio 2611.16627：
   三层记录 —— 模型笔记 / 运行时清单 / 原始记录，用代码折叠并留着找回的把手；
   75 题解出 66 道，模型自己写摘要压缩的只解出 54 道）。
2. **旗闸门/证据锚要能回查"工具输出里到底出现过什么"**。我们现在只留最近 120 条
   `tool_result` 事件 + 最近 60 个 raw 文件，长题里会被挤出窗口。收据是内容寻址的，
   不会被窗口挤掉。

## 形态

`<workspace>/evidence/<sha前2位>/<sha>.txt`（相对工作区，所以 `read_file` 直接能读）。
每次输出在工具返回里带一个把手：`[ev:ab12cd34 evidence/ab/ab12cd34….txt（812B）]`。
同一内容第二次出现时，用把手 + 前 240 字替换整段输出，并注明"第 N 次完全相同"。

哈希按**规范化后**的文本算：去 ANSI、去行尾空白、折叠多空白，避免"只因时间戳/空格
不同"被当成新输出（那样折叠永远不生效）。
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

MAX_BYTES = 4 * 1024 * 1024
FOLD_HEAD = 240
FOLD_MIN_LEN = 400
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_WS_RE = re.compile(r"[ \t]+")


# 输出里天然会变的位：命令耗时、HTTP Date、我们自己的把手。
# 不归一化的话同一份输出永远算不出同一个哈希，"重复输出折叠"等于没做
# （实测：同一命令跑两遍，只差 `exit_code=0  0.06s` / `0.05s`）。
_VOLATILE = (
    (re.compile(r"(exit_code=\d+\s+)[\d.]+s"), r"\1<t>"),
    (re.compile(r"(?m)^(Date|date|Server-Timing|X-Request-Id|X-Trace-Id|X-Timestamp):.*$"),
     r"\1: <t>"),
    (re.compile(r"\[ev:[0-9a-fA-F]{6,}(?:\s[^\]]*)?\]"), ""),
    (re.compile(r"(耗时|用时|duration)[=:：]\s*[\d.]+\s*(?:s|秒)"), r"\1 <t>"),
)


def _norm(text: str) -> str:
    s = _ANSI_RE.sub("", str(text or ""))
    s = "\n".join(line.rstrip() for line in s.splitlines())
    for pat, rep in _VOLATILE:
        s = pat.sub(rep, s)
    return _WS_RE.sub(" ", s).strip()


def evidence_dir(workspace: str) -> Path:
    return Path(workspace or ".") / "evidence"


def sha_of(text: str) -> str:
    return hashlib.sha256(_norm(text).encode("utf-8", "replace")).hexdigest()


def save(workspace: str, text: str) -> dict:
    """落盘（同内容不重写）。返回 {sha, rel, size, reused}。"""
    raw = str(text or "")
    sha = sha_of(raw)
    rel = f"evidence/{sha[:2]}/{sha}.txt"
    p = Path(workspace or ".") / rel
    size = len(raw.encode("utf-8", "replace"))
    if p.is_file():
        return {"sha": sha, "rel": rel, "size": size, "reused": True}
    if size > MAX_BYTES:
        return {"sha": sha, "rel": "", "size": size, "reused": False}
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(raw, encoding="utf-8", errors="replace")
        tmp.replace(p)
    except Exception:
        return {"sha": sha, "rel": "", "size": size, "reused": False}
    return {"sha": sha, "rel": rel, "size": size, "reused": False}


def resolve(workspace: str, ref: str) -> Path | None:
    """把 `ev:<sha>` / `<sha12>` / `evidence/...txt` 解析成实际文件。"""
    raw = str(ref or "").strip()
    if not raw:
        return None
    base = Path(workspace or ".")
    for prefix in ("ev:", "evidence:"):
        if raw.lower().startswith(prefix):
            raw = raw[len(prefix):].strip()
            break
    cand = base / raw
    if cand.is_file():
        return cand
    # 当作 sha 前缀
    sha = re.sub(r"[^0-9a-fA-F]", "", raw)[:64].lower()
    if len(sha) >= 6:
        d = evidence_dir(workspace) / sha[:2]
        if d.is_dir():
            for p in sorted(d.iterdir()):
                if p.is_file() and p.name.startswith(sha):
                    return p
    return None


def read(workspace: str, ref: str, *, offset: int = 1, limit: int = 400) -> str:
    """按 sha/路径回读（带行号，格式与 read_file 一致）。"""
    p = resolve(workspace, ref)
    if p is None:
        return ""
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return ""
    off = max(1, int(offset or 1))
    lim = max(1, min(2000, int(limit or 400)))
    chunk = lines[off - 1: off - 1 + lim]
    head = f"{p}（证据收据）共 {len(lines)} 行，显示 {off}-{off + len(chunk) - 1}"
    body = "\n".join(f"{off + i:5d}\t{ln}" for i, ln in enumerate(chunk))
    return f"{head}\n{body}"


def marker(rec: dict) -> str:
    if not rec or not rec.get("sha"):
        return ""
    sha = str(rec["sha"])[:12]
    rel = rec.get("rel") or ""
    size = rec.get("size") or 0
    if rel:
        return f"[ev:{sha} {rel}（{size}B）]"
    return f"[ev:{sha}]"


def fold(text: str, rec: dict, seen: int) -> str:
    """同一内容第 N(>=2) 次出现：用把手 + 开头替换整段。"""
    raw = str(text or "")
    if seen < 2 or len(raw) < FOLD_MIN_LEN or not rec.get("rel"):
        return raw
    head = raw[:FOLD_HEAD].rstrip()
    return (f"（这段输出与本片前面第 {seen} 次完全相同，已折叠以省上下文；"
            f"完整原文：{rec['rel']}，需要细节用 read_file 读）\n"
            f"{head}…\n{marker(rec)}")
