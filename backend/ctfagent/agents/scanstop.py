"""扫描两侧的纪律：无效扫描即停（P47-2）+ 枚举空转别结案（P50）。

## 无效扫描即停（P47-2）

实测：23 号题 882 条路径扫描全带尾斜杠、全 308，完全无效；
35 号题全站路由枚举也没产出。这类扫描继续跑只会烧时间。

## 枚举空转别结案（P50）

实测（2026-11-29 新轮 `p_452b517088f5`）：模型写了正确的 `scan_archive2.py`
（扫 `/order/{id}/archive`，非 404 即候选），但只扫 `300000-300600`，
输出 `scan done` 零命中，就判定「越权面是死路」。赢家订单 `300682`
差 82 个号在范围外 —— 老轮扫到 `301000` 才捞到。

两侧合起来才是完整纪律：**扫到全 404 要停，扫完零命中不能当否定证据**。
"""
from __future__ import annotations

import re

_SCAN_RE = re.compile(r"\b(ffuf|gobuster|dirsearch|dirb|wfuzz|feroxbuster|nmap|masscan)\b", re.I)
_STATUS_RE = re.compile(r"\b(\d{3})\b")

_SEQ_RE = re.compile(r"seq\s+(\d{1,9})\s+(\d{1,9})")
_BRACE_RE = re.compile(r"\{(\d{1,9})\.\.(\d{1,9})\}")
# `python3 scan_archive2.py 300000 300600` 这类脚本扫描：两个大数当区间参数
_TWO_NUM_RE = re.compile(r"\b(\d{4,9})\s+(\d{4,9})\b")
_HTTP_HINT_RE = re.compile(
    r"(?:https?://|curl\b|urlopen|requests\.|http\.client|\bscan|sweep|enum|archive|receipt|order)",
    re.I,
)
_HIT_RE = re.compile(r"(?:\b200\b|\b201\b|\bHIT|FOUND|found|flag\{)", re.I)
_MIN_SPAN = 50


def scan_futility_note(command: str, stdout: str) -> str:
    """无效扫描时返回提示；否则空串。"""
    if not _SCAN_RE.search(str(command or "")):
        return ""
    text = str(stdout or "")
    if len(text) < 200:
        return ""
    codes = _STATUS_RE.findall(text)
    if len(codes) < 10:
        return ""
    good = sum(1 for c in codes if c in ("200", "201", "204", "301", "302", "307", "401", "403"))
    bad = sum(1 for c in codes if c in ("404", "400", "500"))
    # 大量 404/400/500 且几乎无有效状态码 → 判定无效
    if bad >= 10 and good / max(1, len(codes)) < 0.05:
        return (
            "\n【无效扫描】当前输出几乎全是 404/400/500，没有有效入口。"
            "请**停止这条扫描**，改用已有漏洞/已知路径做定向验证，"
            "或检查词表/尾斜杠/主机头是否正确。不要继续跑完整个词表。"
        )
    return ""


def _range_of(command: str) -> tuple[int, int] | None:
    text = str(command or "")
    if not _HTTP_HINT_RE.search(text):
        return None
    m = _SEQ_RE.search(text) or _BRACE_RE.search(text)
    if m:
        lo, hi = int(m.group(1)), int(m.group(2))
        return (lo, hi) if hi > lo else (hi, lo)
    for cand in _TWO_NUM_RE.finditer(text):
        lo, hi = int(cand.group(1)), int(cand.group(2))
        if hi - lo >= _MIN_SPAN:
            return lo, hi
    return None


def sweep_gap_note(command: str, stdout: str, *, state: set | None = None) -> str:
    """ID 区间扫描零命中 → 返回「扩段/换端点」提示；否则空串。

    `state` 用来避免同一个区间反复提示（调用方按项目保存一个 set）。
    """
    rng = _range_of(command)
    if not rng:
        return ""
    lo, hi = rng
    if hi - lo < _MIN_SPAN:
        return ""
    text = str(stdout or "")
    if len(text) > 4000:          # 输出很多说明扫到了东西，交给上层判断
        return ""
    if _HIT_RE.search(text):      # 有命中特征，不提示
        return ""
    key = f"{lo}-{hi}"
    if state is not None:
        if key in state:
            return ""
        state.add(key)
    return (
        f"\n【枚举空转 · 别结案】本次扫的是 ID 区间 {lo}-{hi}，零命中。"
        f"某段全空**只说明这段没有对象**，不说明没有别人的对象："
        f"① 先把区间往上扩一段（如 {hi + 1}-{hi + 1000}）再扫；"
        f"② 同族端点（archive/receipt/detail/invoice/print）分别试；"
        f"③ 不要据此把整个越权/对象面标成死路。"
    )
