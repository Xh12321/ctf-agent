"""扫描无效即停提示（P47-2）。

实测：23 号题 882 条路径扫描全带尾斜杠、全 308，完全无效；
35 号题全站路由枚举也没产出。这类扫描继续跑只会烧时间。

本模块在命令输出里识别「无效扫描」并给出明确停止建议。
"""
from __future__ import annotations

import re

_SCAN_RE = re.compile(r"\b(ffuf|gobuster|dirsearch|dirb|wfuzz|feroxbuster|nmap|masscan)\b", re.I)
_STATUS_RE = re.compile(r"\b(\d{3})\b")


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
