"""lead 的动手预算记账：读台账不算动手。

## 为什么（T-Vuls 2026-12-08 那一轮，96 份 self-log）

那轮 lead 的预算是 **每回合 2 次动手**（`lead_tool_budget_per_turn=2`），硬停原话出现 45 次：
`⛔ 本回合你自己动手的预算（2 次）已经用完`。

问题不在预算小，而在**预算被记账动作吃掉**：

- 004 的 lead 开局两次 `run_cmd` 用在「读 FINDINGS.md / 盘工具链」上，这一回合就没子弹了，
  只能 delegate；下一回合又来一遍。worker 那边刚把 `diagfuzz.py` 发出去就断，
  整题静默 8 分 47 秒（参照解的制胜一步就是这么没的）。
- 同理工人 12 次预算里，`read_file` 回读被摘要筛掉的原始输出占 96 次（read_file 的 47%）。

所以这条闸只做一件窄事：**只读本地台账/簿记文件的 `run_cmd` 不计入动手预算**。
它不打目标、不产生攻击面信息，把它记成"动手"等于用子弹换纸笔。

## 边界（宁可漏，不可放）

- 只认 `run_cmd`，且命令必须以只读动词开头（cat/head/tail/sed/grep/ls/find/wc/stat…）。
- 命令里出现任何打目标的迹象（curl/wget/nc/nmap/ssh/ffuf…、`http(s)://`）就不是记账。
- 只读文件要么是簿记文件（FINDINGS.md / BRIEF.md / chain.json / .leases.json / shells.json…），
  要么是工作区内的相对路径；`cat /etc/passwd` 这种不豁免（它可能是踩点）。
"""
from __future__ import annotations

import re
from typing import Any

_READ_VERB = re.compile(
    r"^\s*(?:sudo\s+)?(?:cat|head|tail|sed|grep|rg|wc|ls|find|stat|file|tree|du|md5sum|sha1sum|sha256sum|jq|awk)\b"
)
_TARGET_TOUCH = re.compile(
    r"\b(?:curl|wget|nc|ncat|nmap|masscan|ssh|scp|socat|ffuf|feroxbuster|dirsearch|gobuster|hydra|sqlmap|nikto|whatweb)\b"
    r"|https?://",
    re.I,
)
_BOOK_FILE = re.compile(
    r"(FINDINGS\.md|BRIEF\.md|chain\.json|\.leases\.json|shells\.json|handoff|CAPABILITIES\.md|"
    r"方法卡|creds?_[A-Za-z0-9_.-]*\.json|workspace/\.agents/|/\.agents/)",
    re.I,
)
_LOCAL_ONLY = re.compile(r"(?:^|\s)(?:\./|workspace/|raw/|work/|post-exploit/|evidence/|\.agents/|notes?/)")
_PLAIN_LIST = re.compile(r"^\s*(?:sudo\s+)?(?:ls|tree|du|wc)\b")
# 绝对路径只豁免两处：工作区、/tmp。`ls /usr/share/wordlists`、`cat /etc/passwd` 不豁免。
_ABS = re.compile(r"(?<![\w.-])(/[A-Za-z0-9_./-]+)")
_ABS_OK_PREFIX = ("/opt/ctf-agent/backend/data/workspaces", "/tmp/")


def _abs_inside(cmd: str) -> bool:
    for m in _ABS.finditer(cmd):
        path = m.group(1)
        if any(path.startswith(p) for p in _ABS_OK_PREFIX):
            continue
        return False
    return True


def is_bookkeeping(name: str, args: dict[str, Any] | None = None) -> bool:
    """这次工具调用是不是「只读本地簿记」——是的话不该吃 lead 的动手预算。"""
    if str(name or "") != "run_cmd":
        return False
    cmd = " ".join(str((args or {}).get("command") or "").split())
    if not cmd:
        return False
    if not _READ_VERB.match(cmd):
        return False
    if _TARGET_TOUCH.search(cmd):
        return False
    if _BOOK_FILE.search(cmd):
        return True
    if _PLAIN_LIST.match(cmd):
        return _abs_inside(cmd)
    return bool(_LOCAL_ONLY.search(cmd))


__all__ = ["is_bookkeeping"]
