"""记账不吃动手预算（2026-12-24）：读台账不是子弹。

素材：T-Vuls 2026-12-08 那一轮，lead 预算 2 次/回合，`本回合你自己动手的预算（2 次）已经用完`
出现 45 次；004 的开局两次 `run_cmd` 用在「读 FINDINGS.md / 盘工具链」上，整回合只剩 delegate。

这里钉的是**边界**：哪些读法豁免、哪些律不豁免（宁可漏，不可放）。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine.lead_budget import is_bookkeeping  # noqa: E402


def _cmd(command: str):
    return {"command": command}


# ---------------------------------------------------------------- 豁免

def test_reading_the_shared_ledger_is_free():
    assert is_bookkeeping("run_cmd", _cmd("cat FINDINGS.md"))
    assert is_bookkeeping("run_cmd", _cmd("sed -n '1,120p' FINDINGS.md"))
    assert is_bookkeeping("run_cmd", _cmd("grep -n CONFIRMED workspace/FINDINGS.md"))
    assert is_bookkeeping("run_cmd", _cmd("cat BRIEF.md chain.json"))
    assert is_bookkeeping("run_cmd", _cmd("cat .leases.json && grep -n CONFIRMED BRIEF.md"))
    assert is_bookkeeping("run_cmd", _cmd("ls"))
    assert is_bookkeeping("run_cmd", _cmd("ls tools | head"))
    assert is_bookkeeping("run_cmd", _cmd("cat raw/raw-50537932.txt"))
    assert is_bookkeeping("run_cmd", _cmd("cat workspace/post-exploit/creds_10.0.0.9.json"))


# ---------------------------------------------------------------- 不豁免

def test_target_touching_commands_always_count():
    assert not is_bookkeeping("run_cmd", _cmd("cat FINDINGS.md; curl -s http://10.0.0.9/"))
    assert not is_bookkeeping("run_cmd", _cmd("curl -s http://10.0.181.145:8080/api/diag?path=/healthz"))
    assert not is_bookkeeping("run_cmd", _cmd("nmap -p9000 10.0.181.145"))
    assert not is_bookkeeping("run_cmd", _cmd("ssh player@10.0.181.145"))
    assert not is_bookkeeping("run_cmd", _cmd("ffuf -u http://10.0.0.9/FUZZ -w list.txt"))


def test_reading_outside_the_workspace_is_not_free():
    # 踩点用的系统文件读取不算记账（它可能是攻击面信息）
    assert not is_bookkeeping("run_cmd", _cmd("cat /etc/passwd"))
    assert not is_bookkeeping("run_cmd", _cmd("ls /usr/share/wordlists"))


def test_non_read_commands_and_other_tools_never_exempt():
    assert not is_bookkeeping("run_cmd", _cmd("python3 tools/webprobe/fastcgi.py baseline 10.0.0.9:9000"))
    assert not is_bookkeeping("run_cmd", _cmd("bash diagfuzz.py"))
    assert not is_bookkeeping("run_cmd", _cmd(""))
    assert not is_bookkeeping("http_request", _cmd("cat FINDINGS.md"))     # 名字不对就不豁免
    assert not is_bookkeeping("run_cmd", {})                               # 没有 command
    assert not is_bookkeeping("run_cmd", None)
