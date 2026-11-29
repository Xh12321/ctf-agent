"""P47 回归：重复命令去重 + 无效扫描即停 + 收官换通道（2026-11-29）。

实测：
- 32 号题 447 次 run_cmd 里只有 126 种（约 72% 重复）；
- 23 号题 882 条路径扫描全 308，完全无效；
- 01/08/23 已 RCE/注入/SSRF 却没读 flag。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.cmdcache import CmdCache, cache_key, is_readonly  # noqa: E402
from backend.ctfagent.agents.scanstop import scan_futility_note  # noqa: E402
from backend.ctfagent.objective import flag_closure_block  # noqa: E402


def test_readonly_detection():
    assert is_readonly("curl -s http://x/")
    assert is_readonly("ls -la /tmp")
    assert not is_readonly("echo x > /tmp/a")
    assert not is_readonly("rm -f /tmp/a")
    assert not is_readonly("curl -X POST -d 'a=1' http://x/")  # 写操作不缓存


def test_cache_roundtrip():
    c = CmdCache()
    k = cache_key("curl -s http://x/", "/ws")
    assert c.get(k) is None
    c.put(k, {"text": "ok"})
    assert c.get(k)["text"] == "ok"


def test_scan_futility():
    cmd = "ffuf -u http://x/FUZZ -w words.txt"
    bad = "\n".join(["/a 404", "/b 404", "/c 404"] * 10)
    assert "无效扫描" in scan_futility_note(cmd, bad)
    good = "\n".join(["/a 404", "/admin 200", "/b 404"] * 10)
    assert scan_futility_note(cmd, good) == ""
    assert scan_futility_note("ls -la", bad) == ""


def test_closure_tells_switch_channel():
    g = {"nodes": [{"type": "foothold", "severity": "critical"}]}
    s = flag_closure_block({"config": {"flag_count": 1}}, g, 0)
    assert "如果第一轮没读到" in s
    assert "换下一个已知漏洞" in s
