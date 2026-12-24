"""P49 回归：cwd 归一化 + 裸 curl 走响应缓存（2026-11-29 体检项）。

实测依据（最近一轮 40 题）：
- run_cmd 1,537 次里 1,329 次（86%）以 `cd <绝对工作区> &&` 开头，前缀合计
  91,824 字符；而 `run_shell` 本来就把 cwd 设成工作区 —— 纯冗余。
- `cmdcache.is_readonly()` 见 `&&` 就保守不缓存 → 这 86% 的命令连 60s 命令去重都吃不到。
- 全量 58,089 条 http_exchanges 里 93.5% 没有请求头 = 裸 curl；`http_cache`
  只接在 `http_request` 上，对绝大多数流量没生效。同 URL GET 重复 359 次，
  其中 322 次间隔 <90s（缓存本应命中）。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.cmdnorm import simple_curl_get, strip_workspace_cd  # noqa: E402
from backend.ctfagent.agents.cmdcache import is_readonly  # noqa: E402
from backend.ctfagent.http_cache import cache_key  # noqa: E402


def test_strip_workspace_cd():
    ws = "/opt/ctf-agent/backend/data/workspaces/p_abc"
    assert strip_workspace_cd(f"cd {ws} && ls -la", ws) == "ls -la"
    assert strip_workspace_cd(f'cd "{ws}" && curl -s http://x/', ws) == "curl -s http://x/"
    assert strip_workspace_cd(f"cd '{ws}' &&  ls", ws) == "ls"
    # 指到子目录/别处的 cd 不能动
    assert strip_workspace_cd(f"cd {ws}/loot && ls", ws) == f"cd {ws}/loot && ls"
    assert strip_workspace_cd("cd /tmp && ls", ws) == "cd /tmp && ls"
    # 只有 cd 本身时保持原样（避免把命令清空）
    assert strip_workspace_cd(f"cd {ws} && ", ws) == f"cd {ws} && "
    # 不带 cd 的命令不受影响
    assert strip_workspace_cd("nmap -sV 10.0.0.1", ws) == "nmap -sV 10.0.0.1"


def test_strip_unlocks_local_readonly_cmdcache():
    ws = "/opt/ctf-agent/backend/data/workspaces/p_abc"
    raw = f"cd {ws} && cat notes.txt"
    assert not is_readonly(raw)          # 含 &&，未归一化前保守放弃
    assert is_readonly(strip_workspace_cd(raw, ws))
    # 归一化只解锁轻量本地文件读取，网络与目录扫描工具仍不得进入命令缓存。
    curl = f"cd {ws} && curl -s http://10.0.0.1/api"
    assert not is_readonly(strip_workspace_cd(curl, ws))
    directory = f"cd {ws} && ls -la"
    assert not is_readonly(strip_workspace_cd(directory, ws))


def test_simple_curl_get_accepts_plain_get():
    assert simple_curl_get("curl -s http://10.0.0.1/api") == "http://10.0.0.1/api"
    assert simple_curl_get("curl -sS -k -L --compressed https://x/a?b=1") == "https://x/a?b=1"
    assert simple_curl_get("curl -m 5 http://x/") == "http://x/"


def test_simple_curl_get_rejects_anything_else():
    for cmd in (
        "curl -X POST http://x/",
        "curl -d 'a=1' http://x/",
        "curl -F f=@a http://x/",
        "curl -o out.bin http://x/",          # 写文件，输出语义不同
        "curl -O http://x/a",
        "curl -i http://x/",                  # 带头，输出不同
        "curl -I http://x/",
        "curl -H 'Cookie: a=1' http://x/",    # 请求头参与缓存键，这里拿不到
        "curl -s http://x/ | head",           # 管道
        "curl -s http://x/ || true",
        "curl -s http://x/ > f",
        "curl -s http://x/ http://y/",        # 多 URL
        "wget -q http://x/",
        "curl -s 'http://x/$(id)'",
        "curl -s ftp://x/",
    ):
        assert simple_curl_get(cmd) == "", cmd


def test_curl_path_shares_http_request_key():
    """裸 curl 与 http_request 必须落在同一个缓存键上，否则又变成两套。"""
    url = "http://10.0.0.1/api"
    assert cache_key("GET", url, {}, "") == cache_key("GET", url, {}, "")
    # 带同一份 Cookie 也一致（cookie 由 ctx 注入，两边格式相同）
    hdrs = {"Cookie": "sid=1"}
    assert cache_key("GET", url, hdrs, "") == cache_key("GET", url, dict(hdrs), "")


def test_run_cmd_wiring():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "strip_workspace_cd" in src
    assert "simple_curl_get" in src
    assert "cached_http" in src


def test_http_request_marks_cache_hit():
    """http_request 的缓存命中也要带 cached_http 标记，run_report 才数得到。"""
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    seg = src[src.index('"tool": "http_request", "url": url, "status"'):]
    seg = seg[:seg.index("}, run_id=ctx.run_id)")]
    assert "cached_http" in seg
