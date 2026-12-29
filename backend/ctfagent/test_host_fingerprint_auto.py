"""实例指纹自动记账（2026-12-24）：把「账得有人写」这个前提补上。

§19.5 留下的缺口：`brief_line()` 与 `stale_warning()` 都读 `host_identity.json`，
但没人写它 —— 除非模型自己记得跑 `hostid.py observe`。实测那轮没人记得。

现在 `http_request` / `entry_probe` 每拿到一份响应就顺手记一笔：
`title` / `Server` / `X-Powered-By` 三个字段，只记抓得到的；指纹一变就在**同一条工具回执**
里告诉模型（不用等监督者下一轮）。

三条纪律（本文件锁死）：

1. 只记抓到指纹的响应：通用 404 页 / 纯文本响应不建账；
2. 指纹没变且距上次记账不到 60 秒 → 不碰文件（别把每次请求都变成一次写盘）；
3. **只有换装时才多一行话**，平账不弹提示。
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import host_identity as hi  # noqa: E402

PHP81 = {"Server": "nginx/1.18.0", "X-Powered-By": "PHP/8.1.33"}
PHP74 = {"Server": "nginx/1.18.0", "X-Powered-By": "PHP/7.4.33"}
BAIXIU = "<html><head><title>融媒体新闻采编发布系统</title></head><body>…</body></html>"
GDTV = "<html><head><title>广电视听内容运营平台</title></head><body>…</body></html>"
URL = "http://10.0.181.144/"


def _store(ws) -> dict:
    path = Path(ws) / "host_identity.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


# ---------------------------------------------------------------- 1) 记一笔

def test_first_response_registers_the_entry(tmp_path):
    now = time.time()
    note = hi.auto_note(tmp_path, URL, headers=PHP81, body=BAIXIU, now=now)
    assert note == ""                                   # 首次登记不弹提示
    store = _store(tmp_path)
    entry = store["hosts"]["10.0.181.144:80"]
    assert entry["parts"]["page-title"] == "融媒体新闻采编发布系统"
    assert "php/8.1.33" in entry["parts"]["x-powered-by"]
    assert entry["sig"]


def test_response_without_fingerprint_is_ignored(tmp_path):
    assert hi.auto_note(tmp_path, "http://10.0.181.9/", headers={}, body="<title>404 Not Found</title>") == ""
    assert _store(tmp_path) == {}                        # 连文件都不建


def test_hostport_parsing():
    assert hi.hostport_of("http://10.0.181.144/") == ("10.0.181.144", 80)
    assert hi.hostport_of("https://h.example/x") == ("h.example", 443)
    assert hi.hostport_of("http://10.0.181.146:8080/api/preview?url=x") == ("10.0.181.146", 8080)
    assert hi.hostport_of("") == ("", 0)


# ---------------------------------------------------------------- 2) 不重复写盘

def test_same_fingerprint_within_a_minute_does_not_touch_the_file(tmp_path):
    now = time.time()
    hi.auto_note(tmp_path, URL, headers=PHP81, body=BAIXIU, now=now)
    path = Path(tmp_path) / "host_identity.json"
    before = path.read_text(encoding="utf-8")
    assert hi.auto_note(tmp_path, URL, headers=PHP81, body=BAIXIU, now=now + 10) == ""
    assert path.read_text(encoding="utf-8") == before


def test_same_fingerprint_after_the_window_refreshes_the_timestamp(tmp_path):
    now = time.time()
    hi.auto_note(tmp_path, URL, headers=PHP81, body=BAIXIU, now=now)
    assert hi.auto_note(tmp_path, URL, headers=PHP81, body=BAIXIU, now=now + 600) == ""
    entry = _store(tmp_path)["hosts"]["10.0.181.144:80"]
    assert entry.get("previous") is None                 # 没换装，别留 previous
    assert entry["parts"]["page-title"] == "融媒体新闻采编发布系统"


# ---------------------------------------------------------------- 3) 换装当场报

def test_swap_is_reported_in_the_same_tool_result(tmp_path):
    now = time.time()
    hi.auto_note(tmp_path, URL, headers=PHP81, body=BAIXIU, now=now)
    note = hi.auto_note(tmp_path, URL, headers=PHP74, body=GDTV, now=now + 600)
    assert note.startswith("⚠ 入口换装（自动记账）")
    assert "融媒体新闻采编发布系统" in note and "广电视听内容运营平台" in note
    assert "stale" in note
    entry = _store(tmp_path)["hosts"]["10.0.181.144:80"]
    assert entry["previous"]["parts"]["page-title"] == "融媒体新闻采编发布系统"

    # 换装之后写下的这份账，监督简报能直接读
    line = hi.brief_line(_store(tmp_path), now=now + 600)
    assert line.startswith("⚠ 入口换装")


def test_relay_role_is_not_written(tmp_path):
    """经中转看到的响应不进直连台账（与 hostid.py observe 同一口径）。"""
    now = time.time()
    hi.auto_note(tmp_path, URL, headers=PHP81, body=BAIXIU, now=now)
    assert hi.auto_note(tmp_path, URL, headers=PHP74, body=GDTV, role=hi.ROLE_RELAY, now=now + 60) == ""
    entry = _store(tmp_path)["hosts"]["10.0.181.144:80"]
    assert entry["role"] == hi.ROLE_DIRECT
    assert entry["parts"]["page-title"] == "融媒体新闻采编发布系统"


# ---------------------------------------------------------------- 4) 接线

def test_http_request_and_entry_probe_call_the_collector():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "auto_note as _host_auto" in src
    assert src.count("_host_auto(") >= 2, "http_request 与 entry_probe 都该记一笔"


# ---------------------------------------------------------------- 5) 标题漂移 vs 真换装

def test_title_only_change_is_a_page_variant_until_confirmed(tmp_path):
    now = time.time()
    hi.auto_note(tmp_path, URL, headers=PHP81, body=BAIXIU, now=now)
    # 同一个站的另一个页面标题：栈没变 → 先只是 pending，不报换装
    assert hi.auto_note(tmp_path, URL, headers=PHP81,
                        body="<title>融媒体新闻采编发布系统 - 管理登录</title>", now=now + 60) == ""
    entry = _store(tmp_path)["hosts"]["10.0.181.144:80"]
    assert entry["parts"]["page-title"] == "融媒体新闻采编发布系统"     # 基准标题没被漂移
    assert "pending" not in entry                     # 站点名一致：连 pending 都不用记

    # 站点名不同的另一页（后台用户列表）：先记 pending，不报换装
    assert hi.auto_note(tmp_path, URL, headers=PHP81,
                        body="<title>users &laquo; admin</title>", now=now + 120) == ""
    entry = _store(tmp_path)["hosts"]["10.0.181.144:80"]
    assert entry["pending"]["title"].startswith("users")
    assert entry["parts"]["page-title"] == "融媒体新闻采编发布系统"

    # 老标题回来 → pending 撤掉
    assert hi.auto_note(tmp_path, URL, headers=PHP81, body=BAIXIU, now=now + 180) == ""
    assert "pending" not in _store(tmp_path)["hosts"]["10.0.181.144:80"]


def test_title_only_change_confirmed_on_second_sighting(tmp_path):
    now = time.time()
    hi.auto_note(tmp_path, URL, headers=PHP81, body=BAIXIU, now=now)
    # 两个不同的 Python 应用同一台机器（Logic Vault → VM Maze）：栈相同、标题不同
    assert hi.auto_note(tmp_path, URL, headers=PHP81,
                        body="<title>VM Maze</title>", now=now + 60) == ""
    note = hi.auto_note(tmp_path, URL, headers=PHP81,
                        body="<title>VM Maze</title>", now=now + 300)
    assert note.startswith("⚠ 入口换装（自动记账）")
    assert "vm maze" in note


def test_stack_change_reports_immediately(tmp_path):
    now = time.time()
    hi.auto_note(tmp_path, URL, headers=PHP81, body=BAIXIU, now=now)
    note = hi.auto_note(tmp_path, URL, headers=PHP74, body=GDTV, now=now + 60)
    assert note.startswith("⚠ 入口换装（自动记账）")


# ---------------------------------------------------------------- 6) 命令行里的 curl

LOOP_CMD = "for p in / /flag /diag; do curl -si http://10.0.181.144$p; done"
CURL_OUT = ("HTTP/1.1 200 OK\nServer: nginx/1.18.0\nX-Powered-By: PHP/8.1.33\n\n"
            "<html><head><title>融媒体新闻采编发布系统</title></head></html>")


def test_urls_in_command_strips_shell_variables():
    assert hi.urls_in_command("curl -si http://h:8080$p") == ["http://h:8080"]
    assert hi.urls_in_command("wget http://x.test/a?b=1; curl https://y.test/") == [
        "http://x.test/a?b=1", "https://y.test/"]
    assert hi.urls_in_command("nmap -p- 10.0.0.5") == []


def test_curl_output_registers_the_entry(tmp_path):
    now = time.time()
    assert hi.auto_note_from_command(tmp_path, LOOP_CMD, CURL_OUT, now=now) == ""
    store = _store(tmp_path)["hosts"]
    assert "10.0.181.144:80" in store            # `$p` 被剥掉，记的是入口本身
    assert store["10.0.181.144:80"]["parts"]["page-title"] == "融媒体新闻采编发布系统"


def test_curl_swap_is_reported_and_shell_noise_is_not_recorded(tmp_path):
    now = time.time()
    hi.auto_note_from_command(tmp_path, LOOP_CMD, CURL_OUT, now=now)
    swapped = CURL_OUT.replace("PHP/8.1.33", "PHP/7.4.33").replace(
        "融媒体新闻采编发布系统", "广电视听内容运营平台")
    note = hi.auto_note_from_command(tmp_path, LOOP_CMD, swapped, now=now + 900)
    assert note.startswith("⚠ 入口换装（自动记账）")

    # 报错输出 / 本地命令都不记
    assert hi.auto_note_from_command(tmp_path, "curl -s http://10.0.181.9/",
                                     "curl: (7) Failed to connect", now=now + 1000) == ""
    assert hi.auto_note_from_command(tmp_path, "ls -la", CURL_OUT, now=now + 1100) == ""
    assert "10.0.181.9:80" not in _store(tmp_path)["hosts"]


def test_run_cmd_calls_the_command_collector():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "auto_note_from_command as _host_auto_cmd" in src
    assert src.count("_host_auto_cmd(") >= 1
