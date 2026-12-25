"""缺件拖累：把"环境不行"和"模型不行"分开记账。

三条不能退让的口径：
1. 只认高精度信号（`command not found` / `No module named` / 动态库 / Exec format error）——
   404 页面正文里的 `Not Found` 不许算，否则满屏假阳性，整张表就没人看了；
2. 只数 `tool_result`——模型在 thought 里复述一遍报错不等于又绊了一次；
3. 缺件算**环境账**，题目的失败不计入能力评估，但白烧的调用照样进速度成本。
"""
from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from backend.ctfagent import missing_tools as MT  # noqa: E402


def _res(tool: str, body: str, ts: float = 1.0, pid: str = "p1") -> tuple:
    return (pid, ts, "tool_result", json.dumps({"tool": tool, "body": body}))


def test_shell_and_python_and_library_signals_are_all_caught():
    data = MT.scan([
        _res("run", "bash: line 3: nmap: command not found"),
        _res("run", "ModuleNotFoundError: No module named 'z3'"),
        _res("run", "r2: error while loading shared libraries: libcapstone.so.4: cannot open shared object file"),
        _res("run", "./exploit: cannot execute binary file: Exec format error"),
    ])
    assert data["signals"] == 4
    names = set(data["by_name"])
    assert {"nmap", "z3", "libcapstone.so.4", "exploit"} <= names


def test_404_pages_are_not_missing_tools():
    """最常见的假阳性：404 页面。整张表不能因为这个失真。"""
    data = MT.scan([
        _res("http_request", '{"ok": false, "error": "Not Found"}'),
        _res("http_request", "<html><title>404 Not Found</title>nginx</html>"),
    ])
    assert data["signals"] == 0
    assert MT.render(data) == ""
    assert "别拿环境当借口" in MT.verdict(data)


def test_only_tool_results_are_counted():
    """模型复述报错不算缺件 —— 否则一发 `command not found` 会被记三笔。"""
    rows = [
        ("p1", 1.0, "tool_result", json.dumps({"tool": "run", "body": "nmap: command not found"})),
        ("p1", 2.0, "thought", json.dumps({"text": "nmap: command not found"})),
        ("p1", 3.0, "text", json.dumps({"text": "nmap: command not found"})),
    ]
    data = MT.scan(rows)
    assert data["signals"] == 1
    assert data["by_name"]["nmap"]["count"] == 1


def test_wasted_calls_are_per_call_not_per_line():
    body = "bash: aaa: command not found\nbash: bbb: command not found\nbash: ccc: command not found"
    data = MT.scan([_res("run", body)])
    assert data["signals"] == 3          # 三次缺件
    assert data["wasted_calls"] == 1     # 但只白烧了一次调用


def test_challenge_attribution_and_render():
    rows = [
        _res("run", "bash: nmap: command not found", pid="p_chal-1"),
        _res("run", "bash: r2: command not found", pid="p_chal-1", ts=2.0),
        _res("run", "sqlmap: command not found", pid="p_chal-2", ts=3.0),
        _res("run", "flag{ok}", pid="p_chal-3", ts=4.0),
    ]
    data = MT.scan(rows)
    assert set(data["challenges"]) == {"p_chal-1", "p_chal-2"}
    assert data["challenges_touched"] == 2
    assert data["challenges"]["p_chal-1"]["signals"] == 2

    text = MT.render(data)
    assert "缺件拖累（环境账，不是能力账）" in text
    assert "| p_chal-1 | 2 |" in text
    assert "nmap" in text and "r2" in text
    assert "补齐：" in text               # 能对回 apt 包名就给安装命令
    assert "先记环境账" in text


def test_install_hint_maps_names_to_packages():
    hint = MT.install_hint(["nmap", "r2", "z3"])
    assert "apt-get install -y" in hint
    assert "nmap" in hint
    assert "radare2" in hint              # r2 → radare2 的别名映射
    assert "z3-solver" in hint            # python 侧走 pip 发行名
    assert "pip install" in hint


def test_install_hint_admits_unknown_names():
    hint = MT.install_hint(["totally-made-up-tool"])
    assert "清单外" in hint and "totally-made-up-tool" in hint


def test_collect_reads_db_and_filters_projects(tmp_path):
    path = tmp_path / "miss.db"
    conn = sqlite3.connect(path)
    conn.executescript(
        "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT,"
        " run_id TEXT, ts REAL, type TEXT, payload TEXT);"
    )
    rows = [
        _res("run", "nmap: command not found", pid="p_a"),
        _res("run", "r2: command not found", pid="p_b", ts=2.0),
    ]
    conn.executemany(
        "INSERT INTO events(project_id, ts, type, payload) VALUES (?,?,?,?)", rows
    )
    conn.commit()
    conn.close()

    assert MT.collect(path)["signals"] == 2
    only_a = MT.collect(path, ["p_a"])
    assert only_a["signals"] == 1 and set(only_a["challenges"]) == {"p_a"}
