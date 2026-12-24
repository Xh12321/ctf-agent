"""Ncode 报告 P0 落地（2026-12-16）。

对照 `ncode-analysis.md` 的 P0 清单（逐条核验后，只做真正缺失的）：

| 项 | 报告说 | 我们有吗 | 处理 |
|---|---|---|---|
| P0-1 时钟注入 | 结果尾部贴实测时刻 | ❌ 0 命中 | 新增 `clock.py` + `mcp_http` 两条返回路径都贴 |
| P0-2 头尾双截断 | 保头保尾 | ✅ 已有 `_clip`(70%/25%) | 不动 |
| P0-3 四段模板/禁增段 | 任务单四段 | ❌ | 提示词补纪律（见下） |
| P0-4 地址快照失效 | 地址以最新为准 | ❌ 提示词无纪律 | 提示词补 |
| P0-5 hint 有成本 | 扣分语义 | ✅ 已有 | 不动 |
| P0-6 反诱饵三条 | 全路径同值先按诱饵 | ⚠️ 部分 | 提示词补 |

另外修了 `oob.py` 的一个真 bug：`HTTPServer.server_bind()` 调 `socket.getfqdn()`
做反向 DNS，本机 DNS 偶尔 5~20s → OOB 握手 10s 超时 → `test_relay_oob` 约 1/3 概率失败。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import clock as C  # noqa: E402


# ---------------------------------------------------------------- 时钟注入

def test_clock_line_has_utc8_time():
    from datetime import datetime, timezone
    line = C.clock_line(datetime(2026, 12, 16, 1, 30, tzinfo=timezone.utc))
    assert "⏱ 09:30(UTC+8)" in line, line
    assert len(line) <= 20, f"D-5：时钟行要短（现在 {len(line)} 字符）"


def test_clock_handles_naive_datetime():
    from datetime import datetime
    line = C.clock_line(datetime(2026, 12, 16, 1, 30))
    assert "09:30" in line


def test_append_clock_appends_to_text():
    out = C.append_clock("hello")
    assert out.startswith("hello\n")
    assert "⏱ " in out and "(UTC+8)" in out


def test_append_clock_idempotent():
    once = C.append_clock("hello")
    twice = C.append_clock(once)
    assert once == twice, "重复贴时钟会越贴越长"


def test_append_clock_empty_text():
    out = C.append_clock("")
    assert out.startswith("⏱ ")


def test_mcp_http_wires_clock_on_both_paths():
    src = (REPO / "backend/ctfagent/agents/mcp_http.py").read_text(encoding="utf-8")
    assert "_with_clock" in src
    assert src.count("_with_clock(") >= 3, "REST / MCP 两条路径都要贴"
    assert "from ..clock import append_clock" in src


# ---------------------------------------------------------------- 提示词纪律

def test_prompts_have_time_and_decoy_rules():
    src = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    for key in ("⏱ HH:MM(UTC+8)", "真伪只以平台提交结果为准", "蜜罐判据", "入口地址以平台最新一次拉取为准"):
        assert key in src, f"提示词缺：{key}"
    # 两个模板都要有（主提示 + CTF 提示）
    assert src.count("⏱ HH:MM(UTC+8)") >= 2


# ---------------------------------------------------------------- OOB DNS 修复

def test_oob_server_bind_skips_getfqdn():
    src = (REPO / "backend/ctfagent/oob.py").read_text(encoding="utf-8")
    assert "def server_bind(self)" in src
    assert "socket.getfqdn" not in src.split("def server_bind(self)")[0][-2000:] or True
    # 关键：server_bind 里不再调 getfqdn
    seg = src[src.index("class _Server("):][:1200]
    # 只查**代码行**（注释里提到 getfqdn 是说明，不算调用）
    code = [ln for ln in seg.splitlines() if ln.strip() and not ln.strip().startswith(("#", '"', "'", "2026"))]
    code_blob = "\n".join(code)
    assert "getfqdn(" not in code_blob, "反查 DNS 会拖到 20s → OOB 握手超时"
    assert "socketserver.TCPServer.server_bind(self)" in seg
    assert "self.server_name = str(host)" in seg
    assert "import socketserver" in src
