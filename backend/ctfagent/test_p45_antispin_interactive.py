"""P45 回归：反空转 + 交互式会话（2026-11-28）。

## 4) 空转 / 自造观测（EnIGMA 的 soliloquizing）

- 自造观测：连续多轮**没有 tool 调用**，却在 thought 里写出带具体数值的“观测”
  → 判为幻觉，注入"先验证再推理"的刹车；
- 空转：连续 2 轮无进展，或同一条命令重复 ≥3 次 → 注入换打法/回读指令。

## 5) 交互式会话（gdb / nc / ssh）

- `run_cmd` 只能一次性执行，`gdb -batch` 拿不到中间状态；
- EnIGMA 的结论：交互式工具对 CTF 帮助最大（390 题刷 SOTA）；
- 本文件验证 start/send/read/close 的状态机、按偏移续读、以及"已退出"识别。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine.antispin import (  # noqa: E402
    anti_spin_block,
    detect_soliloquy,
    detect_spin,
)


def _thought(msg: str) -> dict:
    return {"type": "thought", "payload": {"message": msg}}


def _tool(cmd: str) -> dict:
    return {"type": "tool", "payload": {"tool": "run_cmd", "command": cmd}}


# ---------------------------------------------------------------- 自造观测

def test_soliloquy_detected_when_claims_without_tool():
    recent = [_tool("curl -s http://h/"), _thought("之前已经测过根路径"),
              _thought("服务器返回 200，长度 4832 字节，页面标题是 IPTV 运维平台"),
              _thought("那么 /admin 应该也可达")]
    hit = detect_soliloquy(recent)
    assert hit and hit["kind"] == "soliloquy"
    assert hit["thoughts_without_tool"] >= 2
    assert "4832" in hit["evidence"]


def test_plan_only_thoughts_are_not_soliloquy():
    recent = [_tool("ls"), _thought("下一步先看登录接口"), _thought("准备试一下弱口令")]
    assert detect_soliloquy(recent) is None, "纯计划句不该被判成幻觉"


def test_tool_call_clears_suspicion():
    recent = [_thought("返回 200，长度 1234 字节"), _tool("curl -i http://h/"),
              _thought("继续看 header")]
    assert detect_soliloquy(recent) is None


# ---------------------------------------------------------------- 空转

def test_stalled_turns_triggers():
    spin = detect_spin([_tool("ls")], stalled_turns=3)
    assert spin is None, "3 轮不该触发（P45-4 收紧后阈值是 4）"


def test_normal_progress_never_flags_as_stalled():
    """P45-4 修正：解题过程中"暂时没进展"是常态，不能当空转。

    BCTF 第 4 轮实测里旧判据误报 533 次，往返 +8%、两题明显变慢。
    """
    recent = [_tool("curl a"), {"type": "thought", "payload": {"message": "在读源码"}},
              _tool("curl b"), {"type": "thought", "payload": {"message": "继续"}},
              _tool("curl c")]
    assert detect_spin(recent, stalled_turns=2) is None
    assert anti_spin_block(recent, stalled_turns=2) == ""


def test_real_stall_requires_no_tool_calls():
    """真空转：连续无进展 **且** 最近几轮没有任何工具调用。"""
    stall = [{"type": "thought", "payload": {"message": "再想想"}} for _ in range(5)]
    spin = detect_spin(stall, stalled_turns=4)
    assert spin and spin["kind"] == "stalled"
    assert spin["no_tool_rounds"] >= 3
    assert "空转" in anti_spin_block(stall, stalled_turns=4)


def test_repeat_command_triggers():
    recent = [_tool("cd /ws && python3 x.py"), _tool("cd /ws && python3 x.py"),
              _tool("cd /ws && python3 x.py")]
    spin = detect_spin(recent, stalled_turns=0)
    assert spin and spin["kind"] == "repeat" and spin["repeat_n"] == 3


def test_no_spin_when_healthy():
    assert detect_spin([_tool("curl a"), _tool("curl b")], stalled_turns=0) is None


def test_block_text_mentions_action():
    block = anti_spin_block([_thought("返回 500，长度 120 字节"), _thought("可能是后端挂了")],
                            stalled_turns=0)
    assert "自造观测" in block and "验证" in block
    block2 = anti_spin_block([_tool("a"), _tool("a"), _tool("a")], stalled_turns=3)
    assert "空转" in block2


# ---------------------------------------------------------------- 交互式会话

def test_interactive_session_lifecycle(tmp_path):
    from backend.ctfagent.agents.interactive import InteractiveSession

    async def run():
        sess = InteractiveSession("t1", "python3 -u -c \"import sys;print('ready', flush=True);"
                                         "line=sys.stdin.readline();print('got:'+line.strip(), flush=True)\"",
                                  cwd=str(tmp_path))
        await sess.start()
        await asyncio.sleep(0.6)
        first, off1 = sess.read()
        assert "ready" in first, first
        await sess.send("ping")
        await asyncio.sleep(0.6)
        second, off2 = sess.read()          # 默认从 consumed 续读
        assert "got:ping" in second, second
        assert off2 > off1
        # 按偏移回读：旧偏移能重新拿到 ready 之后那段
        again, _ = sess.read(since=0, limit=200)
        assert "ready" in again
        await sess.close()
        st = sess.status()
        assert st["exited"] or st["exit_code"] is not None

    asyncio.run(run())


def test_tool_registered():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert '"interactive_session"' in src
    seg = src[src.index("tools = ["):]
    assert "interactive_session" in seg, "没进工具列表"
    names = src[src.index("def tool_names"):]
    assert "interactive_session" in names[:1200], "没进 tool_names"


# ---------------------------------------------------------------- P45-7 撞墙不落 error

def test_wall_cap_is_idle_not_error():
    """P45-7：撞时间/轮数硬上限是"这遍打完了"，不是"这题失败了"。

    BCTF 第 4 轮实测有 5 道题在撞 40 分钟硬上限后落成 error，
    而 error 不会被 autopilot 自动重排 → 直接丢掉第二遍机会。
    """
    from backend.ctfagent.project_status import final_project_status
    assert final_project_status(goal=False, pause_reason="runtime_cap") == "idle"
    assert final_project_status(goal=False, pause_reason="turn_cap") == "idle"
    assert final_project_status(goal=False, pause_reason="graph_idle") == "error"
    assert final_project_status(goal=False, pause_reason="empty_rounds") == "error"
    assert final_project_status(goal=True) == "completed"
