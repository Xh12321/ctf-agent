"""P72-C：旗闸门 + 证据锚（行为级）。

钉死的机制（`backend/ctfagent/agents/tools.py`）：
- ``_flag_appears_in_output``：旗必须真的出现在工具输出（events 里
  type=tool_result 的 payload / workspace/raw/*.txt）里，只出现在命令入参
  或模型自述里的不算；
- ``_evidence_anchored``：证据串要能在工具输出里 grep 到一段（≥12 字符），
  纯自述不算"已确认"；
- ``_flag_already_rejected``：平台已判错的值不再重复交，但**运输类错误**
  （http_error / timeout 等）不算判错；
- ``report_flag`` 被旗闸门拒绝时，必须发一条 message 含"旗闸门拦截"的 log 事件
  （否则线上无法确认闸门是否真的拦过）。

为什么值得防回归：旗闸门是"模型编旗/自述旗"的唯一防线，写松 = 编的值也能交；
写严 = 真读出来的旗也被拒（丢分）。证据锚决定了"已确认"结论是否可信。
旧的 test_p68_gate.py 只断言源码里有这些字符串，逻辑坏掉不会红。

测试构造：用真实 aiosqlite 临时库（``db.Database(tmp_path/"t.db")``）建 events 表，
把 ``backend.ctfagent.db.db``（本地 import 路径）和 ``agents.tools.db``（模块级
import 路径）都 monkeypatch 成这个临时库；ctx 用真实 ``AgentContext``，workspace
指向 tmp_path 下不存在的子目录（raw/ 扫不到文件，保证只靠事件断言）。
    emit 用 monkeypatch 抓调用，避免真的写库。

另：文件末尾有两个 ``xfail(strict=True)``，钉的是**当前真实缺陷**——
``read_file`` / ``interactive_session`` 是读附件、跑 gdb/nc 的正规工具，但它们的
输出既不落 ``tool_result`` 事件也不写 ``workspace/raw/``，``_tool_output_blob``
收不到 → 从附件/交互会话里读到的真旗会被旗闸门误拒（详见各 xfail 的 reason）。
"""
from __future__ import annotations

import asyncio
import base64
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import db as db_mod  # noqa: E402
from backend.ctfagent.agents import tools as T  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402

PID = "p72_gate"


@pytest.fixture()
def tmpdb(tmp_path, monkeypatch):
    """真实临时 sqlite；同时替换**所有** import 路径上的 db 单例。

    注意 `events.py` 是 `from .db import db` 拿的模块级引用，漏掉它的话
    `emit()` 会写到真库，于是工具输出落不进 tmpdb —— 这个坑最初让两个
    「read_file 读到的旗能不能锚住」的用例假红。
    """
    from backend.ctfagent import events as ev_mod

    d = db_mod.Database(str(tmp_path / "t.db"))
    asyncio.run(d.connect())
    monkeypatch.setattr(db_mod, "db", d)
    monkeypatch.setattr(T, "db", d)
    monkeypatch.setattr(ev_mod, "db", d)
    yield d
    asyncio.run(d.close())


def _ctx(workspace: Path) -> AgentContext:
    scope = Scope(targets=[], mode="strict")
    ctx = AgentContext(
        project_id=PID,
        workspace_dir=str(workspace / "ws"),
        loot_dir=str(workspace / "loot"),
        scope=scope,
        guard=Guard(scope),
    )
    ctx.project = {"config": {}}
    ctx.objective = "flag"
    return ctx


def _event(d, *, type_: str, payload: dict, ts: float = 1.0, project_id: str = PID):
    asyncio.run(d.execute(
        "INSERT INTO events(project_id, ts, type, payload) VALUES(?,?,?,?)",
        (project_id, ts, type_, json.dumps(payload)),
    ))


# ---------------------------------------------------------------------------
# _flag_appears_in_output —— 旗必须在工具输出里出现过
# ---------------------------------------------------------------------------


def test_flag_only_in_command_args_is_not_in_output(tmpdb, tmp_path):
    """旗只出现在命令入参（模型自己 echo 的）→ 不算出现在输出里。"""
    _event(tmpdb, type_="tool",
           payload={"tool": "run_cmd", "command": "echo 'flag{model_made_up}'"})
    ctx = _ctx(tmp_path)
    assert asyncio.run(T._flag_appears_in_output(ctx, "flag{model_made_up}")) is False


def test_flag_in_tool_result_is_in_output(tmpdb, tmp_path):
    """tool_result 的 stdout_preview 里出现 → True。"""
    _event(tmpdb, type_="tool_result",
           payload={"stdout_preview": "HTTP/1.1 200 OK\n...\nflag{real_from_target}\n"})
    ctx = _ctx(tmp_path)
    assert asyncio.run(T._flag_appears_in_output(ctx, "flag{real_from_target}")) is True


def test_flag_in_raw_output_file_is_in_output(tmpdb, tmp_path):
    """raw/raw-*.txt 落盘的原始输出也算（模型可用 raw-xxx.txt 引用）。"""
    ws = tmp_path / "ws"
    raw = ws / "raw"
    raw.mkdir(parents=True)
    (raw / "raw-001.txt").write_text("out: flag{from_raw_file}\n", encoding="utf-8")
    ctx = _ctx(tmp_path)
    assert asyncio.run(T._flag_appears_in_output(ctx, "flag{from_raw_file}")) is True


def test_flag_base64_argument_decoded_matches_output(tmpdb, tmp_path):
    """旗以 base64 形态给出，解码后的明文在输出里 → True（现有 base64 兼容逻辑）。"""
    plain = "flag{b64_demo}"
    b64 = base64.b64encode(plain.encode()).decode()
    _event(tmpdb, type_="tool_result",
           payload={"stdout_preview": f"decoded: {plain}"})
    ctx = _ctx(tmp_path)
    assert asyncio.run(T._flag_appears_in_output(ctx, b64)) is True


def test_empty_flag_is_false(tmpdb, tmp_path):
    ctx = _ctx(tmp_path)
    assert asyncio.run(T._flag_appears_in_output(ctx, "")) is False


def test_read_file_output_anchors_flag(tmpdb, tmp_path):
    """从附件里读出来的旗也应当能过旗闸门。

    P73 修的就是这里：read_file 的正规输出此前不落 events，导致附件题里
    明明读到了真旗，闸门却判「没在工具输出里出现过」而拒交。
    """
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "attachment.txt").write_text(
        "the answer is flag{from_attachment}\n", encoding="utf-8")
    ctx = _ctx(tmp_path)
    tools = {t._ctfagent_name: t for t in T.build_ctfagent_tools(ctx)}
    res = asyncio.run(tools["read_file"]({"path": "attachment.txt"}))
    assert "flag{from_attachment}" in res["content"][0]["text"]
    assert asyncio.run(T._flag_appears_in_output(ctx, "flag{from_attachment}")) is True


def test_read_file_flag_beyond_clip_still_anchors(tmpdb, tmp_path):
    """旗在超长文件的靠后位置也要锚得住（靠 flag_hits 兜底，不靠截断前缀）。"""
    ws = tmp_path / "ws"
    ws.mkdir()
    filler = "x" * 30000
    (ws / "big.txt").write_text(
        filler + "\nflag{deep_in_the_file}\n", encoding="utf-8")
    ctx = _ctx(tmp_path)
    tools = {t._ctfagent_name: t for t in T.build_ctfagent_tools(ctx)}
    asyncio.run(tools["read_file"]({"path": "big.txt"}))
    assert asyncio.run(T._flag_appears_in_output(ctx, "flag{deep_in_the_file}")) is True


def test_interactive_session_output_anchors_flag(tmpdb, tmp_path):
    """交互会话（gdb/nc）里读到的旗也应当能过旗闸门。"""
    import shutil

    if not shutil.which("cat"):
        pytest.skip("环境里没有 cat，无法起交互会话")
    (tmp_path / "ws").mkdir()
    ctx = _ctx(tmp_path)
    flag = "flag{from_interactive}"

    async def scenario():
        # 会话的 reader 任务绑定在同一个事件循环上，start/send/close 必须同一个
        # asyncio.run（分多次 run 会让 read() 永远等一个已关闭的 loop）。
        tools = {t._ctfagent_name: t for t in T.build_ctfagent_tools(ctx)}
        await tools["interactive_session"](
            {"action": "start", "command": "cat", "name": "s1", "wait_ms": 300})
        try:
            res = await tools["interactive_session"](
                {"action": "send", "data": flag, "name": "s1", "wait_ms": 300})
            assert flag in res["content"][0]["text"]  # 输出里确实有旗（cat 回显）
            return await T._flag_appears_in_output(ctx, flag)
        finally:
            await tools["interactive_session"]({"action": "close", "name": "s1"})

    assert asyncio.run(scenario()) is True


# ---------------------------------------------------------------------------
# _evidence_anchored —— 证据锚
# ---------------------------------------------------------------------------


def test_evidence_anchored_true_when_line_found_in_output(tmpdb, tmp_path):
    """证据里有一行（≥12 字符）能在工具输出里原样 grep 到 → 已确认。"""
    _event(tmpdb, type_="tool_result",
           payload={"stdout_preview":
                    "id\nuid=33(www-data) gid=33(www-data) groups=33(www-data)\n"})
    ctx = _ctx(tmp_path)
    evidence = "验证方式：注入 id=;id\nuid=33(www-data) gid=33(www-data) groups=33(www-data)"
    assert asyncio.run(T._evidence_anchored(ctx, evidence)) is True


def test_evidence_not_anchored_for_self_narration(tmpdb, tmp_path):
    """纯自述（输出里没有这段原话）→ 不算已确认。"""
    _event(tmpdb, type_="tool_result",
           payload={"stdout_preview": "uid=33(www-data) gid=33(www-data) groups=33(www-data)"})
    ctx = _ctx(tmp_path)
    evidence = "我判断这里大概率可以命令执行，因为参数没过滤"
    assert asyncio.run(T._evidence_anchored(ctx, evidence)) is False


def test_evidence_empty_is_false(tmpdb, tmp_path):
    ctx = _ctx(tmp_path)
    assert asyncio.run(T._evidence_anchored(ctx, "")) is False


# ---------------------------------------------------------------------------
# _flag_already_rejected —— 运输类错误 vs 真判错
# ---------------------------------------------------------------------------


def test_transport_error_not_counted_as_rejected(tmpdb):
    """提交因网络/超时报错（error 非空）不算平台判错，允许重交。"""
    _event(tmpdb, type_="flag",
           payload={"value": "flag{net_flaky}", "correct": False,
                    "error": "http_error: timeout", "message": "connection reset"})
    assert asyncio.run(T._flag_already_rejected(PID, "flag{net_flaky}")) is False


def test_true_wrong_flag_is_rejected(tmpdb):
    """平台明确判错（error 为空、correct=False）→ 不再重复提交。"""
    _event(tmpdb, type_="flag",
           payload={"value": "flag{wrong_one}", "correct": False, "awarded": 0})
    assert asyncio.run(T._flag_already_rejected(PID, "flag{wrong_one}")) is True


def test_correct_flag_is_not_rejected(tmpdb):
    _event(tmpdb, type_="flag",
           payload={"value": "flag{good}", "correct": True, "awarded": 100})
    assert asyncio.run(T._flag_already_rejected(PID, "flag{good}")) is False


def test_empty_inputs_not_rejected(tmpdb):
    assert asyncio.run(T._flag_already_rejected("", "flag{x}")) is False
    assert asyncio.run(T._flag_already_rejected(PID, "")) is False


# ---------------------------------------------------------------------------
# report_flag 拒绝路径的 log 事件
# ---------------------------------------------------------------------------


def test_report_flag_gate_block_emits_log_event(tmpdb, tmp_path, monkeypatch):
    """旗栅门拦截时必须落一条 log 事件，message 含"旗闸门拦截"。"""
    calls: list[tuple] = []

    async def fake_emit(*args, **kwargs):
        calls.append((args, kwargs))
        return {}

    monkeypatch.setattr(T, "emit", fake_emit)
    ctx = _ctx(tmp_path)
    tools = {t._ctfagent_name: t for t in T.build_ctfagent_tools(ctx)}
    assert "report_flag" in tools

    res = asyncio.run(tools["report_flag"]({"flag": "flag{invented_by_model}"}))
    assert res.get("is_error") is True
    text = res["content"][0]["text"]
    assert "没有出现在任何工具输出里" in text

    gate_logs = [a for a, _ in calls
                 if len(a) >= 3 and a[0] == PID and a[1] == "log"
                 and "旗闸门拦截" in str(a[2].get("message") or "")]
    assert len(gate_logs) == 1, calls
    assert gate_logs[0][2].get("level") == "warn"
    # 拦截时不得进入提交路径（不应有 flag 事件）
    assert not [a for a, _ in calls if len(a) >= 2 and a[1] == "flag"]
