"""P80 证据收据 + 重复输出折叠。

为什么值得防回归：
我们实测过 42,263 次工具调用里 **24.2% 是重复的**，单个 URL 被打了 246 次。
同一条输出再读一遍除了占上下文没有任何信息增益。rui-ctf-agent 的做法是内容寻址的
证据收据 + 片内折叠（Folio 2611.16627：代码折叠并留可回读的把手，75 题解出 66 道；
模型自己写摘要压缩的只解出 54 道）。

这里钉六件事：
1. 同内容不重写（`reused=True`），路径可按 sha / `ev:<sha>` / 相对路径三种方式解析；
2. 归一化后再哈希（去 ANSI、行尾空白、折叠多空白）——否则同一输出只因空格不同就不折叠；
3. 第二次出现才折叠（第一次给全文），折叠后仍保留前 240 字 + 收据把手；
4. `read_file` 接受 `ev:<sha>` / 裸 sha，按行号回读；
5. 旗扫描在**折叠之前**（折叠过的正文可能把旗截掉）；
6. 事件里存**原始文本**（证据语料不能存折叠后的）。
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import db as db_mod  # noqa: E402
from backend.ctfagent import evidence as E  # noqa: E402

PID = "p80_ev"

_LOOP = None


def _run(coro):
    global _LOOP
    if _LOOP is None or _LOOP.is_closed():
        _LOOP = asyncio.new_event_loop()
    return _LOOP.run_until_complete(coro)


@pytest.fixture(scope="session", autouse=True)
def _close_loop_at_end():
    yield
    global _LOOP
    if _LOOP is not None and not _LOOP.is_closed():
        _LOOP.close()


@pytest.fixture()
def tmpdb(tmp_path, monkeypatch):
    d = db_mod.Database(str(tmp_path / "t.db"))
    _run(d.connect())
    for name, mod in list(sys.modules.items()):
        if not name.startswith("backend.ctfagent"):
            continue
        cur = getattr(mod, "db", None)
        if isinstance(cur, db_mod.Database) and cur is not d:
            monkeypatch.setattr(mod, "db", d, raising=False)
    yield d
    _run(d.close())


# ---------------------------------------------------------------------------
# 1. 收据本身
# ---------------------------------------------------------------------------


def test_save_is_content_addressed_and_dedupes(tmp_path):
    ws = str(tmp_path / "ws")
    a = E.save(ws, "hello\nworld\n")
    b = E.save(ws, "hello\nworld\n")
    assert a["sha"] == b["sha"]
    assert a["reused"] is False and b["reused"] is True
    p = Path(ws) / a["rel"]
    assert p.is_file() and p.read_text(encoding="utf-8") == "hello\nworld\n"


def test_hash_ignores_ansi_and_trailing_space(tmp_path):
    ws = str(tmp_path / "ws")
    a = E.save(ws, "line1   \nline2\n")
    b = E.save(ws, "\x1b[31mline1\x1b[0m\nline2\n")
    assert a["sha"] == b["sha"], "ANSI/行尾空白不同不该算新输出，否则永远折叠不了"


def test_hash_ignores_volatile_header(tmp_path):
    """命令耗时 / HTTP Date 这种天然会变的东西不能进哈希（否则永远折叠不了）。

    实测：同一命令跑两遍，只差 `exit_code=0  0.06s` 与 `0.05s`，当时折叠完全没生效。
    """
    ws = str(tmp_path / "ws")
    a = E.save(ws, "exit_code=0  0.06s\n----- STDOUT -----\nhello\n")
    b = E.save(ws, "exit_code=0  0.05s\n----- STDOUT -----\nhello\n")
    assert a["sha"] == b["sha"], (a["sha"], b["sha"])
    c = E.save(ws, "HTTP 200\nDate: Mon, 01 Jan 2026 00:00:00 GMT\nbody\n")
    d = E.save(ws, "HTTP 200\nDate: Tue, 02 Feb 2026 11:22:33 GMT\nbody\n")
    assert c["sha"] == d["sha"]


def test_resolve_by_sha_prefix_and_ev_handle(tmp_path):
    ws = str(tmp_path / "ws")
    rec = E.save(ws, "some tool output\nline2\nline3\n")
    sha = rec["sha"]
    assert E.resolve(ws, f"ev:{sha[:12]}") is not None
    assert E.resolve(ws, sha[:8]) is not None
    assert E.resolve(ws, rec["rel"]) is not None
    text = E.read(ws, f"ev:{sha[:12]}", offset=2, limit=1)
    assert "line2" in text and "证据收据" in text


def test_fold_only_after_second_seen(tmp_path):
    ws = str(tmp_path / "ws")
    body = "x" * 900
    rec = E.save(ws, body)
    assert E.fold(body, rec, 1) == body, "第一次要给全文"
    folded = E.fold(body, rec, 2)
    assert "已折叠" in folded and "第 2 次" in folded and "[ev:" in folded
    # 太短的输出不值得折叠
    small = E.save(ws, "ok")
    assert E.fold("ok", small, 5) == "ok"


# ---------------------------------------------------------------------------
# 2. 工具包装层接线
# ---------------------------------------------------------------------------


def _ctx(tmp_path):
    from backend.ctfagent.agents.context import AgentContext
    from backend.ctfagent.exec.guard import Guard
    from backend.ctfagent.scope import Scope

    scope = Scope(targets=[], mode="strict")
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    ctx = AgentContext(project_id=PID, workspace_dir=str(ws),
                       loot_dir=str(tmp_path / "loot"), scope=scope, guard=Guard(scope))
    ctx.project = {"id": PID, "config": {}}
    ctx.objective = "flag"
    return ctx


def test_wrapper_adds_receipt_and_folds_second_time(tmpdb, tmp_path):
    from backend.ctfagent.agents import tools as T

    ctx = _ctx(tmp_path)
    body = "uid=0(root)\n" + ("filler line\n" * 60)

    async def _fake(args):
        return {"content": [{"type": "text", "text": body}]}

    _fake._ctfagent_name = "run_cmd"
    wrapped = T._with_evidence_record(ctx, _fake, None)
    first = _run(wrapped({"command": "id"}))["content"][0]["text"]
    second = _run(wrapped({"command": "id"}))["content"][0]["text"]
    assert "[ev:" in first and "已折叠" not in first
    assert "已折叠" in second, "同一输出第二次该折叠"
    assert "uid=0(root)" in second, "折叠后仍要留开头，模型才认得出是哪条"
    # 收据真的落盘了
    ev = Path(ctx.workspace_dir) / "evidence"
    assert any(p.is_file() for p in ev.rglob("*.txt"))


def test_wrapper_records_raw_text_in_event(tmpdb, tmp_path):
    from backend.ctfagent.agents import tools as T

    ctx = _ctx(tmp_path)
    body = "flag{from_output}\n" + ("z" * 600)

    async def _fake(args):
        return {"content": [{"type": "text", "text": body}]}

    _fake._ctfagent_name = "read_file"   # 证据类工具：既落事件也落收据
    wrapped = T._with_evidence_record(ctx, _fake, None)
    _run(wrapped({"path": "x.txt"}))
    _run(wrapped({"path": "x.txt"}))  # 第二次被折叠
    rows = _run(tmpdb.fetchall(
        "SELECT payload FROM events WHERE project_id=? AND type='tool_result' ORDER BY id", (PID,)))
    assert len(rows) >= 2
    assert all("flag{from_output}" in (r["payload"] or "") for r in rows), (
        "事件里必须存原始文本，否则证据语料被折叠后的摘要污染"
    )


def test_read_file_accepts_ev_handle(tmpdb, tmp_path):
    from backend.ctfagent.agents import tools as T

    ctx = _ctx(tmp_path)
    rec = E.save(ctx.workspace_dir, "alpha\nbeta\ngamma\n")
    tools = {t._ctfagent_name: t for t in T.build_ctfagent_tools(ctx)}
    res = _run(tools["read_file"]({"path": f"ev:{rec['sha'][:12]}"}))
    text = res["content"][0]["text"]
    assert "alpha" in text and "证据收据" in text
    bad = _run(tools["read_file"]({"path": "ev:deadbeef1234"}))
    assert bad.get("is_error") is True
