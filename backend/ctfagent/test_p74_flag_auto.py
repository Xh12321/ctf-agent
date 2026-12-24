"""P74 旗的提交权归代码 + 判错反馈 + 诱饵识别。

抄的是 rui-ctf-agent 的做法（flags.py / tools.py:384-507）：**模型不负责提交**。

- 代码在每次工具输出上扫旗，扫到就交（不再等模型想起 `report_flag`）；
- 交完把判定写回工具返回（判对/判错/进度），模型才知道自己刚才那个值对不对；
- 同一入口累计错旗够多就升级成"诱饵服务"，停止在那上面浪费轮次
  （AgentLSD 2609.19140：放假旗会让解出来的题平均多花 20 轮、2000 token）。

关键设计：自动扫旗**复用 `report_flag`**（下面测试里叫 submitter），所以闸门、
5 秒间隔、证据锚、判错记账、诱饵识别只有一份实现。
"""
from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import db as db_mod  # noqa: E402
from backend.ctfagent.agents import tools as T  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402

PID = "p74_flag"


# 全程共用一个事件循环：aiosqlite 的连接绑在创建它的循环上，
# 每个断言各起一个 asyncio.run 会让它的工作线程回调到已关闭的循环
# （实测表现：测试全绿但 pytest 结尾挂住不退出）。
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
    # 注意：不能只挑 `db is db_mod.db` 的模块——前一个测试文件可能在 fixture 生效
    # 期间才 import 某个模块，于是它把**当时的临时库**绑死了；按类型替换才不漏。
    for name, mod in list(sys.modules.items()):
        if not name.startswith("backend.ctfagent"):
            continue
        cur = getattr(mod, "db", None)
        if isinstance(cur, db_mod.Database) and cur is not d:
            monkeypatch.setattr(mod, "db", d, raising=False)
    yield d
    _run(d.close())


def _ctx(tmp_path, *, bench: bool = True) -> AgentContext:
    ctx = AgentContext(
        project_id=PID,
        workspace_dir=str(tmp_path / "ws"),
        loot_dir=str(tmp_path / "loot"),
        scope=Scope(targets=[], mode="strict"),
        guard=Guard(Scope(targets=[], mode="strict")),
    )
    ctx.project = {"id": PID, "config": {"benchmark": {"unique_code": "mk-1"}}}
    ctx.objective = "flag"
    ctx.benchmark = {"unique_code": "mk-1"} if bench else {}
    ctx.active_host = "10.0.0.5"
    # 别让"拿满分"分支触发 request_full_score_stop（它会起后台任务，asyncio.run 收尾时可能挂住）
    ctx.flags_needed = 5
    ctx.flags_correct = 0
    return ctx


def _event(d, *, type_: str, payload: dict, project_id: str = PID):
    _run(d.execute(
        "INSERT INTO events(project_id, ts, type, payload) VALUES(?,?,?,?)",
        (project_id, time.time(), type_, json.dumps(payload)),
    ))


class _Submitter:
    """假的 report_flag：记录被交上来的值，返回一段可控文案。"""

    def __init__(self, text="flag 已记录且得分。未齐，继续夺取剩余 flag（1/1）。", is_error=False):
        self.calls: list[dict] = []
        self.text = text
        self.is_error = is_error

    async def __call__(self, args):
        self.calls.append(dict(args))
        return {"content": [{"type": "text", "text": self.text}], "is_error": self.is_error}


# ---------------------------------------------------------------------------
# 1. 扫到就交
# ---------------------------------------------------------------------------


def test_auto_submits_flag_found_in_output(tmpdb, tmp_path):
    ctx = _ctx(tmp_path)
    sub = _Submitter()
    note = _run(T._auto_submit_flags(ctx, sub, "HTTP/1.1 200\nflag{easy-0001}\n"))
    assert [c["flag"] for c in sub.calls] == ["flag{easy-0001}"]
    assert sub.calls[0].get("auto") is True, "自动扫旗要能被统计出来（事件里 auto=true）"
    assert "【旗·自动】" in note and "flag{easy-0001}" in note
    assert "flag{easy-0001}" in ctx._auto_flag_seen


def test_auto_submit_dedupes_across_calls(tmpdb, tmp_path):
    ctx = _ctx(tmp_path)
    sub = _Submitter()
    _run(T._auto_submit_flags(ctx, sub, "flag{dup-0001}"))
    note = _run(T._auto_submit_flags(ctx, sub, "again: flag{dup-0001}"))
    assert len(sub.calls) == 1
    assert note == ""


def test_auto_submit_skips_captured(tmpdb, tmp_path):
    ctx = _ctx(tmp_path)
    ctx.flags_captured.append({"value": "flag{got-0001}", "correct": True})
    sub = _Submitter()
    assert _run(T._auto_submit_flags(ctx, sub, "flag{got-0001}")) == ""
    assert sub.calls == []


def test_auto_submit_off_when_not_benchmark(tmpdb, tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, bench=False)
    sub = _Submitter()
    assert _run(T._auto_submit_flags(ctx, sub, "flag{local-0001}")) == ""
    assert sub.calls == [], "非托管局不该自动交旗"


def test_auto_submit_disabled_by_setting(tmpdb, tmp_path, monkeypatch):
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "auto_scan_flags", False, raising=False)
    ctx = _ctx(tmp_path)
    sub = _Submitter()
    assert _run(T._auto_submit_flags(ctx, sub, "flag{off-0001}")) == ""
    assert sub.calls == []


def test_auto_submit_queues_when_within_5s(tmpdb, tmp_path):
    ctx = _ctx(tmp_path)
    ctx._last_flag_submit_at = time.time() - 1  # 距上次不足 5 秒
    sub = _Submitter()
    note = _run(T._auto_submit_flags(ctx, sub, "flag{wait-0001}"))
    assert sub.calls == [], "平台要求两次提交间隔 ≥5 秒，这里不该硬交"
    assert "排队" in note
    assert ctx._auto_flag_pending == ["flag{wait-0001}"]
    # 5 秒后下一次工具返回时把排队的交掉
    ctx._last_flag_submit_at = time.time() - 30
    note2 = _run(T._auto_submit_flags(ctx, sub, "no flag here"))
    assert [c["flag"] for c in sub.calls] == ["flag{wait-0001}"]
    assert "【旗·自动】" in note2
    assert ctx._auto_flag_pending == []


def test_auto_submit_keeps_pending_on_platform_error(tmpdb, tmp_path):
    ctx = _ctx(tmp_path)
    sub = _Submitter(text="提交失败[invalid_state]: 撞状态", is_error=True)
    note = _run(T._auto_submit_flags(ctx, sub, "flag{err-0001}"))
    assert "排队重试" in note
    assert ctx._auto_flag_pending == ["flag{err-0001}"]
    assert "flag{err-0001}" not in ctx._auto_flag_seen


# ---------------------------------------------------------------------------
# 2. 包装层：自动扫旗的反馈要出现在工具返回里
# ---------------------------------------------------------------------------


def test_wrapper_appends_feedback_and_records_output(tmpdb, tmp_path):
    ctx = _ctx(tmp_path)
    sub = _Submitter()

    async def _fake_tool(args):
        return {"content": [{"type": "text", "text": "attachment:\nflag{wrapped-01}\n"}]}

    _fake_tool._ctfagent_name = "read_file"   # 证据类工具：既落 tool_result，也扫旗
    wrapped = T._with_evidence_record(ctx, _fake_tool, sub)
    out = _run(wrapped({"path": "a.txt"}))
    text = out["content"][0]["text"]
    assert "【旗·自动】" in text and "flag{wrapped-01}" in text
    rows = _run(tmpdb.fetchall(
        "SELECT payload FROM events WHERE project_id=? AND type='tool_result'", (PID,)))
    assert rows and "flag{wrapped-01}" in rows[-1]["payload"]


def test_wrapper_scans_but_does_not_double_record_run_cmd(tmpdb, tmp_path):
    """run_cmd 自己会 emit tool_result，桥接层不能重复记一条（只补扫旗）。"""
    ctx = _ctx(tmp_path)
    sub = _Submitter()

    async def _fake_tool(args):
        return {"content": [{"type": "text", "text": "flag{scanned-01}"}]}

    _fake_tool._ctfagent_name = "run_cmd"
    out = _run(T._with_evidence_record(ctx, _fake_tool, sub)({"command": "id"}))
    assert "【旗·自动】" in out["content"][0]["text"]
    rows = _run(tmpdb.fetchall(
        "SELECT payload FROM events WHERE project_id=? AND type='tool_result'", (PID,)))
    assert rows == [], "run_cmd 的 tool_result 由它自己发，桥接层不该重复"


# ---------------------------------------------------------------------------
# 3. 判错反馈 / 诱饵识别（走真实的 report_flag）
# ---------------------------------------------------------------------------


def _tools(ctx):
    return {t._ctfagent_name: t for t in T.build_ctfagent_tools(ctx)}


def _patch_submit(monkeypatch, correct: bool):
    from backend.ctfagent import benchmark as bm

    async def _submit(project, flag):
        return {"correct": correct, "awarded": 300 if correct else 0}

    monkeypatch.setattr(bm, "submit_flag", _submit)


def _submit_one(tools, ctx, flag: str, dbh):
    _event(dbh, type_="tool_result", payload={"stdout_preview": f"got {flag}"})
    ctx._last_flag_submit_at = 0.0  # 跳过 5 秒间隔
    return _run(tools["report_flag"]({"flag": flag, "host": "10.0.0.5"}))


def test_wrong_flag_feedback_and_decoy(tmpdb, tmp_path, monkeypatch):
    async def no_burst(*_args, **_kwargs):
        return {"recent_60s": 0, "cooldown": 0.0, "last_error_at": 0.0,
                "evidence_required": False}

    # This case isolates decoy accounting; burst cooldown has its own behavior tests.
    monkeypatch.setattr(T, "_flag_burst_state", no_burst)
    ctx = _ctx(tmp_path)
    _patch_submit(monkeypatch, correct=False)
    tools = _tools(ctx)

    texts = []
    for i in range(6):
        res = _submit_one(tools, ctx, f"flag{{wrong-{i:04d}}}", tmpdb)
        texts.append(res["content"][0]["text"])

    assert "不正确" in texts[0] and "【诱饵】" not in texts[0]
    assert "【诱饵】" in texts[2], "第 3 面错旗就该提醒可能是诱饵"
    assert "【诱饵服务】" in texts[5], "第 6 面错旗应把该入口标成诱饵服务"
    rows = _run(tmpdb.fetchall(
        "SELECT payload FROM events WHERE type='node' AND project_id=?", (PID,)))
    keys = [json.loads(r["payload"]).get("key") or "" for r in rows]
    assert any("honeypot:decoy:" in k for k in keys), keys


def test_correct_flag_feedback(tmpdb, tmp_path, monkeypatch):
    ctx = _ctx(tmp_path)

    async def _no_milestone(*a, **kw):
        return None

    monkeypatch.setattr(T, "persist_milestone", _no_milestone)
    monkeypatch.setattr(T, "_schedule_milestone", lambda *a, **kw: None)
    _patch_submit(monkeypatch, correct=True)
    tools = _tools(ctx)
    res = _submit_one(tools, ctx, "flag{right-0001}", tmpdb)
    text = res["content"][0]["text"]
    assert ("得分" in text) or ("已齐" in text), text


def test_auto_submit_skips_values_the_model_typed_in_args(tmpdb, tmp_path):
    """只出现在命令入参里的值不交：`echo flag{fake}` 不能被代码当成真旗。

    这条对齐 rui-ctf-agent 的 provenance 分级（flags.py:74-88）：证据必须来自
    工具**输出**；模型自己敲进去的串只能算"输入"，之后真出现在返回里才升级。
    没有这道闸，自动提交会把"编旗"从模型手里搬到代码手里。
    """
    ctx = _ctx(tmp_path)
    sub = _Submitter()
    text = "flag{fake-in-args}   <- 命令回显\n其他输出\n"
    note = _run(T._auto_submit_flags(ctx, sub, text, {"command": "echo flag{fake-in-args}"}))
    assert sub.calls == [], note
    # 同一面旗真出现在返回里（且不在入参里）时才交
    _run(T._auto_submit_flags(ctx, sub, "server says flag{real-from-body}", {"command": "curl /"}))
    assert [c["flag"] for c in sub.calls] == ["flag{real-from-body}"]


def test_auto_submit_skips_reading_our_own_artifacts(tmpdb, tmp_path):
    """读自己的台账/落盘回读/系统提示不算证据（实测：模型回读自己落的 raw-*.txt，
    里面的示例旗被自动提交当真旗交了）。"""
    ctx = _ctx(tmp_path)
    sub = _Submitter()
    for args in (
        {"command": "cat FINDINGS.md"},
        {"command": "sed -n '1,40p' raw/raw-3cb6a351.txt"},
        {"path": "/opt/ctf-agent/backend/data/workspaces/p_1/raw/raw-ab12cd34.txt"},
        {"command": "cat .pi-system-lead.txt"},
        {"command": "grep flag /opt/ctf-agent/playbooks/cards/*.md"},
    ):
        out = _run(T._auto_submit_flags(ctx, sub, "hint: flag{from_own_notes}", args))
        assert out == "", args
    assert sub.calls == [], sub.calls


def test_auto_submit_skips_flag_already_accepted_elsewhere(tmpdb, tmp_path):
    """同一面旗在别的题上已经验过，本题不再重交（跨题台账/邻题串味护栏）。"""
    ctx = _ctx(tmp_path)
    _run(tmpdb.execute(
        "INSERT INTO flags(id, project_id, unique_code, flag_index, value, submitted,"
        " correct, awarded, created_at) VALUES(?,?,?,?,?,?,?,?,?)",
        ("fl_x", "p_other", "mk-other", 1, "flag{shared-flag}", 1, 1, 200.0, 1.0)))
    sub = _Submitter()
    note = _run(T._auto_submit_flags(ctx, sub, "server: flag{shared-flag}"))
    assert sub.calls == [], "别的题已验过的旗不该在这题重交"
    assert "跨题串味" in note
