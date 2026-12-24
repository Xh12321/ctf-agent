"""P79 同族迁移：一道题打出来的东西，同族的题直接带着进场。

为什么值得防回归：
sapper-v2 复盘里最大的得分杠杆就是"同族迁移"（一道题破，40 分钟连拿 12 面旗）。
我们原来只有 `blackboard.infer_cluster()`，而它**只看附件文件名**——服务类题
（我们的大头）永远返回空，于是"跨题同族打法"这条链在实战里是死的。

这里钉五件事：
1. 三个判定信号（产品指纹 / 有辨识度的端口组合 / 题面相似），命中任一即同族，
   并把命中原因写出来（防"乱认亲戚"）；
2. 通用 Web 服务器（nginx/apache/python…）共享**不算**同族；
3. 只开一个 web 端口的题**不算**同族（rui 的教训：一套题里好几道都只开 80/22）；
4. 可迁移内容包括：跨题黑板里的已验证打法、凭据、同族题的 replay 脚本路径；
5. loop 钩子只在本片开头算一次并留日志（要查同父项目下每题的节点，不便宜）。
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
from backend.ctfagent import family as F  # noqa: E402

PID_A = "p79_a"
PID_B = "p79_b"
PID_C = "p79_c"
PARENT = "p79_parent"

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
    # 工作区（replay 脚本）指到临时目录
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "data_dir", str(tmp_path / "data"), raising=False)
    yield d
    _run(d.close())


async def _mk(d, pid, code, *, desc="", parent=PARENT, nodes=()):
    await d.execute(
        "INSERT INTO projects(id, name, kind, target, ports, scope, config, status,"
        " parent_id, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (pid, code, "single", None, None, "{}",
         json.dumps({"description": desc}), "idle", parent, 1.0, 1.0))
    for key, typ, title, detail, tags in nodes:
        await d.execute(
            "INSERT INTO nodes(id, project_id, key, type, title, detail, severity, tags,"
            " status, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (f"n_{pid}_{key}", pid, key, typ, title, detail, "info",
             json.dumps(list(tags)), "open", 1.0, 1.0))


def _svc(port, server):
    return (f"service:10.0.0.5:{port}", "service", f"10.0.0.5:{port} {server}",
            f"开局探测（代码）：HTTP 200，Server {server}", [f"port:{port}", f"host:10.0.0.5"])


# ---------------------------------------------------------------------------
# 1. 判定
# ---------------------------------------------------------------------------


def test_related_by_product(tmpdb):
    _run(_mk(tmpdb, PID_A, "bctf-x1", nodes=[_svc(18083, "BackupPortal/1.0")]))

    async def _scenario():
        await _mk(tmpdb, PID_B, "bctf-x2", nodes=[_svc(18084, "BackupPortal/1.0")])
        a = await F.signature({"id": PID_A})
        b = await F.signature({"id": PID_B})
        return F.related(a, b)

    why = _run(_scenario())
    assert any("同产品" in w and "backupportal" in w for w in why), why


def test_generic_web_server_does_not_make_family(tmpdb):
    _run(_mk(tmpdb, PID_A, "bctf-y1", nodes=[_svc(18081, "nginx/1.24.0")]))

    async def _scenario():
        await _mk(tmpdb, PID_B, "bctf-y2", nodes=[_svc(18082, "nginx/1.25.1")])
        return F.related(await F.signature({"id": PID_A}), await F.signature({"id": PID_B}))

    assert _run(_scenario()) == [], "共享 nginx 不算同族"


def test_single_web_port_is_not_distinctive(tmpdb):
    _run(_mk(tmpdb, PID_A, "bctf-z1", nodes=[_svc(80, "AcmeEasy/1.0")]))
    a = _run(F.signature({"id": PID_A}))
    b = {"products": set(), "ports": {80}, "desc": ""}
    assert F.related(a, b) == []


def test_related_by_ports_and_desc(tmpdb):
    _run(_mk(tmpdb, PID_A, "bctf-w1", desc="一个支持自定义主题渲染的在线工作台",
             nodes=[_svc(18081, "Acme/1.0"), _svc(18082, "Acme/1.0"), _svc(18083, "Acme/1.0")]))

    async def _scenario():
        await _mk(tmpdb, PID_C, "bctf-w2", desc="一个支持自定义主题渲染的在线工作台系统",
                 nodes=[_svc(18081, "Other/2.0"), _svc(18082, "Other/2.0"),
                        _svc(18083, "Other/2.0")])
        a = await F.signature({"id": PID_A})
        c = await F.signature({"id": PID_C})
        return F.related(a, c)

    why = _run(_scenario())
    assert any("同端口组合" in w for w in why), why
    assert any("题面相似" in w for w in why), why


def test_siblings_excludes_self_and_unrelated(tmpdb):
    async def _scenario():
        await _mk(tmpdb, PID_A, "bctf-s1", nodes=[_svc(18084, "Stall/0.0.1")])
        await _mk(tmpdb, PID_B, "bctf-s2", nodes=[_svc(18085, "Stall/0.0.1")])
        await _mk(tmpdb, PID_C, "bctf-s3", nodes=[_svc(18086, "Different/9.9")])
        return await F.siblings({"id": PID_A, "parent_id": PARENT,
                                 "config": {"description": ""}})

    sibs = _run(_scenario())
    codes = [s["code"] for s in sibs]
    assert codes == ["bctf-s2"], codes


# ---------------------------------------------------------------------------
# 2. 可迁移内容 + 渲染
# ---------------------------------------------------------------------------


def test_transferable_pulls_intel_and_scripts(tmpdb, tmp_path, monkeypatch):
    ws = tmp_path / "data" / "workspaces" / PID_B
    ws.mkdir(parents=True)
    (ws / "replay_sqli.sh").write_text("curl -s 'http://t/?q=1'", encoding="utf-8")
    g = tmp_path / "data" / "blackboard-global.json"
    g.write_text(json.dumps([
        {"claim": "Stall 服务对任意输入都 500，但 /debug 回显堆栈",
         "evidence": "curl -i http://t/debug → 200 堆栈", "confidence": "verified",
         "topic": "debug", "source": "bctf-s2", "cluster": "stall"},
        {"claim": "管理员口令 admin:admin 可用", "evidence": "curl -d u=admin → 302 /home",
         "confidence": "verified", "topic": "cred", "cluster": "stall", "source": "bctf-s2"},
    ], ensure_ascii=False), encoding="utf-8")
    tr = F.transferable({"id": PID_B, "code": "bctf-s2", "products": ["stall"]},
                        {"stall"})
    assert any("debug" in t["claim"] for t in tr["tech"]), tr
    assert any("口令" in c["claim"] for c in tr["creds"]), tr
    assert any("replay_sqli.sh" in s for s in tr["scripts"]), tr


def test_related_rejects_category_mismatch_and_unknown_attachment():
    crypto = {"category": "crypto", "no_scene": True, "products": {"acme"}, "ports": set(), "desc": ""}
    misc = {"category": "misc", "no_scene": True, "products": {"acme"}, "ports": set(), "desc": ""}
    unknown = {"category": "", "no_scene": True, "products": {"acme"}, "ports": set(), "desc": ""}
    assert F.related(crypto, misc) == []
    assert F.related(crypto, unknown) == []
    assert F.related(crypto, dict(crypto)) == ["同产品 acme"]


def test_transferable_rejects_foreign_or_unattributed_intel(monkeypatch):
    from backend.ctfagent import blackboard as B

    monkeypatch.setattr(B, "list_global_intel", lambda limit=80: [
        {"claim": "别题的打法", "evidence": "verified evidence", "confidence": "verified",
         "source": "other-project", "cluster": "stall"},
        {"claim": "没有来源的口令 password", "evidence": "verified evidence", "confidence": "verified",
         "source": "", "cluster": "stall"},
        {"claim": "本题已验证打法", "evidence": "verified evidence", "confidence": "verified",
         "source": "p79_b", "cluster": "stall"},
    ])
    monkeypatch.setattr(F, "_replay_scripts", lambda _pid: [])
    tr = F.transferable({"id": PID_B, "code": "bctf-s2", "products": ["stall"]}, {"stall"})
    assert [x["claim"] for x in tr["tech"]] == ["本题已验证打法"]
    assert tr["creds"] == []


def test_replay_cmd_returns_full_safe_command():
    assert F.replay_cmd("/tmp/replay_test.py") == "python3 /tmp/replay_test.py"
    assert F.replay_cmd("/tmp/replay test.sh") == "bash '/tmp/replay test.sh'"
    assert F.replay_cmd("/tmp/replay-test") == "/tmp/replay-test"


def test_render_has_sibling_and_transfers():
    sibs = [{"id": "p_x", "code": "bctf-s2", "reasons": ["同产品 stall"],
             "products": ["stall"], "ports": [18085]}]
    tr = {"p_x": {"tech": [{"claim": "debug 端点回显堆栈"}],
                  "creds": [{"claim": "admin:admin 可用"}],
                  "scripts": ["/data/workspaces/p_x/replay_sqli.sh"]}}
    text = F.render(sibs, tr)
    assert "同族题" in text and "bctf-s2" in text
    assert "已验证打法" in text and "凭据" in text and "replay_sqli.sh" in text


def test_note_empty_without_family(tmpdb):
    async def _scenario():
        await _mk(tmpdb, PID_A, "bctf-n1", nodes=[_svc(18086, "Unique/1.0")])
        return await F.note({"id": PID_A, "parent_id": PARENT, "config": {}})

    assert _run(_scenario()) == ""


# ---------------------------------------------------------------------------
# 3. loop 接线
# ---------------------------------------------------------------------------


def test_loop_family_note_injects_and_logs(tmpdb):
    from backend.ctfagent.engine import loop as L

    async def _scenario():
        await _mk(tmpdb, PID_A, "bctf-f1", nodes=[_svc(18084, "Stall/0.0.1")])
        await _mk(tmpdb, PID_B, "bctf-f2", nodes=[_svc(18085, "Stall/0.0.1")])
        proj = {"id": PID_A, "parent_id": PARENT, "config": {"description": ""}}
        text = await L._family_note(proj, PID_A, "run_f", 1, 0)
        logs = await tmpdb.fetchall(
            "SELECT payload FROM events WHERE project_id=? AND type='log'", (PID_A,))
        return text, logs

    text, logs = _run(_scenario())
    assert "同族题" in text and "bctf-f2" in text
    assert any("同族迁移" in (r["payload"] or "") for r in logs), logs
