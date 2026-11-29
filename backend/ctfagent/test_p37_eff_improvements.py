"""P37 回归：五项效率整改（2026-11-27）。

实测依据（g-series 那轮，40 题 / 6295 往返）：

| 现象 | 数字 |
|---|---|
| `hunt stopped` | 858 次（thought 681，**100% 来自 `finding-review:*`**） |
| heredoc 整份重写 / sed 小段读 | 784 / 411 |
| 越界拦截（邻题入口误判） | 38 次，波及 18 题 |
| 单题 404 | g-23 一题 196 次（占该题请求 53%） |
| 连接失败 | 173 次 |

本文件锁死：

1. 停跑后不再开复核会话（`review_idle_sessions` 默认 False）；
2. 新增 `read_file` / `edit_file` / `write_file`，且路径限定在工作区内；
3. 守卫用的「本题入口」快照会刷新（容器换址后不再误判本题真入口）；
4. 同 host 连续 404 到阈值给出「目录枚举低产」提示，2xx 清零；
5. 起容器后单独等焦点入口就绪；
6. 回合内经验当场回流（TURN_LESSONS.md + 下一回合注入）。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import backend.ctfagent.agents.tools as T  # noqa: E402
from backend.ctfagent.agents.turn_lessons import (  # noqa: E402
    append_lessons,
    format_lessons,
)
from backend.ctfagent.config import Settings  # noqa: E402


# ---------------------------------------------------------------- P37-2 新工具

def test_new_file_tools_registered():
    names = set(T.tool_names())
    for n in ("read_file", "edit_file", "write_file"):
        assert n in names, f"缺工具 {n}"


def test_tools_describe_antipattern():
    """提示里必须明确反对 sed 小段读 / heredoc 整份重写，否则模型照旧。"""
    src = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    assert "read_file" in src and "edit_file" in src and "write_file" in src
    assert "cat > f <<EOF" in src, "没点名禁止 heredoc 重写"


def test_workspace_path_guard_blocks_escape(tmp_path):
    ws = str(tmp_path / "ws")
    (tmp_path / "ws").mkdir()
    ok, why = T._ws_guard(ws, "a.py")
    assert ok is not None and str(ok).endswith("/a.py")
    ok2, _ = T._ws_guard(ws, str(tmp_path / "ws" / "sub" / "b.py"))
    assert ok2 is not None
    bad, why = T._ws_guard(ws, "../outside.py")
    assert bad is None and "越界" in why
    bad2, _ = T._ws_guard(ws, "/etc/passwd")
    assert bad2 is None
    bad3, _ = T._ws_guard("", "a.py")
    assert bad3 is None


# ---------------------------------------------------------------- P37-3 守卫快照

def test_refresh_entry_guards_updates_own_addrs_and_port(monkeypatch):
    proj = {
        "id": "p_x", "target": "10.0.179.139", "ports": [80, 9999],
        "config": {"benchmark": {
            "container_addr": ["10.0.179.139:9999", "10.0.179.136:80"],
            "entry_focus": "10.0.179.139:9999",
        }},
    }

    async def _gp(_pid):
        return proj

    import backend.ctfagent.projects as projects_mod

    monkeypatch.setattr(projects_mod, "get_project", _gp)
    ctx = SimpleNamespace(
        project_id="p_x", project={"target": "10.0.179.137", "ports": [80]},
        own_addrs={"10.0.179.137:9999"}, primary_port=9999, scope=SimpleNamespace(mode="strict"),
        workspace_dir="/tmp", run_id="r1",
    )
    asyncio.run(T._refresh_entry_guards(ctx))
    assert "10.0.179.139:9999" in (ctx.own_addrs or set()), (
        f"own_addrs 没刷新，守卫还会把本题真入口当邻题：{ctx.own_addrs}"
    )
    assert ctx.primary_port == 9999
    # 5s 内不重复读库
    ts = ctx._entry_guards_ts
    asyncio.run(T._refresh_entry_guards(ctx))
    assert ctx._entry_guards_ts == ts


# ---------------------------------------------------------------- P37-4 404 提示

def _ctx():
    return SimpleNamespace(project_id="p_x", workspace_dir="/tmp", run_id="r1")


def test_404_hint_only_after_threshold():
    ctx = _ctx()
    for _ in range(T._404_HINT_AT - 1):
        assert T._note_http404(ctx, "http://10.0.0.1/a", 404) == ""
    hint = T._note_http404(ctx, "http://10.0.0.1/b", 404)
    assert "目录枚举低产" in hint, hint


def test_404_counter_resets_on_success():
    ctx = _ctx()
    for _ in range(3):
        T._note_http404(ctx, "http://10.0.0.2/a", 404)
    T._note_http404(ctx, "http://10.0.0.2/ok", 200)
    assert not (ctx._http404_book or {}).get("10.0.0.2")
    for _ in range(T._404_HINT_AT - 1):
        assert T._note_http404(ctx, "http://10.0.0.2/x", 404) == ""


def test_404_counts_per_host():
    ctx = _ctx()
    for _ in range(T._404_HINT_AT - 1):
        T._note_http404(ctx, "http://a.test/x", 404)
    # b.test 是另一台主机，计数独立：不该被 a.test 的连击带着提示
    assert T._note_http404(ctx, "http://b.test/y", 404) == ""
    # a.test 到阈值才提示
    assert "目录枚举低产" in T._note_http404(ctx, "http://a.test/z", 404)


# ---------------------------------------------------------------- P37-1 复核会话

def test_review_idle_sessions_default_off():
    assert Settings.model_fields["review_idle_sessions"].default is False


def test_drain_skips_when_idle_sessions_disabled(monkeypatch):
    import backend.ctfagent.review.jobs as J
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "review_idle_sessions", False, raising=False)
    called = {"idle": 0}

    async def _run_idle(*_a, **_k):
        called["idle"] += 1

    async def _pending(_pid):
        return [{"id": "f1", "title": "t", "_review_mode": "both"}]

    monkeypatch.setattr(J, "_run_idle", _run_idle)
    import backend.ctfagent.graph.store as store_mod
    monkeypatch.setattr(store_mod, "findings_pending_review", _pending)
    J._DRAINING.discard("p_x")
    asyncio.run(J._drain({"id": "p_x"}))
    assert called["idle"] == 0, "停跑后仍然开了复核会话（会全被 hunt stopped 挡回）"
    assert "p_x" not in J._DRAINING, "_DRAINING 没释放，之后永远排不进"


# ---------------------------------------------------------------- P37-5 就绪等待

def test_start_challenge_waits_for_focus_entry():
    src = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    seg = src[src.index("if focus:"):]
    seg = seg[: seg.index("if surfaces:")]
    assert "wait_addrs_ready" in seg, "焦点入口没有单独等就绪"


# ---------------------------------------------------------------- P37-6 回合内回流

def test_turn_lessons_append_dedupe_and_inject(tmp_path):
    ws = str(tmp_path)
    n1 = append_lessons(ws, 1, ["未授权访问后台 → 任意文件读取（可复用）"])
    assert n1 == 1
    n2 = append_lessons(ws, 2, ["未授权访问后台 → 任意文件读取（可复用）"])
    assert n2 == 0, "同一条结论被重复沉淀"
    append_lessons(ws, 2, ["命令注入走参数拼接触发"])
    block = format_lessons(ws, limit=6)
    assert "本回合新沉淀" in block
    assert "任意文件读取" in block and "命令注入" in block
    # 含 IP/flag 的原文必须脱敏
    append_lessons(ws, 3, ["攻击 10.1.2.3 上的 flag{deadbeef} 拿到了"])
    txt = (tmp_path / "TURN_LESSONS.md").read_text(encoding="utf-8")
    assert "10.1.2.3" not in txt and "flag{deadbeef}" not in txt


def test_turn_lessons_wired_into_turn_instruction_and_loop():
    prompts = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    assert "_turn_lessons_block(workspace)" in prompts, "回合指令没注入本回合沉淀"
    loop = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "capture_marks" in loop and "record_turn" in loop, "loop 没接回合内回流"
