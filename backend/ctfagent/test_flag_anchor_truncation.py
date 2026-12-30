"""旗闸门的"截断误杀"回归（2026-12-30，来自 CourseCrack 第二轮日志）。

那轮的真实事故：docx XXE 读 `/etc/passwd`，`dbrepl` 那行领着 DB 主从复制口令
（一个真 flag），它就躺在 run_cmd 输出的第 3KB 左右，但：

- run_cmd 落库时 `stdout_preview` 只有 1.5KB 且**不带 `flag_hits`** → 事件里没有；
- 兜底去扫 `workspace/raw/*.txt` 时，原来 `sorted(glob)[-60:]` 是**按文件名哈希**
  截断，跑久了 raw 文件上百个，真正刚写的那个可能根本不在切片里。

于是旗闸门判"这个值没出现在任何工具输出里 → 多半是你编的"，模型信了，旗丢了。
这三处都已经改掉，这里钉死行为：

1. 大文件读尾部也能锚住（旗常在输出末尾）；
2. raw 文件多到上百个时，按 mtime 取最近的，不受文件名哈希影响；
3. 自动扫描出来的候选（代码从输出里扫的）不再被"历史缓冲区"复核误杀，
   但模型自己手交一个输出里没有的值仍然被拦（防线不能松）。
"""
from __future__ import annotations

import asyncio
import json
import os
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

PID = "p_flag_anchor"
FLAG = "flag{dbrepl-3f9a1c}"


@pytest.fixture()
def ctx(tmp_path, monkeypatch):
    """真 sqlite（events 表）+ 空工作区：只让 raw 文件当证据来源。"""
    from backend.ctfagent import events as ev_mod

    db = db_mod.Database(str(tmp_path / "t.db"))
    asyncio.run(db.connect())
    monkeypatch.setattr(db_mod, "db", db)
    monkeypatch.setattr(ev_mod, "db", db)
    monkeypatch.setattr(T, "db", db, raising=False)

    ws = tmp_path / "ws"
    (ws / "raw").mkdir(parents=True, exist_ok=True)
    c = AgentContext(
        project_id=PID,
        workspace_dir=str(ws),
        loot_dir=str(tmp_path / "loot"),
        scope=Scope(targets=[], mode="strict"),
        guard=Guard(Scope(targets=[], mode="strict")),
    )
    c.project = {"id": PID, "config": {}}
    c.objective = "flag"
    c.run_id = "run-anchor"
    yield c
    asyncio.run(db.close())


def _write_raw(ws: Path, name: str, body: str, *, mtime: float) -> Path:
    fp = ws / "raw" / name
    fp.write_text(body, encoding="utf-8")
    os.utime(fp, (mtime, mtime))
    return fp


def test_flag_beyond_first_1500_chars_still_anchors(ctx):
    """旗在 3KB 之后（那次事故的形状）：整份输出落盘时仍然要能锚住。"""
    body = "A" * 3000 + f"\ndbrepl:x:998:998:DB replication password {FLAG}:/home/dbrepl:/sbin/nologin\n"
    _write_raw(ctx.workspace_dir and Path(ctx.workspace_dir), "raw-aaaa1111.txt", body, mtime=1000.0)
    assert asyncio.run(T._flag_appears_in_output(ctx, FLAG)) is True


def test_tail_of_a_large_raw_file_is_read(ctx):
    """>400KB 的文件读尾部：旗落在最后几行时也要能锚住。"""
    body = ("x" * 500_000) + f"\nkey={FLAG}\n"
    _write_raw(Path(ctx.workspace_dir), "raw-bbbb2222.txt", body, mtime=1000.0)
    assert asyncio.run(T._flag_appears_in_output(ctx, FLAG)) is True


def test_recent_raw_file_survives_the_slice(ctx):
    """raw 文件上百个时，按 mtime 取最近的，不受文件名哈希排序影响。"""
    ws = Path(ctx.workspace_dir)
    # 100 个"文件名排在后面"的旧文件（哈希以 z 结尾的会排在 sorted() 末尾）
    for i in range(100):
        _write_raw(ws, f"raw-zzzz{i:04d}.txt", "nothing here", mtime=1000.0 + i)
    # 真正写着旗的文件：文件名排在最前（sorted 时会被 [-60:] 切掉），但 mtime 最新
    _write_raw(ws, "raw-0000aaaa.txt", f"ok {FLAG} ok", mtime=5000.0)
    assert asyncio.run(T._flag_appears_in_output(ctx, FLAG)) is True


def test_model_supplied_value_still_blocked_when_absent(ctx):
    """防线不能松：模型自己写出来、输出里没有的值仍然判"不在输出里"。"""
    _write_raw(Path(ctx.workspace_dir), "raw-cccc3333.txt", "nothing", mtime=1000.0)
    assert asyncio.run(T._flag_appears_in_output(ctx, "flag{made-up-by-model}")) is False


def test_auto_scanned_candidate_is_proven_by_construction(ctx):
    """自动扫描的候选带着出处（ctx 私有集合），不再被历史缓冲区复核误杀。"""
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    # ① 扫描侧写入出处
    i = src.index("ctx._auto_flag_proven = _prov")
    assert "_prov = set(getattr(ctx, \"_auto_flag_proven\", None) or set())" in src[i - 200:i + 50]
    # ② 闸门侧读出处，且仍保留"模型手交要过闸"的分支
    j = src.index('_auto_proven = flag in (getattr(ctx, "_auto_flag_proven", None) or set())')
    block = src[j:j + 300]
    assert "if not _auto_proven and not await _flag_appears_in_output(ctx, flag):" in block


def test_run_cmd_event_keeps_deep_output_and_flag_hits():
    """run_cmd 落库：预览 20KB 且带 flag_hits（原来 1.5KB 且没有 flag_hits）。"""
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    k = src.index('"stdout_preview": (res.stdout or "")[:20000]')
    block = src[k:k + 400]
    assert '"flag_hits": flag_hits(' in block


def test_block_message_does_not_accuse_when_auto():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    i = src.index("自动扫描到的值复核失败")
    assert "_auto = bool((args or {}).get(\"auto\"))" in src[i - 200:i + 100]
    assert json.dumps("item", ensure_ascii=False)  # 保持 import 使用，避免 ruff 未用
