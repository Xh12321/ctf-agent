"""P72 源码指纹：托管部署自证「跑的是不是这次提交的代码」。

为什么值得防回归：
2026-12-03 那轮本地验证挂的是 12-02 的 loop.py 快照，P71 的 _kb_nudge 压根没进
容器，而 /api/health 只回 "ok" + 版本号 —— 于是「机制没生效」和「机制没部署」
分不开，白查了半天。指纹进 health 之后，上平台第一件事就是比对指纹。

构造方式：直接调 `source_fingerprint()`（读真实仓库文件），不 mock 文件系统；
只有「文件变了指纹要变」这类用例才用 tmp_path monkeypatch REPO_ROOT。
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_fingerprint_shape():
    from backend.ctfagent.app_version import source_fingerprint

    fp = source_fingerprint()
    assert re.fullmatch(r"[0-9a-f]{12}", fp["fingerprint"]), fp["fingerprint"]
    assert fp["version"], "版本号不该为空"
    assert isinstance(fp["files"], dict) and fp["files"], "关键文件表不该为空"
    # 五个关键文件都在，且都不是 missing（仓库里必然存在）
    for name in ("tools.py", "prompts.py", "loop.py", "benchmark.py", "kb.py"):
        assert name in fp["files"], f"{name} 没进指纹"
        assert fp["files"][name] != "missing", f"{name} 读不到"
        assert re.fullmatch(r"[0-9a-f]{12}", fp["files"][name])


def test_fingerprint_stable_and_order_insensitive():
    """同内容多次调用结果一致；_SRC_FILES 顺序不影响指纹（内部有排序）。"""
    from backend.ctfagent import app_version as av

    a = av.source_fingerprint()
    b = av.source_fingerprint()
    assert a["fingerprint"] == b["fingerprint"]
    orig = av._SRC_FILES
    try:
        av._SRC_FILES = tuple(reversed(orig))
        c = av.source_fingerprint()
    finally:
        av._SRC_FILES = orig
    assert c["fingerprint"] == a["fingerprint"]


def test_fingerprint_changes_when_source_changes(tmp_path, monkeypatch):
    """内容变一位，指纹就必须变 —— 否则它证明不了「部署的是哪份代码」。"""
    from backend.ctfagent import app_version as av

    fake = tmp_path
    target = fake / "backend" / "ctfagent" / "agents" / "tools.py"
    target.parent.mkdir(parents=True)
    target.write_text("# v1\n", encoding="utf-8")
    monkeypatch.setattr(av, "REPO_ROOT", fake)
    monkeypatch.setattr(av, "_SRC_FILES", ("backend/ctfagent/agents/tools.py",))
    first = av.source_fingerprint()
    target.write_text("# v2\n", encoding="utf-8")
    second = av.source_fingerprint()
    assert first["fingerprint"] != second["fingerprint"]
    assert first["files"]["tools.py"] != second["files"]["tools.py"]


def test_missing_file_marked_not_crashing(tmp_path, monkeypatch):
    """镜像里少了某个文件（例如裁剪过）也要能出指纹，而不是 500。"""
    from backend.ctfagent import app_version as av

    monkeypatch.setattr(av, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(av, "_SRC_FILES", ("backend/ctfagent/agents/tools.py",))
    fp = av.source_fingerprint()
    assert fp["files"]["tools.py"] == "missing"
    assert fp["fingerprint"] == ""  # 一个都读不到时给空串，别给假指纹


def test_git_snapshot_without_git(tmp_path, monkeypatch):
    from backend.ctfagent import app_version as av

    monkeypatch.setattr(av, "REPO_ROOT", tmp_path)
    snap = av._git_snapshot()
    assert snap == {"git_head": None, "git_dirty": None}


def test_health_wires_fingerprint():
    """health 必须把指纹带出去（这是运维唯一能一眼比对的地方）。

    两个分支都要带：带鉴权的面板访问走正常返回，而**本机探活（docker
    healthcheck）走的是循环用户短路分支**——只补正常分支的话，平台上看
    `docker inspect .State.Health` 仍然只能看到 {"ok": true}，等于没做。
    """
    src = (REPO / "backend/ctfagent/api/routes.py").read_text(encoding="utf-8")
    assert "source_fingerprint" in src
    # 正常分支
    assert '"source": source_fingerprint()' in src
    # 循环用户短路分支（本机探活）
    assert '"source": _sfp()' in src
