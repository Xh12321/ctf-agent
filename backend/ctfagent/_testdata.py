"""测试用数据资产存在性检查（2026-12-16，test10 报告建议）。

源码包（`ctf-agent-src.zip`）不含 `tools/deskb_data`（40MB 知识库）和
`tools/wordlists` 全量词表 —— 它们在镜像/部署环境才提供。
依赖这些资产的测试在缺数据时应 **skip** 而不是 fail，否则「0 failed」
只对完整镜像成立，容易被误判成回归。

用法（在测试开头）：
    from backend.ctfagent._testdata import require_deskb, require_wordlists, require_vuln_kb
    require_deskb()   # 缺数据就 pytest.skip(...)
"""
from __future__ import annotations

from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
_DESK = REPO / "tools" / "deskb_data"
_WL = REPO / "tools" / "wordlists"


def _skip(what: str, where: str) -> None:
    pytest.skip(f"data asset missing: {what}（{where} 不在源码包里；仅镜像/部署环境提供）")


def require_deskb() -> None:
    """需要 tools/deskb_data 核心层（deskb.py `available()` 依赖的文件）的测试。

    2026-12-24 审计：旧守卫只看 `docs/` 目录。源码包里可能只剩 docs（部分
    导入/被裁剪），于是守卫放行、`deskb.py` 却因缺 techniques.json/atoms.json
    直接退出 1，测试 fail 而不是 skip。
    """
    core = [(_DESK / "techniques.json"), (_DESK / "atoms.json")]
    if not all(p.is_file() and p.stat().st_size > 0 for p in core):
        _skip("tools/deskb_data 核心层（techniques.json / atoms.json）", "tools/deskb_data")


def require_kb_writeups() -> None:
    """需要 deskb writeups 的测试。"""
    if not (_DESK / "wp").is_dir() or not any((_DESK / "wp").iterdir()):
        _skip("tools/deskb_data/wp", "tools/deskb_data")


def require_wordlists() -> None:
    """需要 tools/wordlists 全量词表（unix_passwords / lookup_device_defaults 等）的测试。"""
    need = [(_WL / "unix_passwords.txt"), (_WL / "lookup_device_defaults.py")]
    if not all(p.is_file() for p in need):
        _skip("tools/wordlists 词表与 lookup 脚本", "tools/wordlists")


def require_vuln_kb() -> None:
    """需要 tools/cve.py 的 nuclei/PoC 索引数据的测试。"""
    try:
        from backend.ctfagent import vuln
        st = vuln.stats()
    except Exception:
        st = {}
    if not (st.get("files") or 0):
        _skip("漏洞情报库索引（nuclei/PoC）", "tools/nuclei_kit + tools/cve.py")
