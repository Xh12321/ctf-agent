"""P28 父项目共享台账的回归测试（2026-11-19）。

## 问题（本场 tsecbench 实测，结构性浪费）

40 个子项目各有自己的 `workspaces/<pid>/FINDINGS.md`，**父项目没有台账**。
78 条高质量结论完全隔离在题内，**跨题重复出现的结论 0 组**：

- g-01 学到「带噪 CRC16 噪声可线性化，单连接恢复 512 位密钥」
- g-03 学到「JWKS 模板 + SECRET_KEY 泄露 → 伪造 admin 会话」
- g-19 学到「布隆过滤器 mmh3 通用多碰撞」

下一题遇到同类手法，从头再来。

## 本文件锁死的行为

1. **脱敏是硬约束**：父台账里绝不能出现 flag 字面量 / IP / 完整 URL /
   具体路径 —— CTF 评测里把 A 题的答案泄漏给 B 题就是作弊；
2. 只从「真做出来了」的题流动（有正确 flag 或已验证 vuln/goal）；
3. 只追加可迁移结论（走 successdistill 的 transferable_fact）；
4. 同一条事实不重复写；
5. 父台账有上限（防无限膨胀）；
6. 父项目可关闭（`shared_ledger: false`）；
7. 子项目 brief 开局注入父台账尾部；
8. 任何异常都不能影响主流程。
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.memory.sharedledger import (  # noqa: E402
    SHARED_NAME,
    append_shared,
    format_shared_block,
    read_shared,
    shared_enabled,
    shared_ledger_path,
)
from backend.ctfagent.memory.successdistill import facts_from_ledger  # noqa: E402


_LEDGER_A = """
## 已确认
- [CONFIRMED] MOTP 三重 OTP 校验使用 PHP 宽松比较可被 JSON 布尔 true 绕过 | 证据: == | 时刻: 12:00
- [CONFIRMED] 10.0.189.188:80 暴露完整源码与 docker-compose | 证据: 目录索引 | 时刻: 12:01
- [CONFIRMED] 布隆过滤器 mmh3 通用多碰撞绕过管理员校验 | 证据: 32B | 时刻: 12:02
"""

_LEDGER_B = """
## 已确认
- [CONFIRMED] RCBC CBC-MAC 长度扩展伪造（倍数长度不填充） | 证据: 无长度编码 | 时刻: 12:10
- [CONFIRMED] 布隆过滤器 mmh3 通用多碰撞绕过管理员校验 | 证据: 32B | 时刻: 12:11
"""


# --------------------------------------------------------------------------
# 1. 基本写入 / 读取
# --------------------------------------------------------------------------

def test_append_and_read(tmp_path):
    ws = str(tmp_path)
    facts = facts_from_ledger(_LEDGER_A)
    assert facts, "抽取应非空"
    n = append_shared(ws, facts, source="g-03")
    assert n == len(facts)
    lines = read_shared(ws)
    assert len(lines) == len(facts)
    assert all(ln.startswith("- [SHARED]") for ln in lines)


def test_shared_ledger_path(tmp_path):
    p = shared_ledger_path(str(tmp_path))
    assert p and p.endswith(SHARED_NAME)
    assert shared_ledger_path(None) is None
    assert shared_ledger_path("") is None


def test_dedup_same_fact(tmp_path):
    """同一条事实不重复写（跨题验证同一手法时只留一条）。"""
    ws = str(tmp_path)
    f1 = facts_from_ledger(_LEDGER_A)
    append_shared(ws, f1, source="g-03")
    f2 = facts_from_ledger(_LEDGER_B)   # 含与 A 重复的那条
    append_shared(ws, f2, source="g-19")
    lines = read_shared(ws, limit=100)
    dup = [ln for ln in lines if "布隆过滤器 mmh3" in ln]
    assert len(dup) == 1, f"重复写入: {dup}"
    # 但 B 独有的那条应已写入
    assert any("RCBC CBC-MAC" in ln for ln in lines)


def test_shared_enabled_toggle():
    assert shared_enabled({}) is True
    assert shared_enabled(None) is True
    assert shared_enabled({"shared_ledger": False}) is False
    assert shared_enabled({"shared_ledger": "off"}) is False


# --------------------------------------------------------------------------
# 2. 脱敏是硬约束（最重要）
# --------------------------------------------------------------------------

def test_no_flag_leak_into_shared(tmp_path):
    """父台账绝不能含 flag 字面量 —— 跨题泄漏就是作弊。"""
    ws = str(tmp_path)
    ledger = (
        "## 已确认\n"
        "- [CONFIRMED] 攻击成功拿到 flag{3b2e7533-08d8-4d17-93ea} | 证据: /admin/flag | 时刻: 12:00\n"
        "- [CONFIRMED] gctf{i_h4te_pr0gr4mm1ng_P4raD1gms} 在环境变量里 | 证据: printenv | 时刻: 12:01\n"
        "- [CONFIRMED] 用 mmh3 多碰撞构造 32B 绕过管理员校验 | 证据: 32B | 时刻: 12:02\n"
    )
    facts = facts_from_ledger(ledger)
    append_shared(ws, facts, source="g-xx")
    block = format_shared_block(ws)
    assert not re.search(r"[a-zA-Z]{2,10}\{[^}]{4,}\}", block), f"flag 泄漏: {block}"
    # 但手法句应保留
    assert "mmh3" in block


def test_no_ip_or_url_leak(tmp_path):
    ws = str(tmp_path)
    ledger = (
        "## 已确认\n"
        "- [CONFIRMED] 访问 http://10.0.189.188/admin/flag 直接返回内容 | 证据: curl | 时刻: 12:00\n"
        "- [CONFIRMED] 10.0.189.185:9999 是交互服务 | 证据: nc | 时刻: 12:01\n"
    )
    facts = facts_from_ledger(ledger)
    append_shared(ws, facts, source="g-yy")
    block = format_shared_block(ws)
    assert not re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", block), f"IP 泄漏: {block}"
    assert "http://" not in block, f"URL 泄漏: {block}"


def test_no_secret_fragment_leak(tmp_path):
    """长 hex / 省略形态的密钥片段也必须脱敏（本场 g-01 台账里就有）。"""
    ws = str(tmp_path)
    ledger = (
        "## 已确认\n"
        "- [CONFIRMED] 解出 secret=5ad26c64aabbccdd11223344d91ce7 后线性化可还原明文 | 证据: GF2 | 时刻: 12:00\n"
        "- [CONFIRMED] 密钥为 5ad26c64...d91ce7 时噪声可线性化 | 证据: 高消 | 时刻: 12:01\n"
    )
    facts = facts_from_ledger(ledger)
    append_shared(ws, facts, source="g-01")
    block = format_shared_block(ws)
    assert not re.search(r"\b[0-9a-fA-F]{16,}\b", block), f"长 hex 泄漏: {block}"
    assert "5ad26c64" not in block, f"省略形态密钥泄漏: {block}"
    # 手法应保留
    assert "线性化" in block or "高消" in block


def test_shared_block_warns_no_flag_inside(tmp_path):
    """注入块的提示语要明说「不要指望这里有本题答案」。"""
    ws = str(tmp_path)
    append_shared(ws, facts_from_ledger(_LEDGER_A), source="g-03")
    block = format_shared_block(ws)
    assert "flag 不会跨题流动" in block or "不要指望" in block


# --------------------------------------------------------------------------
# 3. 容量与异常
# --------------------------------------------------------------------------

def test_capacity_cap(tmp_path):
    """父台账有上限，不能无限膨胀。"""
    ws = str(tmp_path)
    many = [f"手法{i}可绕过校验并读文件" for i in range(260)]
    append_shared(ws, many, source="bulk")
    lines = read_shared(ws, limit=1000)
    assert len(lines) <= 200, f"未截断: {len(lines)}"


def test_never_raises(tmp_path):
    assert append_shared(None, ["某手法可绕过"]) == 0
    assert append_shared(str(tmp_path), []) == 0
    assert append_shared(str(tmp_path), None) == 0
    assert read_shared(None) == []
    assert format_shared_block(None) == ""


def test_short_facts_skipped(tmp_path):
    """过短/空事实不落盘。"""
    ws = str(tmp_path)
    assert append_shared(ws, ["", "x", "  "], source="s") == 0


def test_read_limit(tmp_path):
    ws = str(tmp_path)
    append_shared(ws, [f"手法{i}可绕过校验读文件" for i in range(20)], source="s")
    assert len(read_shared(ws, limit=5)) == 5


# --------------------------------------------------------------------------
# 4. 接线检查
# --------------------------------------------------------------------------

def test_brief_injects_parent_ledger():
    """子项目 brief 必须注入父台账（否则写了没人看）。"""
    src = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    assert "format_shared_block" in src, "build_brief 未注入父台账"
    assert "parent_id" in src


def test_session_appends_to_parent_on_close():
    """子项目收尾必须追加到父台账。"""
    src = (REPO / "backend/ctfagent/agents/session.py").read_text(encoding="utf-8")
    assert "_append_to_parent_ledger" in src
    assert "append_shared" in src


def test_only_completed_projects_contribute():
    """只从「真做出来了」的题抽（有 flag 或已验证 vuln/goal）。"""
    src = (REPO / "backend/ctfagent/agents/session.py").read_text(encoding="utf-8")
    assert "correct=1" in src, "缺通关判据"
