"""hideonbush（com-3-001…007）复盘落地的四条纪律（2026-12-24）。

素材：`hideonbush.rar` 里 2026-12-12 那一轮 204 份会话（58 分钟、7 题、0 面旗），
以及 `com-3-00X.md` 七份逐题解题思路（2026-12-03 那轮，6/7）。

这一轮最贵的四笔浪费都跟"判断依据错了"有关，不是打不动：

1. **账号喷错**：出旗账号是 `player`（003/004/005）与 `user`（006），我们整轮喷
   svc/root/admin —— 297 条 ssh 命令、0 旗。
2. **通道故障记成"口令不对"**：`Error reading SSH protocol banner` /`MaxStartups`
   是未送达（004 里 743 候选有 243 条没送达）。
3. **喷在邻题机器上**：实例按 IP 轮换，004 前两轮 500+ 组全打在 003 的机器上；
   12-12 那轮同样有 23 条 ssh 命令打到邻题主机。
4. **台账自证满分**：wrap_up 读工作区 `FINDINGS.md` 的「本题已满分」就收工，
   而记分牌是 0/1（.106 那一题）。

这里钉住：`ssh_brute.py` 的默认账号序与 TIER1、以及 CTF 提示词里这四条。
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

SB_PATH = REPO / "tools/brute/ssh_brute.py"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SB = _load(SB_PATH, "ssh_brute_under_test")


# ---------------------------------------------------------------- 1) 账号序

def test_default_users_lead_with_the_accounts_that_actually_worked():
    """hideonbush 出旗账号是 player/user —— 默认表不能只有 root/admin。"""
    users = SB.DEFAULT_USERS
    assert users[:2] == ["player", "user"]
    assert "ops-view" in users
    assert "root" in users and "admin" in users     # 真实渗透的默认还在，只是往后排
    assert len(users) <= 8                          # 保持小表：这是"先试这几个人"


def test_default_candidates_contain_every_flag_winning_pair():
    cands = SB.build_candidates(SB.DEFAULT_USERS, [], True)
    for pair in (("player", "sunshine"), ("player", "12345"), ("user", "111111")):
        assert pair in cands, pair
    assert len(cands) <= 260          # 单机小表：3 分钟内能跑完，不触发 MaxStartups


def test_tier1_keeps_the_evidence_backed_passwords():
    assert "12345" in SB.TIER1 and "111111" in SB.TIER1 and "sunshine" in SB.TIER1


def test_network_errors_are_not_counted_as_failures():
    """未送达 ≠ 口令不对：源码里必须保留"回队重试"的分支和错误率警告。"""
    src = SB_PATH.read_text(encoding="utf-8")
    assert "回队" in src and "网络错误" in src
    assert "不可信" in src            # 错误率 >5% 时"未命中"要打问号


def test_args_default_users_are_used_when_unspecified():
    """命令行不给 --users 时必须吃 DEFAULT_USERS（不是写死 root,admin）。"""
    src = SB_PATH.read_text(encoding="utf-8")
    assert "load_words(args.users, DEFAULT_USERS)" in src


# ---------------------------------------------------------------- 2) 提示词四条

def _ctf_prompt() -> str:
    from backend.ctfagent.agents.prompts import build_system_prompt
    from backend.ctfagent.scope import Scope

    return build_system_prompt(Scope(targets=["10.0.0.5"], ips=["10.0.0.5"]), "/tmp/ws", "flag")


def test_prompt_carries_account_order_discipline():
    text = _ctf_prompt()
    assert "主机类题（SSH 面）账号优先序" in text
    assert "`player` → `user` → `ops-view`" in text
    assert "svc` 只是其中某一题的专属账号" in text


def test_prompt_says_banner_errors_are_not_password_failures():
    text = _ctf_prompt()
    assert "SSH 通道故障不算「口令不对」" in text
    assert "Exceeded MaxStartups" in text
    assert "不能据此写 `[REJECTED]`" in text


def test_prompt_demands_binding_the_host_before_spraying():
    text = _ctf_prompt()
    assert "多题同机先钉死归属" in text
    assert "邻题机器" in text


def test_prompt_forbids_closing_on_workspace_claim():
    text = _ctf_prompt()
    assert "收工看记分牌，不看台账" in text
    assert "已满分" in text and "平台记分牌为准" in text


def test_the_four_lines_exist_only_once_in_ctf_prompt():
    text = _ctf_prompt()
    for key in ("主机类题（SSH 面）账号优先序", "SSH 通道故障不算", "多题同机先钉死归属", "收工看记分牌"):
        assert text.count(key) == 1, key


# ---------------------------------------------------------------- 3) 送达率进覆盖证明

BP_PATH = REPO / "tools/brute/proof.py"
CP_PATH = REPO / "tools/webprobe/coverproof.py"
HB_PATH = REPO / "tools/brute/http_brute.py"


def _load_proof():
    return _load(BP_PATH, "brute_proof_under_test")


def test_brute_proof_accounts_for_every_candidate():
    """候选 = 送达 + 未送达 + 命中：这份账必须能对上，否则"打完"是假的。"""
    BP = _load_proof()
    pr = BP.brute_proof(tool="ssh_brute", target="10.0.0.5:22", candidates=183,
                        delivered=180, undelivered=2, hits=[("player", "12345")], elapsed=42)
    assert pr["kind"] == "brute"
    assert pr["candidates"] == pr["delivered"] + pr["undelivered"] + len(pr["hits"])
    assert pr["candidates"] == 183


def test_brute_proof_claim_speaks_the_three_cases():
    BP = _load_proof()
    ok = BP.brute_proof(tool="ssh_brute", target="h:22", candidates=183, delivered=183)
    assert ok["claim"].startswith("- [REJECTED]") and "送达 183/183" in ok["claim"]
    low = BP.brute_proof(tool="ssh_brute", target="h:22", candidates=183, delivered=150,
                         undelivered=33)
    assert low["claim"].startswith("- [LOW-CONF]") and "未送达 33" in low["claim"]
    hit = BP.brute_proof(tool="ssh_brute", target="h:22", candidates=183, delivered=183,
                         hits=[("player", "sunshine")])
    assert hit["claim"].startswith("- [CONFIRMED]") and "player:sunshine" in hit["claim"]
    tiny = BP.brute_proof(tool="ssh_brute", target="h:22", candidates=3, delivered=3)
    assert tiny["claim"].startswith("- [LOW-CONF]") and "覆盖不足" in tiny["claim"]


def test_coverproof_accepts_what_proof_py_writes():
    """两个文件各自写话术，格式必须对得上——这条钉住"跨工具契约"。"""
    BP = _load_proof()
    assert _load(CP_PATH, "cp_contract")  # 模块能独立加载
    import importlib.util as _iu
    spec = _iu.spec_from_file_location("cp_contract2", CP_PATH)
    CP = _iu.module_from_spec(spec)
    spec.loader.exec_module(CP)
    pr = BP.brute_proof(tool="ssh_brute", target="h:22", candidates=100, delivered=100)
    ok, claim = CP.check_proof(pr)
    assert ok and claim == pr["claim"]


def test_coverproof_gate_on_delivery_ratio():
    import importlib.util as _iu
    spec = _iu.spec_from_file_location("cp_gate", CP_PATH)
    CP = _iu.module_from_spec(spec)
    spec.loader.exec_module(CP)
    bad, why = CP.check_proof({"kind": "brute", "tool": "ssh_brute", "target": "h:22",
                               "candidates": 183, "delivered": 150, "undelivered": 33,
                               "hits": [], "min_candidates": 8})
    assert not bad and "95" not in why          # 话说清楚，不是只丢个数字
    assert "未送达 33" in why and "通道故障" in why
    hit, why2 = CP.check_proof({"kind": "brute", "tool": "http_brute", "target": "u",
                                "candidates": 52, "delivered": 52, "hits": [["admin", "x"]]})
    assert not hit and "命中" in why2


def test_ssh_brute_writes_proof_with_proving_accounting():
    """真跑：连不上的端口 → 全未送达 → proof 账平、话术降级为 LOW-CONF。"""
    import json
    import subprocess
    import sys
    import tempfile
    from pathlib import Path

    if not __import__("importlib").util.find_spec("paramiko"):
        import pytest
        pytest.skip("缺 paramiko")
    with tempfile.TemporaryDirectory() as tmp:
        out = str(Path(tmp) / "p.json")
        subprocess.run([sys.executable, str(REPO / "tools/brute/ssh_brute.py"),
                        "-H", "127.0.0.1", "-p", "1", "--users", "player,root",
                        "--passes", "x1,x2,x3,x4,x5", "--proof", out, "-t", "2", "--timeout", "2"],
                       capture_output=True, text=True, timeout=180)
        proof = json.loads(Path(out).read_text(encoding="utf-8"))
    assert proof["delivered"] == 0
    assert proof["candidates"] == proof["undelivered"]
    assert proof["claim"].startswith("- [LOW-CONF]")


def test_prompt_sends_brute_through_coverproof():
    text = _ctf_prompt()
    assert "--proof proof.json" in text
    assert "coverproof.py check proof.json" in text
    assert "组数够、送达不够是两种失败" in text
