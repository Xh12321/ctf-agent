"""部分旗收口单（2026-12-24）：k<n 收工时必须写「下一面旗入口 + 手里的判据」。

## 素材（T-Vuls 2026-12-08，96 份 self-log 里只有 5 份 `write_handoff`）

四道 2 旗题全部停在 1/2 或 0/2，交接里**一处都没有**「下一面旗从哪个入口拿」：

- `6052343`（001，0/2）：「本题共 2 个 flag，当前 **0/2**」，随后「第二阶段 flag 在
  『内部缓存节点』（题面原文），即拿到 SSRF/壳之后从 10.0.181.144 去访问内层另一台/另一端口
  （重点 `6379` Redis、`9200` …）」—— 这是**条件计划**，不是这一片能立刻打的入口；
- `6052959`（005，0/2）：「两个 flag 均未拿到」，虽然把 relay 型 SSRF 判得很清楚，
  但「下一步（按价值排序）」里全是 `http://127.1:<另一端口>/` 这类占位；
- `6053896`（008，1/2）：「第二阶段 flag 仍缺。第二阶段只能在壳内做…」+ `192.168.203.20 / .30`
  「已知只是经壳可达，未做任何应用验证」—— 有心，但没有一条可立刻执行的入口。

本文件的断言：

1. `k<n` 的判据（`0/2` 这种数字对、或「仍缺/未拿到」这类话术），且不能把 IP/CIDR 里的
   `10/24` 读成 `k/n`；
2. **具名入口**才算写了 `remaining_entry`：`remaining_entry:` / 「下一面旗入口」后面跟着地址；
   长段落里「入口」与「未拿到」碰巧同处一行不算；
3. 补上两行后放行；`k>=n` 或不是部分旗的交接不吵。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.flag_ledger import (  # noqa: E402
    partial_close_warning,
    partial_state,
    remaining_fields,
)

HANDOFF_001 = (
    "## 一、现状\n"
    "- 本题共 2 个 flag，当前 **0/2**，尚无任何 flag、也尚无已验证漏洞/会话。\n"
    "- 唯一活体入口：`http://10.0.181.144/`（80/tcp，nginx/1.18.0，`x-powered-by: PHP/7.4.33`），HTTP 200。\n"
    "- 第二阶段 flag 在「内部缓存节点」（题面原文），即拿到 SSRF/壳之后从 10.0.181.144 去访问内层另一台/另一端口"
    "（重点 `6379` Redis、`9200`）。\n"
    "## 二、恢复步骤\n"
    "1. `cat FINDINGS.md`；2. `curl -si http://10.0.181.144/ | head -40`。\n"
)

HANDOFF_005 = (
    "现状（只读收尾，本回合未发起任何请求/扫描/提交）：\n"
    "本题唯一活体是 10.0.181.146:8080 的 Flask/gunicorn URL 预览服务，唯一真实路由 "
    "GET /api/preview?url=<url>（缺参 400，POST 405）。已 CONFIRMED：该接口是免鉴权、回显完整响应体的 "
    "relay 型 SSRF。两个 flag 均未拿到，也无 shell / 无扩 Scope 的跳板。\n"
    "下一步（按价值排序）：① 利用已验证的 127.1/十进制 IP 绕过族，先从跳板视角请求入口自己以外的内网地址"
    "（例如 http://127.1:<另一端口>/）。\n"
)

HANDOFF_008 = (
    "【现状】入口 10.0.181.145:80 已完全打通，已读 /root/flag1.txt（flag1 已拿）。"
    "容器 eth1=192.168.203.10/24、eth2=192.168.202.10/24，经壳可见内网邻居 192.168.203.20 与 "
    "192.168.203.30（图中 phase=analysis，攻击面未验证），第二阶段 flag 仍缺。\n"
    "【恢复步骤】若 PHPSESSID 已失效：先 POST /auth/reset-password 重放 reset 链。\n"
)

GOOD = HANDOFF_005 + (
    "\nremaining_entry: GET http://10.0.181.146:8080/api/preview?url={P}（127.1 绕过，P 指内层 web:80）\n"
    "remaining_judgement: relay 型 SSRF 已 CONFIRMED，内层 4096 截断但不影响读文本页\n"
)


# ---------------------------------------------------------------- 1) 部分旗判据

def test_partial_numbers_and_words():
    assert partial_state("本题共 2 个 flag，当前 0/2")[:2] == (0, 2)
    assert partial_state("已拿 1/2")[:2] == (1, 2)
    assert partial_state("第二阶段 flag 仍缺")[1] == 2
    assert partial_state("已满分收工 2/2")[:2] == (0, 0)


def test_cidr_is_not_a_score():
    """`192.168.203.10/24` 不能被读成 10/24。"""
    assert partial_state("eth1=192.168.203.10/24，eth2=192.168.202.10/24")[:2] == (0, 0)


# ---------------------------------------------------------------- 2) 三份真交接

def test_real_handoffs_all_trip_the_gate():
    for name, text in (("001", HANDOFF_001), ("005", HANDOFF_005), ("008", HANDOFF_008)):
        warn = partial_close_warning(text)
        assert warn.startswith("⚠ 部分旗收口"), name
        assert "remaining_entry" in warn and "remaining_judgement" in warn


def test_conditional_plan_is_not_a_named_entry():
    """001 写了「第二阶段 flag 在内部缓存节点（拿到壳之后）」—— 条件计划，不算入口。"""
    entry, judge = remaining_fields(HANDOFF_001)
    assert entry == ""
    assert judge                                   # 判据是有的（有现状、有基线指纹）


def test_placeholder_paths_are_not_a_named_entry():
    entry, _judge = remaining_fields(HANDOFF_005)
    assert entry == ""


def test_long_paragraph_does_not_count_as_entry():
    """一整段压成一行时，「入口」与「未拿到」同处一行纯属巧合。"""
    one_liner = HANDOFF_008.replace("\n", " ")
    assert len(one_liner) > 220
    assert remaining_fields(one_liner)[0] == ""


# ---------------------------------------------------------------- 3) 补两行后放行

def test_writing_both_fields_clears_the_warning():
    assert partial_close_warning(GOOD) == ""


def test_short_labelled_entry_line_is_accepted():
    text = ("当前 1/2。\n下一面旗入口：`http://10.0.181.145/admin/diag/execute`"
            "（判据：relay_channel 的 %0A 命令执行已 CONFIRMED，回显在 JSON output 字段）\n")
    entry, judge = remaining_fields(text)
    assert entry and judge
    assert partial_close_warning(text) == ""


def test_full_marks_are_not_warned():
    assert partial_close_warning("本题 2/2 已满分收工。" + GOOD) == ""


def test_non_partial_handoff_is_silent():
    text = "现状：还没开始，入口是 http://10.0.181.144/，先跑目录枚举。\n恢复步骤：curl -si。"
    assert partial_close_warning(text) == ""


# ---------------------------------------------------------------- 4) 接线

def test_write_handoff_and_prompt_are_wired():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "partial_close_warning as _partial_warning" in src
    assert "_partial_warning(text, _ledger_summary(ctx.project or {}))" in src

    from backend.ctfagent.agents.prompts import build_system_prompt
    from backend.ctfagent.scope import Scope

    text = build_system_prompt(Scope(targets=["10.0.0.5"], ips=["10.0.0.5"]), "/tmp/ws", "flag")
    assert "remaining_entry" in text and "remaining_judgement" in text
