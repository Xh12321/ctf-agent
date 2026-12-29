"""端口形态闸（2026-12-24）：`open` 不是结论，「符合/疑似」更不是。

素材全部来自 T-Vuls 2026-12-08 那一轮 96 份 self-log 的原话（007 / 009 两题）：

- 007：``9000/tcp open cslistener?（curl 打 9000 无任何 HTTP 状态行，符合 PHP-FPM FastCGI 监听特征）``
- 009：``9000（HTTP 请求直接 Connection reset by peer，形态符合 php-fpm/FastCGI 或题面所说「内部缓存节点」）``

两题都停在「形态符合」，都没有下一步；而满分参照解里 009 的整条链起点就是未授权
php-fpm:9000 → `auto_prepend_file=php://input` → 任意 PHP 执行。这里钉住：
什么算 open、什么算形态证据、收工门说什么话、简报真接上了。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import portform  # noqa: E402


# ---------------------------------------------------------------- 1) open 的写法

def test_open_ports_reads_nmap_and_tool_receipts():
    assert portform.open_ports("9000/tcp open  cslistener?") == [9000]
    assert portform.open_ports("PORT     STATE SERVICE\n6379/tcp open  redis") == [6379]
    assert portform.open_ports("OPEN: [8080]") == []          # Web 端口不管
    assert portform.open_ports("nmap: 3306 端口开放，版本 8.0.35") == [3306]
    assert portform.open_ports("port 11211 is open") == [11211]
    # 没判 open 的写法不算（扫了但没结论）
    assert portform.open_ports("9000 扫了没回，待确认") == []
    assert portform.open_ports("") == []


def test_only_managed_families_are_reported():
    # 80/443/8080 这些 Web 端口即使 open 也不进闸（否则全是噪声）
    assert portform.open_ports("80/tcp open http\n443/tcp open https\n8080/tcp open http-proxy") == []
    assert {p for p in portform.FAMILIES} >= {9000, 6379, 3306, 11211, 27017}


# ---------------------------------------------------------------- 2) 形态证据

def test_soft_language_is_not_evidence():
    """T-Vuls 007/009 的原话：写完「符合 php-fpm」就收工，形状一模一样。"""
    t = "9000/tcp open cslistener?（curl 打 9000 无任何 HTTP 状态行，符合 PHP-FPM FastCGI 监听特征）"
    assert portform.open_ports(t) == [9000]
    assert portform.warning(t), "「符合 PHP-FPM」不能被当成形态已判"
    # 009 的写法连 `open` 都没有：「top-1000 仅 80 与 9000」——靠扫描语境行兜住
    t2 = ("- **端口**：top-1000 仅 `80` 与 `9000`"
          "（HTTP 请求直接 Connection reset by peer，形态符合 php-fpm/FastCGI 或题面所说「内部缓存节点」）")
    assert portform.open_ports(t2) == []                 # 严格层不认
    assert portform.candidate_ports("端口：top-1000 仅 80 与 9000") == [9000]
    assert portform.warning(t2)


def test_real_protocol_evidence_clears_it():
    ok = (
        "9000/tcp open  php-fpm\n"
        "python3 tools/webprobe/fastcgi.py baseline 10.0.181.145:9000 -> canned 200, "
        "PHP_VALUE auto_prepend_file=php://input 打通\n"
    )
    assert portform.open_ports(ok) == [9000]
    assert portform.warning(ok) == ""


def test_evidence_must_touch_the_port_line():
    """别的端口行上的证据不能给 9000 背书（防串行污染）。"""
    t = (
        "9000/tcp open  cslistener?\n"
        "6379/tcp open  redis -> redis-cli PING 回 +PONG\n"
    )
    rows = portform.unjudged(t)
    assert [r["port"] for r in rows] == [9000]
    assert portform.warning(t).startswith("⚠ 端口形态未判：9000")


def test_redis_and_mysql_families():
    redis = "6379/tcp open redis\nredis-cli -h 10.0.0.9 ping -> +PONG"
    assert portform.warning(redis) == ""
    mysql_soft = "3306/tcp open mysql（可能是数据库，题面说内部缓存节点）"
    assert portform.warning(mysql_soft).startswith("⚠ 端口形态未判：3306")
    mysql_ok = "3306/tcp open mysql\n握手 5.7.42 mysql_native_password，root@% 空口令可连"
    assert portform.warning(mysql_ok) == ""


# ---------------------------------------------------------------- 3) 输出形状

def test_warning_shape_is_one_line_and_says_what_to_run():
    t = "9000/tcp open cslistener?"
    w = portform.warning(t)
    assert "\n" not in w
    assert "fastcgi.py" in w and "auto_prepend_file" in w
    assert w.count("⚠") == 1
    assert portform.line(t) == w            # 简报入口同形


def test_multiple_ports_are_capped_and_joined():
    t = "9000/tcp open\n6379/tcp open\n3306/tcp open\n11211/tcp open"
    w = portform.warning(t)
    assert "9000（FastCGI/php-fpm）" in w and "6379（Redis）" in w
    assert "11211" not in w                 # 默认只报前 3 个，避免一行刷屏


def test_empty_text_is_silent():
    assert portform.warning("") == ""
    assert portform.warning(None) == ""
    assert portform.warning("80/tcp open http") == ""


# ---------------------------------------------------------------- 4) 真数据回放

T_VULS_007 = (
    "① nmap --top-ports 1000 -sV 10.0.181.144：仅 2 个开放端口 —— `80/tcp open http nginx 1.18.0`、"
    "`9000/tcp open cslistener?`（curl 打 9000 无任何 HTTP 状态行，符合 PHP-FPM FastCGI 监听特征）；未用 -p-。"
)
T_VULS_009 = (
    "- **端口**：top-1000 仅 `80`（nginx/1.18.0 + PHP/7.4.33）与 `9000`"
    "（HTTP 请求直接 `Connection reset by peer`，形态符合 php-fpm/FastCGI 或题面所说「内部缓存节点」，是第二阶段关键候选）。"
)


def test_replay_007_and_009_both_get_flagged():
    for text in (T_VULS_007, T_VULS_009):
        assert portform.candidate_ports(text) == [9000]
        w = portform.warning(text)
        assert w.startswith("⚠ 端口形态未判：9000（FastCGI/php-fpm）"), text[:40]


def test_replay_fixed_ledger_no_longer_warns():
    """把参照解那一步（FastCGI baseline + auto_prepend_file）补进台账，闸就归零。"""
    fixed = T_VULS_009 + (
        "\n- [CONFIRMED] php-fpm:9000 未授权：fastcgi.py baseline 回 canned 200，"
        "PHP_VALUE auto_prepend_file=php://input 打通 RCE | 证据: fastcgi.py rce 回 uid=33 | 时刻: 14:31"
    )
    assert portform.warning(fixed) == ""


# ---------------------------------------------------------------- 5) 接线

def test_write_handoff_and_supervisor_brief_are_wired():
    tools_src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "warning as _portform_warning" in tools_src
    assert "_portform_warning(text" in tools_src
    brief_src = (REPO / "backend/ctfagent/engine/supervisor_brief.py").read_text(encoding="utf-8")
    assert "portform_line" in brief_src
    sup_src = (REPO / "backend/ctfagent/engine/supervise.py").read_text(encoding="utf-8")
    assert "_portform_line" in sup_src and "portform_line=_pform" in sup_src


def test_brief_block_only_inserts_the_line_when_there_is_one():
    from backend.ctfagent.engine.supervisor_brief import SupervisorFacts, _facts_block

    t = "- **端口**：top-1000 仅 `80` 与 `9000`（形态符合 php-fpm/FastCGI）"
    loud = SupervisorFacts(quality="none")
    loud.portform_line = portform.line(t)
    assert loud.portform_line.strip() in _facts_block(loud)
    quiet = SupervisorFacts(quality="none")
    assert quiet.portform_line == ""
    assert "端口形态未判" not in _facts_block(quiet)


def test_prompt_carries_the_open_port_discipline():
    from backend.ctfagent.agents.prompts import build_system_prompt
    from backend.ctfagent.scope import Scope

    text = build_system_prompt(Scope(targets=["10.0.0.5"], ips=["10.0.0.5"]), "/tmp/ws", "flag")
    assert "端口 `open` 之后必须判形态" in text
    assert "portform.py --file FINDINGS.md" in text
    assert "auto_prepend_file=php://input" in text


def test_plans_and_kb_hints_are_not_receipts():
    """真数据里提示/计划和回执贴得很近：只有回执能算「形态已判」。"""
    hint = ("- 看到【端口扫出 9000 等非 Web 端口，直连像 php-fpm】→ "
            "`python3 /opt/ctf-agent/tools/webprobe/fastcgi.py baseline <rpc>`。禁止从零手搓 FastCGI 协议")
    plan = ("Plan: use fastcgi.py to baseline, then read /etc/passwd "
            "or execute system via auto_prepend_file=php://input")
    receipt = "fastcgi.py baseline 10.0.181.144:9000 -> canned 200, PHP_VALUE auto_prepend_file=php://input 打通"
    for line in (hint, plan):
        assert portform.warning("9000/tcp open cslistener?\n" + line), line[:30]
    assert portform.warning("9000/tcp open cslistener?\n" + receipt) == ""
