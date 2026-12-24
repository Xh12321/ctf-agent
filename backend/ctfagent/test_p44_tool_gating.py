"""P44 回归：内网工具按局面门控（2026-11-28）。

## 背景

托管 run-54863 唯一的退化题是「媒体内容平台综合渗透」：800 → 300 分、
**启动 3 次**、耗 75+ 分钟。这题是纯 Web 题，高度怀疑是被上一轮新加的
「内网/多跳 · 工具选择」提示块 + `fscan_run`/`lan_sweep`/`channel_request`
三个工具引去扫内网。

## 门控规则

| 情形 | fscan_run / lan_sweep | channel_request |
|---|---|---|
| agent 赛道 | ✅ | ✅ |
| 题面/项目名出现 内网/运维/跳板/横向/三层/SSRF/gopher/域渗透 | ✅ | ✅ |
| 范围里已有第二个目标（登记过 pivot） | ✅ | ✅ |
| 其余（纯 Web / 逆向 / 密码） | ❌ | ❌ |
| `config.internal_net=true` 或 env `CTF_AGENT_INTERNAL_TOOLS=1` | ✅（强制） | ✅（强制） |
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.prompts import _internal_net_tools_block  # noqa: E402
from backend.ctfagent.agents.tools import internal_tools_allowed, tool_names  # noqa: E402

WEB_CFG = {"description": "下载并逆向这个 Android 笔记 App 附件，找出隐藏的 flag。",
           "flag_count": 1, "track": "ctf", "objective": "flag"}
SSRF_CFG = {"description": "三层内网-嵌套 SSRF：入口 web 的 fetch 参数可请求任意 URL。",
            "flag_count": 2, "track": "ctf", "objective": "flag"}
OPS_CFG = {"description": "IPTV 运维网络渗透：从管理后台进入运维网段。",
           "flag_count": 2, "track": "ctf", "objective": "flag"}
MEDIA_CFG = {"description": "媒体内容平台综合渗透：登录后台并上传内容。",
             "flag_count": 2, "track": "ctf", "objective": "flag"}


def _proj(cfg, targets=("10.0.0.5",), name="com-1-007"):
    return {"name": name, "config": cfg, "scope": {"targets": list(targets)}}


def test_plain_web_question_hides_internal_tools():
    a = internal_tools_allowed(_proj(MEDIA_CFG), "flag")
    assert a == {"scan": False, "channel": False}


def test_multistage_category_enables_tools_without_description_clue():
    """平台题型标签命中多阶段时，不要求题面重复写“内网/横向”。"""
    for cfg in (
        {"category": "多阶段渗透", "track": "ctf", "objective": "flag"},
        {"ctf_category": "multistage", "track": "ctf", "objective": "flag"},
        {"ctf_category": "multi-stage", "track": "ctf", "objective": "flag"},
    ):
        a = internal_tools_allowed(_proj(cfg), "flag")
        assert a["scan"] and a["channel"], cfg
    p = _proj({"track": "ctf", "objective": "flag"})
    p["category"] = "多阶段渗透"
    assert internal_tools_allowed(p, "flag")["scan"] is True


def test_generic_category_does_not_enable_internal_tools():
    for cfg in (
        {"category": "web", "ctf_category": "web", "track": "ctf"},
        {"category": "reverse", "ctf_category": "reverse", "track": "ctf"},
        {"track": "ctf"},
    ):
        assert internal_tools_allowed(_proj(cfg), "flag") == {
            "scan": False, "channel": False,
        }, cfg


def test_internal_questions_enable_tools():
    for cfg in (SSRF_CFG, OPS_CFG):
        a = internal_tools_allowed(_proj(cfg), "flag")
        assert a["scan"] and a["channel"], cfg["description"]


def test_agent_track_always_enabled():
    a = internal_tools_allowed({"name": "x", "config": {"track": "agent"}, "scope": {}}, "agent")
    assert a["scan"] and a["channel"]


def test_scope_expansion_enables_tools():
    cfg = dict(MEDIA_CFG)
    cfg["benchmark"] = {"container_addr": ["10.0.0.5:80"]}
    p = {"name": "com-1-007", "config": cfg,
         "scope": {"targets": ["10.0.0.5", "10.0.0.9"]}}
    a = internal_tools_allowed(p, "flag")
    assert a["scan"] and a["channel"], "已扩网（相对容器基线多了主机）时应自动放行"


def test_multi_target_question_is_not_expansion():
    """评测题自带多地址（如 Android 题给 App+API 两台）不算"扩网"，不能因此暴露内网工具。"""
    cfg = dict(MEDIA_CFG)
    cfg["benchmark"] = {"container_addr": ["10.0.182.114:8443", "10.0.182.115:80"]}
    p = {"name": "bctf-xx", "config": cfg,
         "scope": {"targets": ["10.0.182.114", "10.0.182.115"]}}
    a = internal_tools_allowed(p, "flag")
    assert a == {"scan": False, "channel": False}

    # 真正扩出来的新主机仍然放行
    p2 = {"name": "bctf-xx", "config": cfg,
          "scope": {"targets": ["10.0.182.114", "10.0.182.115", "10.0.182.200"]}}
    a2 = internal_tools_allowed(p2, "flag")
    assert a2["scan"] and a2["channel"]


def test_explicit_and_env_override(monkeypatch):
    p = _proj(MEDIA_CFG)
    p["config"] = dict(MEDIA_CFG, internal_net=True)
    assert internal_tools_allowed(p, "flag")["scan"] is True
    monkeypatch.setenv("CTF_AGENT_INTERNAL_TOOLS", "1")
    assert internal_tools_allowed(_proj(MEDIA_CFG), "flag")["scan"] is True


def test_tool_names_gated():
    web = tool_names("flag", project_cfg=WEB_CFG)
    for n in ("fscan_run", "lan_sweep", "channel_request"):
        assert n not in web, f"纯 Web 题不该出现 {n}"
    inner = tool_names("flag", project_cfg=SSRF_CFG)
    for n in ("fscan_run", "lan_sweep", "channel_request"):
        assert n in inner, f"内网题应有 {n}"
    # 旧调用形态（不给 project）不应把内网工具塞进 ctf 题
    assert "fscan_run" not in tool_names("flag")


def test_prompt_block_gated():
    assert _internal_net_tools_block("flag", "媒体内容平台综合渗透：登录后台并上传内容。") == ""
    assert "fscan_run" in _internal_net_tools_block("flag", SSRF_CFG["description"])
    assert "channel_request" in _internal_net_tools_block("agent", "")


def test_build_site_is_gated():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    seg = src[src.index("def build_ctfagent_tools"):]
    seg = seg[: seg.index("def mcp_tool_map")]
    assert "internal_tools_allowed(" in seg, "build_ctfagent_tools 没做门控"
    assert 'if _allow["scan"]' in seg and 'if _allow["channel"]' in seg
