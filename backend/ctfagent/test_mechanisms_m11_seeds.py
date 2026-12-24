"""M11 候选意图生成（2026-12-12）。

## 缺口

intent 只由模型通过 `propose_intents` 提，`supervisor` 只做会诊，
**没有一层按图状态确定性地指出结构性缺口**。于是"有凭据但没后台"、
"有立足点但没横向"这类缺口只能靠模型自己想起来，想不起来就空转。

## 本文件锁死

1. **只提议、不写入**：候选只进指令文本，绝不写 intents 表
   （写进去＝代码替模型定方向，会污染 M3/M5 的台账与失败指纹）；
2. **纯函数、零模型调用**；
3. 每条带 `evidence`（节点 key）；
4. 与已有 open intent **去重**；
5. 上限 3 条 / ≤420 字；
6. 注入两条链。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.intent_seed import render_seeds, seed_intents  # noqa: E402


def _svc(key, tags):
    return {"key": key, "type": "service", "tags": tags}


def test_web_service_without_foothold_seeds_content_enum():
    items = seed_intents([_svc("svc:80/http", ["http", "apache", "php"])])
    assert [i["tactic"] for i in items][0] == "content_enum"
    assert items[0]["evidence"] == ["svc:80/http"]


def test_foothold_suppresses_content_enum():
    items = seed_intents([
        _svc("svc:80/http", ["http", "apache"]),
        {"key": "n_fh", "type": "foothold", "tags": ["foothold"]},
    ])
    assert "content_enum" not in [i["tactic"] for i in items]


def test_java_surface_seeds_default_creds():
    items = seed_intents([_svc("svc:8080/tomcat", ["tomcat", "java"])])
    assert "default_creds" in [i["tactic"] for i in items]


def test_credential_seeds_auth_reuse():
    items = seed_intents([
        _svc("svc:80/http", ["apache"]),
        {"key": "n_cred", "type": "credential", "tags": ["credential"]},
    ])
    assert "auth_reuse" in [i["tactic"] for i in items]


def test_foothold_plus_internal_seeds_lateral():
    items = seed_intents([
        {"key": "n_fh", "type": "foothold", "tags": ["foothold"]},
        {"key": "n_int", "type": "target", "tags": ["internal"]},
    ])
    assert "lateral" in [i["tactic"] for i in items]


def test_danger_plus_unfinished_flags_seeds_flag_closure():
    items = seed_intents([
        _svc("svc:80/http", ["apache"]),
        {"key": "n_dg", "type": "danger", "tags": ["sqli"]},
    ], flags_found=1, flags_needed=3)
    assert "flag_closure" in [i["tactic"] for i in items]
    # 旗已拿满就不该再提
    items2 = seed_intents([
        _svc("svc:80/http", ["apache"]),
        {"key": "n_dg", "type": "danger", "tags": ["sqli"]},
    ], flags_found=3, flags_needed=3)
    assert "flag_closure" not in [i["tactic"] for i in items2]


def test_empty_graph_falls_back_to_re_read():
    items = seed_intents([])
    assert [i["tactic"] for i in items] == ["re_read"] or items == []


def test_dedupe_against_open_intents():
    nodes = [_svc("svc:80/http", ["apache", "php"])]
    items = seed_intents(nodes, open_intents=["content_enum 已经在打入口枚举"])
    assert "content_enum" not in [i["tactic"] for i in items], "重复提议了已存在的方向"


def test_limit_is_respected():
    items = seed_intents([
        _svc("svc:80/http", ["apache", "php"]),
        _svc("svc:8080/tomcat", ["tomcat", "java"]),
        {"key": "n_cred", "type": "credential", "tags": ["credential"]},
        {"key": "n_fh", "type": "foothold", "tags": ["foothold"]},
        {"key": "n_int", "type": "target", "tags": ["internal"]},
        {"key": "n_dg", "type": "danger", "tags": ["rce"]},
    ], limit=2)
    assert len(items) == 2


def test_render_empty_and_cap():
    assert render_seeds([]) == ""
    text = render_seeds([{"tactic": "t", "reason": "x" * 500, "evidence": ["a", "b"]}])
    assert len(text) <= 420, "没截断，指令会被顶大"
    assert "未经证实" in text and "propose_intents" in text


def test_wired_into_both_chains_only_as_text():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "intent_seed" in src and "_seed_text" in src
    assert src.count('+ (("\\n" + _seed_text) if _seed_text else "")') == 2
    # 只进指令：不许出现"写 intents 表"的调用
    seg = src[src.index("M11 候选意图"):][:900]
    assert "INSERT INTO intents" not in seg and "propose_intents(" not in seg
