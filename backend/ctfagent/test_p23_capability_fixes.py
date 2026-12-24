"""P23 三项能力修复的回归测试（2026-11-18）。

## 防的回归

1. **失败蒸馏又变回 100% 失效**（最严重的一条）
   - `memory/faildistill.py` 产出的 `avoid` 必须是**纯战术名**（过
     `methodology.keep_tactic` 白名单），细节放 `samples`/`idea`。
   - 整条 lesson 必须能通过 `methodology.scrub_lesson`（不被静默丢弃）。
   - `methodology.score_methodology` 在 strict 模式下，**avoid 命中也算有交集**
     （失败经验没有 when/do，只有 avoid —— 否则 strict 门槛会把它判 0 分）。
   - `strategy_key` 真实格式是 `source::tactic`，切分必须切对。

2. **共享事实台账又变成只有读方没有写方**
   - `agents/findings_ledger.py` 能写 CONFIRMED/REJECTED/ENV 三段；
   - 幂等（同一条不重复写）；含疑似密钥的行不落盘；
   - `prompts.findings_digest` 能把写入的内容读回（闭环）。

3. **能力索引的 limit 又变回死参数**
   - `capability_index(limit=N)` 必须真的截断（此前 limit=5/24/48/200
     渲染结果完全相同，均 12576 字符）；
   - 截断时必须**保住 deskb 域卡片**（否则该域专属知识彻底消失）；
   - limit<=0 表示不限（保持"一条不丢"语义）。
"""
from __future__ import annotations
from backend.ctfagent._testdata import require_deskb, require_kb_writeups, require_vuln_kb, require_wordlists

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.capability_index import (  # noqa: E402
    capability_index,
    live_routes,
)
from backend.ctfagent.agents.findings_ledger import (  # noqa: E402
    append_finding,
    infer_kind,
)
from backend.ctfagent.agents.prompts import (  # noqa: E402
    build_subagent_templates,
    build_subagents,
    findings_digest,
    worker_capability_block,
)
from backend.ctfagent.memory.faildistill import (  # noqa: E402
    _tactic_of,
    aggregate_failures,
)
from backend.ctfagent.memory.methodology import (  # noqa: E402
    keep_tactic,
    scrub_lesson,
    score_methodology,
)


# --------------------------------------------------------------------------
# 1. 失败蒸馏不再 100% 失效
# --------------------------------------------------------------------------

def _mk_failed_intents(tactic: str = "ssrf_as_gateway", n: int = 2) -> list[dict]:
    return [
        {
            "status": "failed",
            "strategy_key": f"vuln:http-api::{tactic}",
            "failure_fingerprint": f"样本{i} 被拦",
            "tags": ["ssrf"],
        }
        for i in range(n)
    ]


def test_faildistill_avoid_is_plain_tactic_name():
    """avoid 必须是纯战术名 —— 否则 keep_tactic 返回 None，整条 lesson 被丢弃。"""
    got = aggregate_failures(_mk_failed_intents())
    assert len(got) == 1
    g = got[0]
    assert g["avoid"], "avoid 不应为空"
    for a in g["avoid"]:
        assert keep_tactic(a) is not None, f"avoid 项 {a!r} 过不了 keep_tactic 白名单"
        assert "：" not in a and ":" not in a, f"avoid 项 {a!r} 不该带中文细节"


def test_faildistill_detail_moved_to_samples():
    """具体失败细节要保留下来（放到 samples / idea），不能一起丢。"""
    got = aggregate_failures(_mk_failed_intents())
    g = got[0]
    assert any("被拦" in s for s in g.get("samples") or []), "samples 应保留失败细节"


def test_faildistill_lesson_survives_scrub():
    """整条 lesson 必须能通过 scrub_lesson（此前 100% 被静默丢弃）。"""
    got = aggregate_failures(_mk_failed_intents())
    s = scrub_lesson(got[0])
    assert s is not None, "lesson 被 scrub_lesson 丢弃了 —— 蒸馏白做"
    assert s.get("avoid"), "avoid 应保留在产物里"


def test_faildistill_strategy_key_split():
    """strategy_key 真实格式是 source::tactic（不是 |）。"""
    assert _tactic_of("vuln:http-api::ssrf_as_gateway") == "ssrf_as_gateway"
    assert _tactic_of("web|ssrf") == "ssrf"          # 旧格式兼容
    assert _tactic_of("") == ""


def test_score_methodology_avoid_hit_counts():
    """avoid 命中也算有交集 —— 否则失败经验在 strict 下恒 0 分。"""
    lesson = {"when": [], "do": [], "avoid": ["ssrf_as_gateway"], "confidence": 0.4}
    hit = score_methodology(lesson, {"ssrf_as_gateway"}, strict=True)
    miss = score_methodology(lesson, {"totally_unrelated"}, strict=True)
    assert hit > 0, "avoid 命中时应能拿到分数（否则失败经验检索不到）"
    assert miss == 0.0, "不相关时应仍然判 0（不能污染无关场景）"


def test_faildistill_no_lesson_for_single_failure():
    """样本不够不沉淀（防一次偶然就下结论）。"""
    assert aggregate_failures(_mk_failed_intents(n=1)) == []


# --------------------------------------------------------------------------
# 2. 共享事实台账有写入方
# --------------------------------------------------------------------------

def test_ledger_writes_and_reads_back(tmp_path):
    """写入 → 台账 → findings_digest 读回，闭环成立。"""
    ws = str(tmp_path)
    assert append_finding(ws, kind="CONFIRMED", fact="登录接口忽略密码",
                          evidence="任意口令返回 Set-Cookie") is True
    assert append_finding(ws, kind="REJECTED", fact="gopher 走 SSRF",
                          evidence="WAF 拦截") is True
    assert append_finding(ws, kind="ENV", fact="上游 502",
                          evidence="502 Bad Gateway") is True
    text = (tmp_path / "FINDINGS.md").read_text(encoding="utf-8")
    assert "- [CONFIRMED] 登录接口忽略密码" in text
    assert "- [REJECTED] gopher 走 SSRF" in text
    assert "- [ENV] 上游 502" in text
    digest = findings_digest(ws)
    assert "登录接口忽略密码" in digest
    assert "本轮不得再验证" in digest


def test_ledger_is_idempotent(tmp_path):
    """同一条事实重复写不产生重复行。"""
    ws = str(tmp_path)
    append_finding(ws, kind="CONFIRMED", fact="某接口无需鉴权")
    append_finding(ws, kind="CONFIRMED", fact="某接口无需鉴权")
    text = (tmp_path / "FINDINGS.md").read_text(encoding="utf-8")
    assert text.count("- [CONFIRMED] 某接口无需鉴权") == 1


def test_ledger_rejects_secrets(tmp_path):
    """含疑似凭据原文的行不落盘（台账是共享文件，不能变成密钥泄露面）。"""
    ws = str(tmp_path)
    assert append_finding(ws, kind="CONFIRMED",
                          fact="api_key=sk-abcdef123456789") is False
    assert append_finding(ws, kind="CONFIRMED",
                          fact="普通事实", evidence="password=supersecret123") is False


def test_ledger_never_raises(tmp_path):
    """台账写失败不能影响主流程。"""
    assert append_finding(None, kind="CONFIRMED", fact="x") is False
    assert append_finding(str(tmp_path), kind="BOGUS", fact="x") is False
    assert append_finding(str(tmp_path), kind="CONFIRMED", fact="") is False


def test_infer_kind():
    assert infer_kind("502 Bad Gateway") == "ENV"
    assert infer_kind("timeout") == "ENV"
    assert infer_kind("正常事实", verified=True) == "CONFIRMED"
    assert infer_kind("正常事实", verified=False) == "REJECTED"


def test_session_has_real_ledger_write_path():
    """除建模板外，必须还有真实的台账写入路径（否则台账恒空）。"""
    import backend.ctfagent.agents.tools as tools_mod
    import backend.ctfagent.agents.session as session_mod
    assert hasattr(tools_mod, "_ledger_append"), "tools 层缺台账写入入口"
    src = Path(session_mod.__file__).read_text(encoding="utf-8")
    assert "FINDINGS.md" in src
    # 写入方必须真的被工具调用（不是只定义不用）
    tools_src = Path(tools_mod.__file__).read_text(encoding="utf-8")
    assert tools_src.count("_ledger_append(") >= 4, "台账写入点太少（add_node/resolve_intent/report_finding + 定义）"


# --------------------------------------------------------------------------
# 3. 能力索引 limit 真正生效
# --------------------------------------------------------------------------

def test_capability_index_limit_effective_with_focus():
    """**有 focus 时** limit 必须真的截断（此前是死参数，5/24/48/200 结果相同）。

    注意：无 focus 时**故意不截断** —— 2026-11-09（P14-e2）定下的纪律是
    「无 focus 必须一条不丢」，配套回归 test_all_routes_visible_in_index 锁死。
    """
    focus = "根路径404 但 /actuator 有响应 jolokia 端口8080 java tomcat"
    small = capability_index(limit=5, focus=focus)
    mid = capability_index(limit=24, focus=focus)
    big = capability_index(limit=200, focus=focus)
    assert len(small) < len(mid) < len(big), "有 focus 时 limit 未生效"
    assert len(small) < 6000, "limit=5 应当显著小于全量"


def test_capability_index_no_focus_keeps_all_routes():
    """无 focus 一条不丢 —— 这是可发现性的底线（P14-e2 定纪律）。"""
    idx = capability_index()
    missing = [
        rel for _s, rel, _c, _w in live_routes() if rel not in idx
    ]
    assert not missing, f"以下路由未进索引: {missing[:5]}"


def test_capability_index_keeps_deskb_domain_cards():
    """截断时必须保住域卡片 —— 否则该域专属知识彻底消失。"""
    require_deskb()
    txt = capability_index(limit=24, des_domain="reverse")
    assert "deskb.py card" in txt, "reverse 域的 deskb 卡片被截断掉了"


def test_rop_route_uses_required_scan_subcommand():
    route = next(r for r in live_routes() if r[1] == "tools/rop.py")
    assert "rop.py scan {BIN}" in route[2], route


def test_worker_capability_block_shrinks_with_focus():
    """工人侧**总是传 focus**（运行时按局面渲染），所以必须显著变小。

    工人占 74-80% 会话（P15 实测 108 会话里 74 个是工人），
    是上下文最大的一块 —— 这是本次优化的主要收益点。
    """
    full = len(capability_index(limit=0))
    focus = "java tomcat 端口8080 /actuator 响应 404 根路径空 ssrf 注入"
    worker = len(worker_capability_block(
        "web-exploit", limit=24, focus=focus,
        project_cfg={"ctf_category": "web"}))
    assert worker < full * 0.6, f"工人索引 {worker} 相对全量 {full} 仍过大"


def test_worker_capability_block_respects_category():
    """知识域按题型切换。"""
    require_deskb()
    web = worker_capability_block("web-exploit", limit=24,
                                  project_cfg={"ctf_category": "web"})
    rev = worker_capability_block("reverse", limit=24,
                                  project_cfg={"ctf_category": "reverse"})
    assert "deskb.py card" in web
    assert "deskb.py card" in rev
    # reverse 角色拿逆向域卡片（卡片 id 里带 anti-debug 之类逆向特征）
    assert rev != web, "不同题型的工人索引不应完全相同"


def test_build_subagents_uses_marker_and_expands():
    """build_subagents 要么给渲染好的索引，要么给可替换的原文（不能是空的）。"""
    agents = build_subagents("flag")
    assert agents, "角色表不应为空"
    for role, spec in agents.items():
        assert len(spec["prompt"]) > 500, f"{role} 提示过短"
    templates = build_subagent_templates("flag")
    assert templates
    for role, tpl in templates.items():
        assert "«CTFAGENT_WORKER_CAPABILITY_BLOCK»" in tpl, f"{role} 模板缺占位符"
