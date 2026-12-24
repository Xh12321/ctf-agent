"""能力可发现性改造的回归测试（2026-11-09 bctf-2026 复盘落地）。

## 防的回归

1. 系统提示重新变成「没有任何工具清单」—— 实测 152 个自研工具里 145 个一次
   没被调用过，根因就是提示词里没有任何一条工具路径。这里锁死：CTF 与 binary
   两个模板的最终提示词都必须包含能力索引与形状触发词。
2. 能力索引指向不存在的工具 —— 锁死「未列出的文件当不存在」的纪律：
   live_routes() 每条都必须过 is_file()。
3. CTF 模式重新丢掉 ctf-playbook / lib-gadgets —— 锁死 skill 加载集合。
4. 共享事实台账退化成没有落盘 —— 锁死 FINDINGS.md 会被创建且不覆盖。
"""
from __future__ import annotations
from backend.ctfagent._testdata import require_deskb, require_kb_writeups, require_vuln_kb, require_wordlists

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.capability_index import (  # noqa: E402
    ROUTES,
    capability_index,
    live_routes,
    markdown_catalog,
    render_cmd,
)
from backend.ctfagent.agents.prompts import build_system_prompt  # noqa: E402
from backend.ctfagent.agents.project_skills import skill_names  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402


def _prompt(*, binary: bool, objective: str = "flag") -> str:
    scope = Scope(targets=["10.0.190.2"], ports=[80])
    return build_system_prompt(
        scope=scope, workspace="/tmp/ws", objective=objective,
        brief="测试简报", output_lang="zh", binary=binary, project_cfg=None,
    )


class TestCapabilityRoutes:
    def test_every_live_route_file_exists(self):
        """能力索引只允许出现真实存在的文件（缺文件自动剔除）。"""
        for _shape, rel, _cmd, _why in live_routes(str(REPO)):
            assert (REPO / rel).is_file(), f"{rel} 不存在却进了能力索引"

    def test_missing_tool_is_dropped(self, tmp_path):
        """仓库根里没有这些工具时，索引必须缩表而不是报错。"""
        rows = live_routes(str(tmp_path))
        assert rows == []
        assert capability_index(str(tmp_path)) == ""

    def test_placeholder_rendering_has_no_braces(self):
        """渲染后的命令不能残留占位符（SSTI 探针与 flag 前缀是刻意保留的字面量）。"""
        literals = ("'{7*7}'", "'flag{'")
        for _shape, _rel, cmd, _why in ROUTES:
            out = render_cmd(cmd, REPO)
            rest = out
            for lit in literals:
                rest = rest.replace(lit, "")
            assert "{" not in rest and "}" not in rest, out

    def test_route_count_matches_repo(self):
        """本仓库里应能看到接近全量的路由（防止误删）。"""
        assert len(live_routes(str(REPO))) >= 130

    def test_all_routes_visible_in_index(self):
        """144 条路由一条都不能在提示词里丢掉。

        2026-11-09 教训：路由扩到 144 条后若仍按固定 limit 截断，后来补的 96 条
        依旧进不了模型视野 —— 等于白补。索引必须把每条路由的工具路径都渲染出来。
        """
        idx = capability_index(str(REPO))
        missing = [rel for _s, rel, _c, _w in live_routes(str(REPO)) if rel not in idx]
        assert not missing, f"以下路由未进索引: {missing[:5]}（共 {len(missing)}）"

    def test_index_stays_within_budget(self):
        """但也不能无限膨胀：整块索引要控制在 16KB 以内。"""
        assert len(capability_index(str(REPO))) < 16_000

    def test_markdown_catalog_lists_uncatalogued(self):
        md = markdown_catalog(str(REPO))
        assert "按「看到的形状」检索" in md
        assert "未收录路由的工具" in md


class TestSmokeCheck:
    """冒烟校验器：路由此前只校验「文件存在」，没校验「命令能跑」。

    2026-11-09 实测一轮抓到 4 条写错的子命令（sqlchain plan / macwin info /
    gore pclntab / dbg triage），模型会照抄这些失败命令。这里把校验机械化。
    """

    def test_parse_invocation_skips_placeholders(self):
        """<bin> / {url} 这类占位符不能被当成子命令。"""
        from backend.ctfagent.agents.capability_index import parse_invocation

        rel, args = parse_invocation("python3 {T}/tools/dotnetmeta.py {BIN}", REPO)
        assert rel == "tools/dotnetmeta.py"
        assert args == []

    def test_parse_invocation_extracts_subcommand(self):
        from backend.ctfagent.agents.capability_index import parse_invocation

        rel, args = parse_invocation(
            "python3 {T}/tools/webprobe/actuator.py scan --url {U}", REPO)
        assert rel == "tools/webprobe/actuator.py"
        assert args == ["scan"]

    def test_invalid_subcommand_is_fail(self, tmp_path):
        """子命令不存在必须判 FAIL —— 这正是本轮抓到的那类缺陷。"""
        from backend.ctfagent.agents.capability_index import (
            SMOKE_FAIL, smoke_check,
        )

        tool = tmp_path / "t.py"
        tool.write_text(
            "import argparse\n"
            "p = argparse.ArgumentParser()\n"
            "sub = p.add_subparsers(dest='cmd')\n"
            "sub.add_parser('real')\n"
            "p.parse_args()\n",
            encoding="utf-8",
        )
        status, note = smoke_check("t.py", ["bogus"], tmp_path)
        assert status == SMOKE_FAIL
        assert "不存在" in note

    def test_valid_subcommand_is_ok(self, tmp_path):
        from backend.ctfagent.agents.capability_index import SMOKE_OK, smoke_check

        tool = tmp_path / "t.py"
        tool.write_text(
            "import argparse\n"
            "p = argparse.ArgumentParser()\n"
            "sub = p.add_subparsers(dest='cmd')\n"
            "sub.add_parser('real')\n"
            "p.parse_args()\n",
            encoding="utf-8",
        )
        status, _note = smoke_check("t.py", ["real"], tmp_path)
        assert status == SMOKE_OK

    def test_broken_script_is_fail(self, tmp_path):
        """语法/导入坏了必须 FAIL，不能因为「缺实参」被 SKIP 掩盖。"""
        from backend.ctfagent.agents.capability_index import SMOKE_FAIL, smoke_check

        tool = tmp_path / "bad.py"
        tool.write_text("import definitely_not_a_real_module_xyz\n", encoding="utf-8")
        status, note = smoke_check("bad.py", [], tmp_path)
        assert status == SMOKE_FAIL
        assert "加载失败" in note

    def test_long_running_tool_not_launched(self, tmp_path):
        """长跑工具只做语法检查，绝不真的发车。"""
        from backend.ctfagent.agents.capability_index import (
            _LONG_RUNNING, SMOKE_OK, smoke_check,
        )

        assert "tools/oob/listen.py" in _LONG_RUNNING
        script = REPO / "tools" / "oob" / "listen.py"
        status, note = smoke_check("tools/oob/listen.py", [], REPO)
        assert status == SMOKE_OK, note
        assert script.is_file()

    def test_real_repo_smoke_has_no_fail(self):
        """本仓库全量路由冒烟：不允许出现 FAIL。

        注意：这条会比较慢（逐条起子进程），但它是「路由可用性」的唯一硬证据。
        """
        from backend.ctfagent.agents.capability_index import SMOKE_FAIL, smoke_all

        results = smoke_all(str(REPO))
        fails = [(rel, sub, note) for rel, sub, status, note in results
                 if status == SMOKE_FAIL]
        assert not fails, f"以下路由命令跑不通: {fails}"


class TestPromptWiring:
    @pytest.mark.parametrize("binary", [False, True])
    def test_capability_index_reaches_prompt(self, binary):
        text = _prompt(binary=binary)
        assert "能力索引" in text
        # 必须是按形状匹配，不是按题名
        assert "按你看到的形状匹配" in text
        # 至少一条真实工具的绝对路径进了提示词
        assert "tools/evmrpc.py" in text

    @pytest.mark.parametrize("binary", [False, True])
    def test_shared_findings_ledger_reaches_prompt(self, binary):
        text = _prompt(binary=binary)
        assert "FINDINGS.md" in text
        assert "禁止重新验证" in text

    def test_ctf_discipline_rules_present(self):
        """复盘新增的四条纪律必须真的在 CTF 提示里。"""
        text = _prompt(binary=False)
        for needle in (
            "win predicate 先代数化",
            "两个假设规则",
            "故障不是否证",
            "买完必须立刻用尽",
        ):
            assert needle in text, f"缺少纪律: {needle}"

    def test_binary_discipline_rules_present(self):
        """二进制模板同样要带纪律。

        2026-11-09 实测漏过一次：纪律只加进 CTF 模板，二进制题（同样会
        「先逐行逆主逻辑」和「用同一失败命令反复烧步数」）拿不到。
        hint 用尽那条是 CTF 独有（二进制模式无 request_hint），其余必须有。
        """
        text = _prompt(binary=True)
        for needle in (
            "先过能力索引再手搓",
            "win predicate 先代数化",
            "两个假设规则",
            "故障不是否证",
        ):
            assert needle in text, f"二进制模板缺少纪律: {needle}"

    def test_non_flag_objective_untouched(self):
        """红队/SRC 模板不应被 CTF 专属台账与能力索引污染。"""
        for obj in ("getshell", "src"):
            text = _prompt(binary=False, objective=obj)
            assert "FINDINGS.md" not in text
            assert "能力索引" not in text


class TestCtfSkills:
    """2026-11-17 架构收敛：静态 skill 层下线，纪律内联、知识进 deskb。

    原断言「CTF 模式必须加载 ctf-playbook / lib-gadgets」已不适用——
    这两者是**知识资产**不是纪律，内容迁入 deskb 专题笔记；纪律本体
    （win predicate 代数化、本地复现先行、时间盒）已写进系统提示。
    新契约：只注入动态生成的 pentest-kit；纪律与知识都可验证地可达。
    """

    def test_only_dynamic_kit_is_injected(self):
        names = skill_names(objective="flag")
        assert names == ["pentest-kit"], f"应只注入动态 kit，实际 {names}"

    def test_inlined_discipline_replaces_static_skills(self):
        """discipline 必须内联进提示词（不依赖模型去 read 一个 md）。"""
        from ctfagent.agents.prompts import SYSTEM_PROMPT_CTF_TMPL, SYSTEM_PROMPT_TMPL
        blob = SYSTEM_PROMPT_CTF_TMPL + SYSTEM_PROMPT_TMPL
        # desc-intake 的核心纪律：题面凭据先试 + 关键词映射 + 500 是 SQL oracle
        assert "题面凭据先提取先试" in blob or "先提取先试" in blob
        assert "题面关键词→漏洞类映射" in blob
        assert "500 是 SQL 报错 oracle" in blob
        # 不得再让模型去读已删除的静态 skill
        for gone in ("desc-intake", "ctf-playbook", "lib-gadgets",
                     "recon-fanout", "recon-spiral", "src-hunt-playbook"):
            assert f"skill `{gone}`" not in blob, f"仍在引用已下线 skill: {gone}"

    def test_migrated_knowledge_is_reachable_via_deskb(self):
        """迁走的 15 篇知识必须能从 deskb 检索到（否则就是能力空洞）。"""
        require_deskb()
        docs = REPO / "tools" / "deskb_data" / "docs"
        for topic in ("WAF编码绕过payload", "SSTI指纹与payload矩阵",
                      "密码原语攻击路线", "无回显RCE外带", "CTF实战配方"):
            assert (docs / f"{topic}.md").is_file(), f"deskb 缺专题笔记 {topic}"
            assert (docs / f"{topic}.idx.md").is_file(), f"{topic} 缺分段索引"


class TestFindingsDigest:
    """共享事实台账：光落盘不够，必须每轮进回合指令，否则模型只信自己 timeline。"""

    def _write(self, tmp_path, body: str):
        (tmp_path / "FINDINGS.md").write_text(body, encoding="utf-8")

    def test_digest_extracts_only_tagged_lines(self, tmp_path):
        from backend.ctfagent.agents.prompts import findings_digest

        self._write(tmp_path, (
            "# FINDINGS\n\n## 已确认\n"
            "- [CONFIRMED] 登录忽略密码 | 证据: admin/x 200 | 时刻: 03:12\n"
            "- [REJECTED] /api/admin 直连 401 | 证据: 三次均 401 | 时刻: 03:20\n"
            "- [ENV] 上游挂 502 | 时刻: 08:20\n"
            "- 这是一条普通随笔，不该进摘要\n"
        ))
        out = findings_digest(str(tmp_path))
        assert "登录忽略密码" in out
        assert "直连 401" in out
        assert "上游挂" in out
        assert "普通随笔" not in out

    def test_digest_missing_file_is_empty(self, tmp_path):
        from backend.ctfagent.agents.prompts import findings_digest

        assert findings_digest(str(tmp_path)) == ""
        assert findings_digest(None) == ""

    def test_digest_caps_lines(self, tmp_path):
        from backend.ctfagent.agents.prompts import findings_digest

        body = "".join(f"- [CONFIRMED] 事实{i} | 时刻: 0{i%10}\n" for i in range(80))
        self._write(tmp_path, body)
        out = findings_digest(str(tmp_path), limit=10)
        assert "显示最近 10 条" in out
        assert out.count("- [CONFIRMED]") == 10

    def test_turn_instruction_carries_digest(self, tmp_path):
        from backend.ctfagent.agents.prompts import build_turn_instruction

        self._write(tmp_path, "- [CONFIRMED] 登录忽略密码 | 时刻: 03:12\n")
        out = build_turn_instruction(
            turn=2, target="10.0.190.2", graph_summary="节点 3", intents="",
            objective="flag", brief="b", workspace=str(tmp_path),
        )
        assert "共享事实台账" in out
        assert "禁止重新验证" in out
        assert "登录忽略密码" in out

    def test_turn_instruction_without_workspace_is_clean(self):
        from backend.ctfagent.agents.prompts import build_turn_instruction

        out = build_turn_instruction(
            turn=2, target="10.0.190.2", graph_summary="节点 3", intents="",
            objective="flag", brief="b",
        )
        assert "共享事实台账" not in out
