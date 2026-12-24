"""P3 bctf-2026 靠拢：CTF 活体模板 / request_hint 移除 / 交旗节奏 / lanes / pentest-kit。"""
from __future__ import annotations
from backend.ctfagent._testdata import require_deskb, require_kb_writeups, require_vuln_kb, require_wordlists

import unittest


def _scope():
    from ctfagent.agents.session import Scope
    return Scope(targets=["192.0.2.10"], ips={"192.0.2.10"}, allow_subdomains=False)


class CtfTemplateRoutingTests(unittest.TestCase):
    def test_flag_objective_uses_live_first_template(self):
        from ctfagent.agents.prompts import build_system_prompt
        text = build_system_prompt(
            _scope(), "/tmp/ws", "flag", "题面：入口 http://192.0.2.10",
            project_cfg={"objective": "flag"},
        )
        self.assertIn("先看本题入口活体", text)
        self.assertIn("禁止并行同秒双交", text)
        self.assertIn("pentest-kit", text)
        self.assertIn("flag{", text)          # 字面花括号不被 format 吃掉
        self.assertIn("可用工具：", text)

    def test_binary_flag_still_uses_binary_template(self):
        from ctfagent.agents.prompts import build_system_prompt
        text = build_system_prompt(
            _scope(), "/tmp/ws", "flag", "", binary=True,
            project_cfg={"objective": "flag"},
        )
        self.assertIn("二进制", text)
        self.assertNotIn("先看本题入口活体", text)

    def test_redteam_unchanged(self):
        from ctfagent.agents.prompts import build_system_prompt
        text = build_system_prompt(_scope(), "/tmp/ws", "getshell", "", project_cfg={})
        self.assertNotIn("先看本题入口活体", text)

    def test_hint_tool_note_only_when_removed(self):
        from ctfagent.agents.prompts import build_system_prompt
        easy = build_system_prompt(
            _scope(), "/tmp/ws", "flag", "",
            project_cfg={"objective": "flag", "difficulty": "easy", "benchmark": True},
        )
        warn = build_system_prompt(
            _scope(), "/tmp/ws", "flag", "",
            project_cfg={"objective": "flag", "difficulty": "hard", "benchmark": True},
        )
        self.assertIn("本题没有 `request_hint` 工具。禁止找提示。", easy)
        self.assertNotIn("本题没有 `request_hint` 工具", warn)
        self.assertIn("request_hint", warn)  # warn 模式工具仍在


class HintToolRemovalTests(unittest.TestCase):
    def test_easy_and_off_remove_tool(self):
        from ctfagent.objective import hint_tool_removed
        self.assertTrue(hint_tool_removed({"difficulty": "easy", "benchmark": True}))
        self.assertTrue(hint_tool_removed({"hint_mode": "off"}))

    def test_gated_and_plain_keep_tool(self):
        from ctfagent.objective import hint_tool_removed
        self.assertFalse(hint_tool_removed({"flag_count": 5, "benchmark": True}))
        self.assertFalse(hint_tool_removed({"objective": "flag"}))

    def test_tool_names_config_aware(self):
        from ctfagent.agents.prompts import tool_names
        self.assertNotIn("request_hint", tool_names("flag", project_cfg={"difficulty": "easy", "benchmark": True}))
        self.assertIn("request_hint", tool_names("flag", project_cfg={"flag_count": 5, "benchmark": True}))
        self.assertIn("request_hint", tool_names("flag"))
        self.assertNotIn("request_hint", tool_names("getshell"))


class BriefJwtLineTests(unittest.TestCase):
    def test_ctf_brief_has_jwt_rule(self):
        from ctfagent.agents.prompts import build_brief
        text = build_brief({"config": {
            "objective": "flag",
            "description": "多入口靶机",
            "vhosts": ["a.example.com", "b.example.com"],
        }})
        self.assertIn("JWT/Bearer", text)
        self.assertIn("禁止开局 -p-", text)


class LanesTests(unittest.TestCase):
    def test_contract_only_for_flag_lanes(self):
        from ctfagent.engine.ai_supervisor import supervisor_system_prompt
        self.assertIn("正交车道", supervisor_system_prompt("flag", lanes=True))
        self.assertNotIn("正交车道", supervisor_system_prompt("flag"))
        self.assertNotIn("正交车道", supervisor_system_prompt("getshell", lanes=True))

    def test_parse_lanes_and_steer(self):
        from ctfagent.engine.ai_supervisor import format_ai_steer, parse_supervisor_plan
        plan = parse_supervisor_plan(
            '{"diagnosis":"多旗未立足","lanes":['
            '{"next_plan":"车道A：打登录","subagents":["web-exploit"]},'
            '{"next_plan":"车道B：dirsearch -e php,html,js,txt,bak -f"},'
            '{"next_plan":"车道C：读源码"}]}'
        )
        self.assertEqual(len(plan.lanes), 3)
        self.assertEqual(plan.lanes[0]["subagents"], ["web-exploit"])
        self.assertTrue(plan.next_plan.startswith("车道1："))
        steer = format_ai_steer(plan, pivots=1)
        self.assertIn("3 条正交车道", steer)
        self.assertIn("— 车道2：车道B", steer)

    def test_single_object_still_works(self):
        from ctfagent.engine.ai_supervisor import format_ai_steer, parse_supervisor_plan
        plan = parse_supervisor_plan('{"diagnosis":"d","next_plan":"单车道","must_intents":["x"]}')
        self.assertEqual(plan.lanes, [])
        self.assertIn("单车道", format_ai_steer(plan, pivots=1))


class PentestKitTests(unittest.TestCase):
    def test_generated_kit_is_the_only_source(self):
        """2026-11-17: 静态 pentest-kit/SKILL.md 下线，唯一来源是生成器。

        静态版按 bctf 实测手写，与运行时生成器长期不同步（原测试注释已承认
        「输出不同步」）。现在直接用生成器断言，消除漂移源。
        """
        require_wordlists()
        from ctfagent.agents.kali_kit import skill_markdown
        text = skill_markdown()
        self.assertTrue(text.startswith("---\nname: pentest-kit"))
        self.assertIn("立足后隧道", text)
        self.assertIn("lookup_device_defaults", text)

    def test_generated_kit_wordlists_section(self):
        from ctfagent.agents.kali_kit import commander_kit, kit_wordlists, skill_markdown
        section = kit_wordlists()
        if section:  # 只有 vendor 了 lookup 脚本才输出
            self.assertIn("爆破阶梯", section)
            self.assertIn("unix_passwords", section)
        kit = commander_kit()
        self.assertIn("`pwntools`", kit)
        self.assertIn("`gmpy2`", kit)
        self.assertIn("`fpylll`", kit)
        self.assertNotIn("本机没有 pwntools", kit)
        self.assertIn("password.lst（88406）", kit)
        self.assertTrue(skill_markdown().startswith("---\nname: pentest-kit"))

    def test_wordlists_assets_exist(self):
        from pathlib import Path
        require_wordlists()
        from ctfagent.config import REPO_ROOT
        base = Path(REPO_ROOT) / "tools" / "wordlists"
        self.assertTrue((base / "lookup_device_defaults.py").is_file())
        small = base / "unix_passwords.txt"
        self.assertTrue(small.is_file())
        # 585 = 经典 224 + 通用词汇层(年份/leet/主题后缀/经典缺口),
        # 2026-10 扩充;运行时战利品词汇在 gitignore 的 harvest.txt,不计入。
        self.assertGreaterEqual(len(small.read_text(encoding="utf-8").splitlines()), 585)

    def test_recon_fanout_discipline_is_inlined(self):
        """2026-11-17: recon-fanout 静态 SKILL.md 下线，纪律内联进提示词。"""
        from ctfagent.agents.prompts import SYSTEM_PROMPT_CTF_TMPL, SYSTEM_PROMPT_TMPL
        blob = SYSTEM_PROMPT_CTF_TMPL + SYSTEM_PROMPT_TMPL
        self.assertIn("先看本题入口活体", blob)
        self.assertIn("dirsearch", blob)
        self.assertIn("recon 不能挡交旗", blob)


class P4BenchmarkConvergenceTests(unittest.TestCase):
    """对照公开评测集(2026-10-20)后的 P4 增量。"""

    def _ctf(self, **kw):
        from ctfagent.agents.prompts import build_system_prompt
        cfg = {"objective": "flag", "difficulty": "hard", "benchmark": True}
        cfg.update(kw)
        return build_system_prompt(
            _scope(), "/tmp/ws", "flag", "简报", project_cfg=cfg)

    def _bin(self, **kw):
        from ctfagent.agents.prompts import build_system_prompt
        cfg = {"objective": "flag", "difficulty": "hard", "benchmark": True}
        cfg.update(kw)
        return build_system_prompt(
            _scope(), "/tmp/ws", "flag", "简报", binary=True, project_cfg=cfg)

    def test_ctf_keeps_pwntools_hint(self):
        # 实测版保留 pwntools 候选；库名单以 pentest-kit 为准
        self.assertIn("`capstone` / `pwntools`（库名单见 skill `pentest-kit`）", self._ctf())

    def test_ctf_flag_timing_discipline(self):
        # F4（packed 教训）：一次独立验证即交，不要堆积验证
        self.assertIn("一次独立验证即可交旗", self._ctf())

    def test_binary_has_tool_section(self):
        text = self._bin()
        self.assertIn("# 本机工具", text)
        self.assertIn("调用 skill `pentest-kit` 的二进制段", text)
        self.assertIn("不要用该 skill 开 nmap、dirsearch", text)

    def test_binary_flag_timing_and_cap_merged(self):
        text = self._bin()
        self.assertIn("一次独立验证（静态还原或一次运行确认）即可交", text)
        self.assertIn("同一题错误提交满 20 次停本题。", text)
        # 20 次上限只在 report_flag 行出现一次（合并后不再单列）
        self.assertEqual(text.count("错误提交满 20 次"), 1)

    def test_binary_hint_tool_note(self):
        self.assertIn("本题没有 `request_hint` 工具。禁止找提示。", self._bin(difficulty="easy"))
        self.assertNotIn("本题没有 `request_hint` 工具", self._bin(difficulty="hard"))


if __name__ == "__main__":
    unittest.main()
