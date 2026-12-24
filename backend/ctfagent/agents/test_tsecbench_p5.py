"""P5 收敛测试：desc-intake / binsecrets / loot / 模板增补。

覆盖四块通用能力：
- 题面凭据提取纪律（题面直给凭据即排期）；
- 错误信号矩阵 + 认证后重扫（SQL 报错 oracle、认证态路由差异）；
- 二进制藏密扫描（XOR/常量指纹/关键词邻近）；
- loot 战利品台账（运行内凭据复用）。
"""
from __future__ import annotations
from backend.ctfagent._testdata import require_deskb, require_kb_writeups, require_vuln_kb, require_wordlists

import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ctfagent.config import REPO_ROOT

TOOLS = REPO_ROOT / "tools"


def _scope():
    from ctfagent.agents.session import Scope
    return Scope(targets=["192.0.2.10"], ips={"192.0.2.10"}, allow_subdomains=False)


class CtfTemplateIntakeTests(unittest.TestCase):
    """CTF 模板必须注入题面情报纪律（红队/getshell 模板不受影响）。"""

    def test_ctf_template_has_intake_discipline(self):
        from ctfagent.agents.prompts import build_system_prompt
        text = build_system_prompt(
            _scope(), "/tmp/ws", "flag", "题面：入口 http://192.0.2.10",
            project_cfg={"objective": "flag"},
        )
        # 1) 题面凭据近白送
        self.assertIn("题面直接给出账号/密码/密钥/访问码的题近白送", text)
        # 2) 开局纪律内联（原 desc-intake 内容，2026-11-17 从 SKILL.md 搬进提示词）
        self.assertIn("题面凭据先提取先试", text)
        self.assertIn("题面关键词→漏洞类映射", text)
        # 3) 错误信号 + 认证绕过首选 + 负面规则
        self.assertIn("SQL 报错 oracle", text)
        self.assertIn("' OR 1=1 LIMIT 1-- -", text)
        self.assertIn("时间盲注已实证低效勿先用", text)
        # 4) 认证态重扫
        self.assertIn("认证态重扫", text)
        # 5) 账本对账
        self.assertIn("每次 submit 后回拉对账", text)
        # 6) 不得再引用已下线的静态 skill
        self.assertNotIn("skill `desc-intake`", text)

    def test_redteam_template_not_polluted(self):
        from ctfagent.agents.prompts import build_system_prompt
        text = build_system_prompt(_scope(), "/tmp/ws", "getshell", "",
                                   project_cfg={})
        self.assertNotIn("SQL 报错 oracle", text)
        self.assertNotIn("desc-intake", text)

    def test_binary_template_has_secret_hunt_lines(self):
        from ctfagent.agents.prompts import build_system_prompt
        text = build_system_prompt(
            _scope(), "/tmp/ws", "flag", "", binary=True,
            project_cfg={"objective": "flag"},
        )
        self.assertIn("全 256 键单字节 XOR 扫描", text)
        self.assertIn("战利品台账", text)
        self.assertIn("gdb 喂已知输入实测校准", text)
        self.assertIn("手写模拟器是最后手段", text)


class SkillWiringTests(unittest.TestCase):
    def test_desc_intake_discipline_is_inlined(self):
        """2026-11-17: desc-intake 静态 SKILL.md 下线，纪律内联进系统提示。

        原测试断言 SKILL.md 里五个小节标题存在；现在改为断言同样的纪律
        在**提示词本体**里存在——这才是模型真正看得到的地方。
        """
        from ctfagent.agents.prompts import SYSTEM_PROMPT_CTF_TMPL, SYSTEM_PROMPT_TMPL
        blob = SYSTEM_PROMPT_CTF_TMPL + SYSTEM_PROMPT_TMPL
        for needle in ("题面凭据先提取先试",
                       "题面关键词→漏洞类映射",
                       "500 是 SQL 报错 oracle",
                       "302/Set-Cookie 差分是绕过成功信号"):
            self.assertIn(needle, blob, f"内联纪律缺: {needle}")
        from ctfagent.agents.project_skills import skill_names
        self.assertEqual(skill_names(objective="flag"), ["pentest-kit"])
        self.assertEqual(skill_names(objective="getshell"), ["pentest-kit"])

    def test_kit_lists_binsecrets_and_loot(self):
        from ctfagent.agents.kali_kit import commander_kit, reverse_kit
        kit = commander_kit()
        self.assertIn("# 二进制藏密与战利品台账", kit)
        self.assertIn("binsecrets.py xor", kit)
        self.assertIn("loot.py add", kit)
        self.assertIn("loot.py gen", kit)
        # 逆向工人 kit 也有藏密段
        self.assertIn("binsecrets.py xor", reverse_kit())

    def test_static_skill_md_contains_secrets_section(self):
        """2026-11-17: 静态 pentest-kit/SKILL.md 下线，改用现场生成器校验。

        pentest-kit 本来就是 `kali_kit.skill_markdown()` 动态生成的
        （仓库根随部署位置变，静态版会漂移）。原测试读静态文件比对，
        现在直接断言生成器输出，契约更强且无漂移。
        """
        from ctfagent.agents.kali_kit import skill_markdown
        generated = skill_markdown()
        self.assertIn("# 二进制藏密与战利品台账", generated)
        self.assertIn("binsecrets.py xor", generated)
        self.assertIn("loot.py add", generated)


class BinsecretsToolTests(unittest.TestCase):
    def _run(self, *args):
        script = TOOLS / "binsecrets" / "binsecrets.py"
        r = subprocess.run([sys.executable, str(script), *args],
                           capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout

    def _synthetic(self) -> Path:
        blob = bytearray(b"\x00" * 0x100)
        blob[0x40:0x44] = struct.pack("<I", 0x9E3779B9)   # XTEA delta
        blob[0x44:0x48] = struct.pack("<I", 5381)          # djb2 init
        blob[0x80:0x88] = bytes(b ^ 0x77 for b in b"B4CKD0O7")
        blob[0xA0:0xA8] = bytes(b ^ 0x2B for b in b"MY_K3Y42")
        blob[0xD0:0xD0 + 16] = b"password_field=\x00"
        f = Path(tempfile.mkstemp(suffix=".bin")[1])
        f.write_bytes(bytes(blob))
        self.addCleanup(f.unlink)
        return f

    def test_xor_finds_hidden_passwords(self):
        rc, out = self._run("xor", str(self._synthetic()))
        self.assertEqual(rc, 0)
        self.assertIn("'B4CKD0O7'", out)
        self.assertIn("key=0x77", out)
        self.assertIn("'MY_K3Y42'", out)
        self.assertIn("key=0x2b", out)

    def test_fp_identifies_constants(self):
        rc, out = self._run("fp", str(self._synthetic()))
        self.assertEqual(rc, 0)
        self.assertIn("XTEA", out)
        self.assertIn("djb2", out)

    def test_near_finds_keyword_context(self):
        rc, out = self._run("near", str(self._synthetic()))
        self.assertEqual(rc, 0)
        self.assertIn("password_field", out)


class LootToolTests(unittest.TestCase):
    def _run(self, *args):
        script = TOOLS / "loot" / "loot.py"
        r = subprocess.run([sys.executable, str(script), *args],
                           capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout

    def test_empty_ledger_lists_cleanly(self):
        # 空台账健康检查。默认台账是运行时工作文件(解题主线上会有
        # 实时战利品),故用临时空台账测"空不崩"语义本身。
        with tempfile.TemporaryDirectory() as td:
            led = Path(td) / "empty.json"
            led.write_text('{"schema": "1", "entries": []}',
                           encoding="utf-8")
            rc, out = self._run("list", "--ledger", str(led))
            self.assertEqual(rc, 0)
            self.assertIn("0 entries", out)

    def test_gen_produces_theme_candidates(self):
        rc, out = self._run("gen", "--theme", "MASTER KEY 07")
        self.assertEqual(rc, 0)
        self.assertIn("MASTER_KEY07", out)
        self.assertIn("M4573R", out)              # leet 变形
        self.assertLessEqual(len(out.strip().splitlines()), 64)

    def test_export_appends_clean_vocabulary(self):
        with tempfile.TemporaryDirectory() as td:
            led = Path(td) / "t.json"
            wl = Path(td) / "harvest.txt"
            for secret in ("s3cr3t_pass", "flag{deadbeef-1111-2222-3333-444455556666}"):
                self._run("add", "--context", "ctx", "--kind", "web",
                          "--user", "admin", "--secret", secret,
                          "--ledger", str(led))
            rc, _ = self._run("export", "--ledger", str(led),
                              "--out", str(wl))
            self.assertEqual(rc, 0)
            content = wl.read_text(encoding="utf-8")
            self.assertIn("admin:s3cr3t_pass", content)   # 干净行,无注释
            self.assertNotIn("#", content.splitlines()[0])
            self.assertNotIn("flag{", content)            # 一次性战利品默认剔除
            # 重复 export 去重,不膨胀
            self._run("export", "--ledger", str(led), "--out", str(wl))
            self.assertEqual(content, wl.read_text(encoding="utf-8"))

    def test_gen_out_appends_unique(self):
        with tempfile.TemporaryDirectory() as td:
            wl = Path(td) / "harvest.txt"
            rc, _ = self._run("gen", "--theme", "MASTER KEY 07",
                              "--count", "8", "--out", str(wl))
            self.assertEqual(rc, 0)
            lines = [l for l in wl.read_text(encoding="utf-8").splitlines() if l]
            self.assertEqual(len(lines), 8)
            self.assertTrue(all("#" not in l for l in lines))
            self._run("gen", "--theme", "MASTER KEY 07", "--count", "8",
                      "--out", str(wl))
            self.assertEqual(len(lines),
                             len([l for l in wl.read_text(encoding="utf-8").splitlines() if l]))

    def test_vocabulary_layer_stays_untracked(self):
        require_wordlists()
        # 词汇层/台账永不入库:gitignore 纪律
        gi = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("tools/wordlists/harvest.txt", gi)
        self.assertIn("tools/loot/loot_ledger.json", gi)
        # 常备字典仍在库里,且词汇量已扩充
        wl = (REPO_ROOT / "tools" / "wordlists" / "unix_passwords.txt")
        n = len([l for l in wl.read_text(encoding="utf-8").splitlines() if l.strip()])
        self.assertGreaterEqual(n, 580)

    def test_users_promotes_usernames_only(self):
        with tempfile.TemporaryDirectory() as td:
            led = Path(td) / "t.json"
            uf = Path(td) / "users.txt"
            self._run("add", "--context", "c1", "--kind", "web",
                      "--user", "admin", "--secret", "S3cretA", "--ledger", str(led))
            self._run("add", "--context", "c2", "--kind", "ssh",
                      "--user", "fieldops", "--secret", "S3cretB", "--ledger", str(led))
            self._run("add", "--context", "c3", "--kind", "api",
                      "--secret", "bare_token", "--ledger", str(led))
            rc, _ = self._run("users", "--ledger", str(led), "--out", str(uf))
            self.assertEqual(rc, 0)
            content = uf.read_text(encoding="utf-8")
            self.assertIn("admin", content.splitlines())
            self.assertIn("fieldops", content.splitlines())
            self.assertNotIn("S3cretA", content)   # 口令永不入库
            self.assertNotIn("S3cretB", content)
            self.assertNotIn("bare_token", content)
            self._run("users", "--ledger", str(led), "--out", str(uf))
            self.assertEqual(content, uf.read_text(encoding="utf-8"))  # 去重

    def test_add_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            led = Path(td) / "t.json"
            rc, _ = self._run("add", "--context", "test-ctx", "--kind", "ssh",
                              "--user", "root", "--secret", "toor",
                              "--ledger", str(led))
            self.assertEqual(rc, 0)
            data = json.loads(led.read_text(encoding="utf-8"))
            self.assertEqual(data["entries"][0]["secret"], "toor")
            rc, out = self._run("list", "--ledger", str(led))
            self.assertIn("toor", out)


if __name__ == "__main__":
    unittest.main()
