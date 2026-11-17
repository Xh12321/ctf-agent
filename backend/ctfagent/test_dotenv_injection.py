"""`.env` 无前缀变量必须注入 os.environ（2026-11-17 修复的回归锁）。

## 踩坑现场

用户在仓库根 `.env` 写了 `DEEPSEEK_API_KEY=sk-...`，控制台点「启动」仍然报
「未配置大模型密钥」。根因：
- `SettingsConfigDict(env_file=".env")` 只把 `.env` 喂给 pydantic 字段，
  且受 `env_prefix="CTF_AGENT_"` 约束；
- `DEEPSEEK_API_KEY` 是**无前缀**变量 → 不会进 `os.environ`；
- 而 `pi_runtime.py` 从 `os.environ.get("DEEPSEEK_API_KEY")` 取密钥，
  `pi-models.json` 的 `$DEEPSEEK_API_KEY` 也靠环境展开。

于是配置写了也没用。`config._load_dotenv_into_environ()` 补上这一步。

## 这里锁的契约

1. 无前缀变量进 os.environ；
2. 已有的环境变量优先（systemd/命令行注入可覆盖 `.env`）；
3. 带 `CTF_AGENT_` 前缀的**不**由这个函数处理（交给 pydantic，避免双写）；
4. 注释、空值、坏行不影响加载。
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "backend"))

from ctfagent import config as cfgmod  # noqa: E402


class DotenvInjectionTests(unittest.TestCase):
    def _run(self, body: str, preset: dict | None = None) -> list[str]:
        """在临时目录里造一个 .env，跑一次注入函数。"""
        old_root = cfgmod.REPO_ROOT
        saved: dict[str, str | None] = {}
        try:
            with tempfile.TemporaryDirectory() as td:
                Path(td, ".env").write_text(body, encoding="utf-8")
                cfgmod.REPO_ROOT = Path(td)
                for k, v in (preset or {}).items():
                    saved.setdefault(k, os.environ.get(k))
                    os.environ[k] = v
                return cfgmod._load_dotenv_into_environ()
        finally:
            cfgmod.REPO_ROOT = old_root
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_unprefixed_var_injected(self):
        name = "DSH_TEST_UNPREFIXED_KEY"
        os.environ.pop(name, None)
        try:
            got = self._run(f"{name}=abc123\n")
            self.assertIn(name, got)
            self.assertEqual(os.environ.get(name), "abc123")
        finally:
            os.environ.pop(name, None)

    def test_existing_env_wins(self):
        name = "DSH_TEST_PRECEDENCE"
        prev = os.environ.get(name)
        os.environ[name] = "from_env"
        try:
            got = self._run(f"{name}=from_file\n")
            self.assertNotIn(name, got, "已存在的环境变量不应被 .env 覆盖")
            self.assertEqual(os.environ.get(name), "from_env")
        finally:
            if prev is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = prev

    def test_prefixed_var_not_handled_here(self):
        """带 CTF_AGENT_ 前缀的交给 pydantic，本函数不碰。"""
        name = "CTF_AGENT_DSH_TEST_PREFIXED"
        os.environ.pop(name, None)
        try:
            got = self._run(f"{name}=xyz\n")
            self.assertNotIn(name, got)
        finally:
            os.environ.pop(name, None)

    def test_noise_lines_ignored(self):
        n1, n2 = "DSH_TEST_SKIP_EMPTY", "DSH_TEST_REAL"
        for n in (n1, n2):
            os.environ.pop(n, None)
        try:
            got = self._run(
                "# 这是注释\n"
                "\n"
                f"{n1}=\n"            # 空值跳过
                "没有等号的行\n"
                f'{n2}="quoted"\n'    # 引号要去掉
            )
            self.assertNotIn(n1, got)
            self.assertIn(n2, got)
            self.assertEqual(os.environ.get(n2), "quoted")
        finally:
            for n in (n1, n2):
                os.environ.pop(n, None)

    def test_missing_dotenv_is_safe(self):
        old = cfgmod.REPO_ROOT
        try:
            with tempfile.TemporaryDirectory() as td:
                cfgmod.REPO_ROOT = Path(td)   # 没有 .env
                self.assertEqual(cfgmod._load_dotenv_into_environ(), [])
        finally:
            cfgmod.REPO_ROOT = old

    def test_real_dotenv_makes_llm_key_configured(self):
        """端到端：真实 .env 配了 key 时，pi_runtime 应判定密钥已配置。"""
        env_path = REPO / ".env"
        if not env_path.is_file():
            self.skipTest("仓库无 .env")
        body = env_path.read_text(encoding="utf-8", errors="ignore")
        value = ""
        for line in body.splitlines():
            if line.strip().startswith("DEEPSEEK_API_KEY="):
                value = line.split("=", 1)[1].strip()
                break
        if not value:
            self.skipTest("DEEPSEEK_API_KEY 为空")
        from ctfagent.agents.pi_runtime import llm_api_key_configured
        self.assertTrue(llm_api_key_configured())


if __name__ == "__main__":
    unittest.main()