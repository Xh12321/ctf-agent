"""pyjail.py(受限 builtins 逃逸载荷生成器)测试:生成的载荷在砍 builtins
的环境里真实可用(本地复刻受限 builtins 语义)。"""
import subprocess
import sys
import unittest
from pathlib import Path

from ctfagent.config import REPO_ROOT

PYJAIL = REPO_ROOT / "tools" / "jailbreak" / "pyjail.py"


def gen(*args):
    r = subprocess.run([sys.executable, str(PYJAIL), *args],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


class PyjailTests(unittest.TestCase):
    def _exec_restricted(self, payload: str) -> str:
        """在 __builtins__ 只留 print 的环境里执行(复刻受限白名单)。"""
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            exec(payload, {"__builtins__": {"print": print}})
        return buf.getvalue()

    def test_readfile(self):
        payload = gen("--readfile", "/etc/hostname")
        self.assertIn("_wrap_close", payload)
        self.assertIn("__globals__", payload)
        self.assertIn("fdopen", payload)
        out = self._exec_restricted(payload)
        self.assertEqual(out, Path("/etc/hostname").read_text() + "\n")  # print 补换行

    def test_popen(self):
        payload = gen("--popen", "echo pyjail-ok")
        out = self._exec_restricted(payload)
        self.assertEqual(out, "pyjail-ok\n\n")  # print 再加一个换行

    def test_index_mode(self):
        payload = gen("--popen", "echo idx-ok", "--index", "0",
                      "--class", "ignored")
        # index 模式不走名字匹配
        self.assertNotIn("_wrap_close", payload)
        self.assertIn("__subclasses__", payload)

    def test_find(self):
        payload = gen("--find")
        self.assertIn("__subclasses__", payload)
        self.assertIn("'system'", payload)

    def test_expr_template(self):
        payload = gen("--expr", "print({G}['getcwd']())")
        out = self._exec_restricted(payload)
        self.assertTrue(out.startswith("/"))  # cwd 是绝对路径


if __name__ == "__main__":
    unittest.main()
