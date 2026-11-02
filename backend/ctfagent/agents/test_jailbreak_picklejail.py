"""picklejail.py(受限 unpickler 逃逸 pickle 生成器)测试:生成的 pickle
在只放行 builtins.getattr 的白名单 unpickler 里真实可用(本地复刻
受限 unpickler 语义)。"""
import pickle
import subprocess
import sys
import unittest

from ctfagent.config import REPO_ROOT

PICKLEJAIL = REPO_ROOT / "tools" / "jailbreak" / "picklejail.py"
import os  # noqa: E402  确保 _wrap_close 在 subclasses 里


class RestrictedUnpickler(pickle.Unpickler):
    """复刻:find_class 只放行 builtins.getattr。"""

    def find_class(self, module, name):
        if (module, name) == ("builtins", "getattr"):
            return getattr
        raise pickle.UnpicklingError(f"Forbidden: {module}.{name}")


def loads_b64(b64: str):
    import base64
    return RestrictedUnpickler(io_BytesIO(base64.b64decode(b64))).load()


import io as io_  # noqa: E402
io_BytesIO = io_.BytesIO


def gen(*args):
    r = subprocess.run([sys.executable, str(PICKLEJAIL), *args],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


WRAP_CLOSE_IDX = next(i for i, c in enumerate(object.__subclasses__())
                      if c.__name__ == "_wrap_close")


class PicklejailTests(unittest.TestCase):
    def test_probe_class_allowed(self):
        out = gen("--probe-class", "builtins", "getattr")
        self.assertIs(loads_b64(out), getattr)

    def test_probe_class_forbidden(self):
        out = gen("--probe-class", "os", "system")
        with self.assertRaises(pickle.UnpicklingError):
            loads_b64(out)

    def test_enumerate(self):
        out = gen("--enumerate")
        lst = loads_b64(out)
        self.assertIsInstance(lst, list)
        self.assertTrue(any("os._wrap_close" in str(c) for c in lst))

    def test_run_popen_read(self):
        out = gen("--run", "--index", str(WRAP_CLOSE_IDX),
                  "--func", "popen", "--arg", "echo picklejail-ok")
        self.assertEqual(loads_b64(out), "picklejail-ok\n")

    def test_run_open_read(self):
        out = gen("--run", "--index", str(WRAP_CLOSE_IDX),
                  "--func", "open", "--arg", "/etc/hostname")
        with open("/etc/hostname") as f:
            self.assertEqual(loads_b64(out), f.read())

    def test_run_system(self):
        out = gen("--run", "--index", str(WRAP_CLOSE_IDX),
                  "--func", "system", "--arg", "true")
        self.assertEqual(loads_b64(out), 0)

    def test_raw_fmt(self):
        out = gen("--enumerate", "--fmt", "raw")
        self.assertTrue(out.startswith("80048c"))  # PROTO4 + SHORT_BINUNICODE
        raw = bytes.fromhex(out)
        self.assertEqual(raw[-1:], b".")


if __name__ == "__main__":
    unittest.main()
