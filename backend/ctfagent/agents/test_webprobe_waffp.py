"""waffp.py(WAF 规则画像器)测试:mock WAF 服务器,验证封/放聚类与差集建议。

规则模拟黑名单型:封「引号+><=+-*/!」与「引号+关键词」与 sleep(/benchmark(,
放行 ; & | ^ ( , ~ # ——与实战收敛的差集形态一致。
"""
import re
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from ctfagent.config import REPO_ROOT

WAFFP = REPO_ROOT / "tools" / "webprobe" / "waffp.py"

WAF_RULE = re.compile(
    r"[\'\"]\s*(or|and|union|select|xor|rlike|like|regexp)"
    r"|[\'\"][><=+\-*/!]"
    r"|sleep\(|benchmark\("
)


class _WafHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n).decode("utf-8", "replace")
        qs = parse_qs(body, keep_blank_values=True)
        username = (qs.get("username") or [""])[0]
        if WAF_RULE.search(username):
            self.send_response(403)
            self.send_header("Content-Length", "12")
            self.end_headers()
            self.wfile.write(b"403 blocked\n")
            return
        out = "Invalid username or password"
        self.send_response(200)
        data = out.encode()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class WaffpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _WafHandler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def _run(self, *args):
        r = subprocess.run([sys.executable, str(WAFFP), *args],
                           capture_output=True, text=True, timeout=180)
        return r.returncode, r.stdout, r.stderr

    def test_sqli_context_matrix_and_suggestion(self):
        rc, out, err = self._run(
            "--url", f"http://127.0.0.1:{self.port}/login",
            "--field", "username", "--method", "POST",
            "--extra", "password=x", "--base-value", "admin")
        self.assertEqual(rc, 0, err)
        # 封禁面:比较/算术算子 + 关键词 + 危险调用
        for blocked in ("[BLOCK] gt", "[BLOCK] minus", "[BLOCK] or-1",
                        "[BLOCK] union", "[BLOCK] sleep-call",
                        "[BLOCK] dash-comment"):
            self.assertIn(blocked, out)
        # 放行面:差集算子 + # 注释
        for passed in ("[PASS ] semi", "[PASS ] amp", "[PASS ] hash-comment",
                       "[PASS ] quote"):
            self.assertIn(passed, out)
        # 差集载荷建议包含 '; 形态
        self.assertIn("差集载荷建议", out)
        self.assertIn("admin';x#", out)

    def test_baseline_blocked_reports_error(self):
        # 基线本身被拦(字段值含 or 会被规则打 403)
        rc, out, err = self._run(
            "--url", f"http://127.0.0.1:{self.port}/login",
            "--field", "username", "--method", "POST",
            "--extra", "password=x", "--base-value", "a' or b")
        self.assertEqual(rc, 1)
        self.assertIn("基线", err)

    def test_cmd_context_reports_command_diff(self):
        rc, out, err = self._run(
            "--url", f"http://127.0.0.1:{self.port}/login",
            "--field", "username", "--method", "POST",
            "--extra", "password=x", "--context", "cmd")
        # cmd 电池里 ls/cat 等不带引号+关键词 → 放行;提示命令差集建议
        self.assertEqual(rc, 0, err)
        self.assertIn("[PASS ] cmd-ls", out)
        self.assertIn("命令差集建议", out)


if __name__ == "__main__":
    unittest.main()
