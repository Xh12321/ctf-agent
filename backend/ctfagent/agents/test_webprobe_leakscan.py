"""leakscan.py(响应侧泄漏扫描器)测试:mock 服务器三种泄漏形态 + 干净页对照。

覆盖:e1 型 URL 编码 flag 藏 Set-Cookie、正文 AKIA/密码 KV、
干净页零误报、--fail-on-hit 退出码。
"""
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ctfagent.config import REPO_ROOT

LEAKSCAN = REPO_ROOT / "tools" / "webprobe" / "leakscan.py"


class _LeakHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            body = "<html>normal portal page</html>"
            self.send_response(200)
            self.send_header("Set-Cookie",
                             "session_token=flag%7Babc12345-def6-7890"
                             "-abcd-ef1234567890%7D; path=/")
        elif self.path == "/api/status":
            body = ('{"aws": "AKIAIOSFODNN7EXAMPLE", '
                    '"note": "db password: Sup3rS3cretP@ss here", '
                    '"ok": true}')
            self.send_response(200)
        elif self.path == "/api/token":
            body = ('{"access": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0'
                    'NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THs'
                    "bRc\"}")
            self.send_response(200)
        else:
            body = "<html>nothing interesting</html>"
            self.send_response(200)
        data = body.encode()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class LeakscanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _LeakHandler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def _run(self, *args):
        r = subprocess.run([sys.executable, str(LEAKSCAN), *args],
                           capture_output=True, text=True, timeout=120)
        return r.returncode, r.stdout, r.stderr

    def test_encoded_flag_in_cookie(self):
        rc, out, err = self._run("--url", f"http://127.0.0.1:{self.port}/")
        self.assertEqual(rc, 0)
        # URL 编码 flag(%7B..%7D)解一层后命中
        self.assertIn("flag", out)
        self.assertIn("abc12345-def6", out)
        self.assertIn("[HEAD]", out)
        self.assertIn("sens-cookie", out)

    def test_body_credentials(self):
        rc, out, _ = self._run("--url", f"http://127.0.0.1:{self.port}/api/status")
        self.assertEqual(rc, 0)
        self.assertIn("aws-key", out)
        self.assertIn("AKIAIOSFODNN7EXAMPLE", out)
        self.assertIn("cred-kv", out)
        self.assertIn("Sup3rS3cretP@ss", out)

    def test_jwt_detection(self):
        rc, out, _ = self._run("--url",
                               f"http://127.0.0.1:{self.port}/api/token")
        self.assertEqual(rc, 0)
        self.assertIn("jwt", out)

    def test_clean_page_no_false_positive(self):
        rc, out, err = self._run("--url",
                                 f"http://127.0.0.1:{self.port}/clean")
        self.assertEqual(rc, 0)
        self.assertIn("0 hits", err)
        self.assertEqual(out, "")

    def test_fail_on_hit_exit_code(self):
        rc, _, _ = self._run("--url", f"http://127.0.0.1:{self.port}/",
                             "--fail-on-hit")
        self.assertEqual(rc, 3)
        rc, _, _ = self._run("--url",
                             f"http://127.0.0.1:{self.port}/clean",
                             "--fail-on-hit")
        self.assertEqual(rc, 0)

    def test_stdin_mode(self):
        raw = ("HTTP/1.1 200 OK\r\n"
               "Set-Cookie: api_token=flag%7Bffeeddcc-1122-3344-5566-"
               "778899aabbcc%7D\r\n"
               "Content-Type: text/html\r\n\r\n"
               "<html>ok</html>")
        r = subprocess.run(
            [sys.executable, str(LEAKSCAN), "--stdin"],
            input=raw, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0)
        self.assertIn("ffeeddcc-1122", r.stdout)


if __name__ == "__main__":
    unittest.main()
