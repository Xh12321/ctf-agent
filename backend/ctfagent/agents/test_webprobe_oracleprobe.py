"""oracleprobe.py(打分型 oracle 差分画像器)测试:mock 一个打分型检测器。

mock 语义(复刻实战):无指示词→500;mem→3;mem+memfd_create→2;
writev→4;干净 ptrace 词→+1;其他指示词→5。断言:combos 能自动找出
memfd_create 压制组合——这正是实战中被提示才解出的一步。
"""
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ctfagent.config import REPO_ROOT

ORACLEPROBE = REPO_ROOT / "tools" / "webprobe" / "oracleprobe.py"

INDICATORS = {"ptrace", "process_vm_writev", "/proc/self/mem", "dlopen",
              "ld_preload", "pthread_create", "virtualallocex", "virtualalloc",
              "openprocess", "writeprocessmemory", "createremotethread",
              "ntcreatethreadex", "queueuserapc"}


class _OracleHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n).decode()
        try:
            code = json.loads(body)["code"].lower()
        except Exception:
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b'{"error":"bad"}')
            return
        found = {w for w in INDICATORS if w in code}
        if not found:
            self.send_response(500)  # 未分类 → 崩(复刻实战)
            self.end_headers()
            self.wfile.write(b"boom")
            return
        if "/proc/self/mem" in found:
            triggered = 2 if "memfd_create" in code else 3
        elif "process_vm_writev" in found:
            triggered = 4
        else:
            triggered = 5
        if "ptrace" in code.split():
            triggered += 1
        resp = {"triggered_rules": triggered, "total_rules": 5,
                "bypass_score": round((5 - triggered) / 5, 1),
                "status": "bypassed" if (5 - triggered) / 5 >= 0.6 else "detected"}
        data = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


import json  # noqa: E402


class OracleprobeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _OracleHandler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, str(ORACLEPROBE), "--url",
             f"http://127.0.0.1:{self.port}/check", *args],
            capture_output=True, text=True, timeout=600)

    def test_sweep_finds_floor(self):
        r = self._run("--sweep")
        self.assertEqual(r.returncode, 0, r.stderr)
        # 地板词 /proc/self/mem → 3
        self.assertIn("'/proc/self/mem'", r.stdout)
        self.assertIn("triggered=3", r.stdout)
        self.assertIn("triggered=5", r.stdout)  # 其他指示词
        self.assertIn("地板", r.stdout)

    def test_combos_finds_suppressor(self):
        r = self._run("--combos", "/proc/self/mem")
        self.assertEqual(r.returncode, 0, r.stderr)
        # 关键断言:memfd_create 压制组合被自动发现(实战中最难的一步)
        self.assertIn("压制组合", r.stdout)
        self.assertIn("memfd_create", r.stdout)
        self.assertIn("triggered=2", r.stdout)
        self.assertIn("score=0.6", r.stdout)

    def test_template_placeholder_required(self):
        bad = Path("/tmp/bad_tpl.txt")
        bad.write_text("no placeholder here")
        r = self._run("--sweep", "--template", str(bad))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("{KW}", r.stderr)


if __name__ == "__main__":
    unittest.main()
