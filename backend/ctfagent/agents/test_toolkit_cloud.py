"""云与身份平面工具集测试:cloudprobe / jwtkit / fuzz query-smuggle / kit 接线。

全部走本地 mock HTTP 服务器,零外网依赖;P10 增量。
"""
from backend.ctfagent._testdata import require_deskb, require_kb_writeups, require_vuln_kb, require_wordlists
import importlib.util
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ctfagent.config import REPO_ROOT

TOOLS = REPO_ROOT / "tools"
CLOUDPROBE = TOOLS / "cloudprobe" / "cloudprobe.py"
JWTKIT = TOOLS / "cloudprobe" / "jwtkit.py"
FUZZ = TOOLS / "webprobe" / "fuzz.py"

S3_LIST = """<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
<Name>pub</Name><KeyCount>2</KeyCount>
<Contents><Key>README.txt</Key><Size>239</Size></Contents>
<Contents><Key>notes/a.txt</Key><Size>11</Size></Contents>
</ListBucketResult>"""

S3_BUCKETS = """<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
<Buckets><Bucket><Name>alpha</Name></Bucket><Bucket><Name>beta</Name></Bucket></Buckets>
</ListAllMyBucketsResult>"""

AZ_LIST = """<?xml version="1.0" encoding="UTF-8"?>
<EnumerationResults ContainerName="c1"><Blobs>
<Blob><Name>admin-creds.txt</Name><Properties><Content-Length>42</Content-Length></Properties></Blob>
<Blob><Name>report.txt</Name><Properties><Content-Length>7</Content-Length></Properties></Blob>
</Blobs></EnumerationResults>"""

AZ_AUTH_FAIL = """<?xml version="1.0"?><Error><Code>AuthorizationFailure</Code>
<Message>no sig</Message></Error>"""


class _MockHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/":
            body, code = S3_BUCKETS, 200
        elif path == "/pub/" and "list-type=2" in query:
            body, code = S3_LIST, 200
        elif path == "/pub/README.txt":
            body, code = "public readme", 200
        elif path == "/c1":
            if "sig=" in query and "comp=list" in query:
                body, code = AZ_LIST, 200
            else:
                body, code = AZ_AUTH_FAIL, 403
        elif path == "/c1/b.txt" and "sig=" in query:
            body, code = "az-blob-body", 200
        else:
            body, code = f"ECHO path={self.path}", 200
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):  # 静默
        pass


class MockServerMixin:
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def _run(self, *args, tool):
        r = subprocess.run([sys.executable, str(tool), *args],
                           capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout, r.stderr


class CloudprobeTests(MockServerMixin, unittest.TestCase):
    def test_s3ls_lists_objects(self):
        rc, out, _ = self._run("s3ls", f"http://127.0.0.1:{self.port}", "pub",
                               tool=CLOUDPROBE)
        self.assertEqual(rc, 0)
        self.assertIn("README.txt\t239", out)
        self.assertIn("notes/a.txt\t11", out)

    def test_s3get_reads_object(self):
        rc, out, _ = self._run("s3get", f"http://127.0.0.1:{self.port}", "pub",
                               "README.txt", tool=CLOUDPROBE)
        self.assertEqual(rc, 0)
        self.assertIn("public readme", out)

    def test_s3buckets_lists_all(self):
        rc, out, _ = self._run("s3buckets", f"http://127.0.0.1:{self.port}",
                               tool=CLOUDPROBE)
        self.assertEqual(rc, 0)
        self.assertIn("alpha", out)
        self.assertIn("beta", out)

    def test_azls_requires_sas_then_lists(self):
        # 无 sig:403;带 --sas:列举成功(重试逻辑)
        rc, out, err = self._run("azls", f"http://127.0.0.1:{self.port}", "c1",
                                 "--sas", "sig=abc&se=2030", tool=CLOUDPROBE)
        self.assertEqual(rc, 0)
        self.assertIn("admin-creds.txt\t42", out)
        self.assertIn("report.txt\t7", out)

    def test_azget_reads_blob(self):
        rc, out, _ = self._run("azget", f"http://127.0.0.1:{self.port}", "c1",
                               "b.txt", "--sas", "sig=abc", tool=CLOUDPROBE)
        self.assertEqual(rc, 0)
        self.assertIn("az-blob-body", out)

    def test_sigv4_header_structure(self):
        spec = importlib.util.spec_from_file_location("cloudprobe", CLOUDPROBE)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        h = mod.sigv4_headers("GET", "http://minio:9000/b/k",
                              {"list-type": "2"}, "AKID", "SECRET")
        auth = h["Authorization"]
        self.assertTrue(auth.startswith("AWS4-HMAC-SHA256 "))
        self.assertIn("Credential=AKID/", auth)
        self.assertIn("SignedHeaders=host;x-amz-content-sha256;x-amz-date", auth)
        self.assertIn("Signature=", auth)
        self.assertIn("x-amz-date", h)


class JwtkitTests(unittest.TestCase):
    def _run(self, *args):
        r = subprocess.run([sys.executable, str(JWTKIT), *args],
                           capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout, r.stderr

    def test_forge_then_decode_roundtrip(self):
        rc, tok, _ = self._run("forge", "--claims", "sub=alice,role=admin,n=42",
                               "--secret", "s3cr3t")
        self.assertEqual(rc, 0)
        self.assertEqual(tok.strip().count("."), 2)
        rc, out, _ = self._run("decode", tok.strip())
        self.assertEqual(rc, 0)
        self.assertIn("alice", out)
        self.assertIn('"admin"', out)
        self.assertIn("HS256", out)

    def test_jwks_then_forge_from_jwks(self):
        with tempfile.TemporaryDirectory() as td:
            jf = Path(td) / "jwks.json"
            rc, out, _ = self._run("jwks", "--secret", "legacy-secret", "--kid", "k9")
            self.assertEqual(rc, 0)
            jf.write_text(out, encoding="utf-8")
            data = json.loads(out)
            self.assertEqual(data["keys"][0]["kty"], "oct")
            rc, tok, _ = self._run("forge", "--claims", "sub=partner,group=ops",
                                   "--jwks-file", str(jf), "--jku",
                                   "/files/shared/jwks.json")
            self.assertEqual(rc, 0)
            rc, out2, _ = self._run("decode", tok.strip())
            self.assertIn("partner", out2)
            self.assertIn("/files/shared/jwks.json", out2)  # jku 进了 header

    def test_crack_finds_weak_secret(self):
        rc, tok, _ = self._run("forge", "--claims", "sub=x", "--secret", "hunter2")
        self.assertEqual(rc, 0)
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("password\nletmein\nhunter2\nadmin123\n")
            wl = f.name
        rc, out, err = self._run("crack", tok.strip(), "--wordlist", wl)
        self.assertEqual(rc, 0)
        self.assertIn("hunter2", out)

    def test_crack_rejects_non_hs256(self):
        # alg 混淆:手造 none-token,crack 应拒绝
        tok = ("eyJhbGciOiAibm9uZSIsICJ0eXAiOiAiSldUIn0"
               ".eyJzdWIiOiAieCJ9.")
        rc, _, err = self._run("crack", tok, "--wordlist", "/dev/null")
        self.assertEqual(rc, 1)


class FuzzSmuggleTests(MockServerMixin, unittest.TestCase):
    def test_encode_paths_and_query_suffix(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("?restype=container&comp=list\n")
            wl = f.name
        rc, out, err = self._run(
            "--base", f"http://127.0.0.1:{self.port}", "--path-file", wl,
            "--encode-paths", "--query-suffix", "sas=q", tool=FUZZ)
        self.assertEqual(rc, 0)
        # path 段被整体编码,哑参数缀尾
        self.assertIn("%3Frestype%3Dcontainer%26comp%3Dlist", out)
        self.assertIn("sas=q", out)


class KitWiringTests(unittest.TestCase):
    def test_commander_kit_includes_cloud_section(self):
        from ctfagent.agents import kali_kit
        txt = kali_kit.commander_kit()
        self.assertIn("# 云与身份平面", txt)
        self.assertIn("cloudprobe.py", txt)
        self.assertIn("jwtkit.py", txt)
        self.assertIn("query-smuggle", txt)

    def test_cloud_knowledge_reachable(self):
        require_deskb()
        """2026-11-17: 静态 skill 层下线后，云平面知识必须仍可达。

        pentest-kit 仍由生成器动态产出（含「云与身份平面」段）；
        desc-intake / lib-gadgets 的云章节迁入 deskb 专题笔记。
        """
        from ctfagent.agents.kali_kit import skill_markdown
        self.assertIn("# 云与身份平面", skill_markdown())
        docs = REPO_ROOT / "tools" / "deskb_data" / "docs"
        names = {p.name for p in docs.glob("*.md")}
        # 迁移后的专题笔记必须存在且带索引
        for topic in ("WAF编码绕过payload", "SSTI指纹与payload矩阵",
                      "无回显RCE外带", "认证网关与运行时"):
            self.assertIn(f"{topic}.md", names)
            self.assertIn(f"{topic}.idx.md", names)
        # 云平面细节可由 deskb 检索到（不逐字断言，避免语料变动即碎）
        import subprocess
        import sys
        r = subprocess.run(
            [sys.executable, str(REPO_ROOT / "tools" / "deskb.py"), "doc", "认证网关与运行时"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(r.returncode, 0)
        self.assertIn("认证网关与运行时", r.stdout)


if __name__ == "__main__":
    unittest.main()
