"""P33 失败信号结构化：classify_failure 与 CmdResult.partial_output。

验证 agent 拿到的失败语义是「为什么失败」（infra/filtered/auth/exploit），
而不是一句裸的 timeout/exit_code —— 消除 P14 里 373×502 烧在同一上游的盲区。
"""
from __future__ import annotations

import unittest

from ..exec.runner import CmdResult, classify_failure


class ClassifyFailureTests(unittest.TestCase):
    def test_infra_502(self):
        self.assertEqual(
            classify_failure(0, "HTTP/1.1 502 Bad Gateway\r\n\r\n", ""),
            "infra",
        )

    def test_infra_timeout_text(self):
        self.assertEqual(classify_failure(-1, "", "timeout after 120s", timeout=True), "infra")

    def test_infra_conn_refused(self):
        self.assertEqual(classify_failure(1, "", "curl: (7) connection refused"), "infra")

    def test_filtered_waf(self):
        self.assertEqual(
            classify_failure(1, "HTTP/1.1 403 Forbidden\nrequest blocked by WAF", ""),
            "filtered",
        )

    def test_auth_401(self):
        self.assertEqual(classify_failure(1, "HTTP/1.1 401 Unauthorized", ""), "auth")

    def test_auth_bare_403_login(self):
        # 裸 403（无 WAF 特征）按 auth 处理：大概率是权限/路径门
        self.assertEqual(classify_failure(1, "HTTP/1.1 403 Forbidden\n<html>login</html>", ""), "auth")

    def test_exploit_real_fail(self):
        # 打到目标、有响应正文、非零退出，但无 infra/filtered/auth 特征
        self.assertEqual(
            classify_failure(1, "uid=33(www-data) but: Permission denied writing /flag", ""),
            "exploit",
        )

    def test_ok(self):
        self.assertEqual(classify_failure(0, "flag{abc}", ""), "ok")

    def test_blocked_is_guard(self):
        self.assertEqual(classify_failure(-1, "", "", blocked=True), "guard")


class CmdResultFieldsTests(unittest.TestCase):
    def test_new_fields_default(self):
        r = CmdResult(exit_code=0, stdout="x", stderr="")
        self.assertEqual(r.failure_class, "")
        self.assertEqual(r.partial_output, "")

    def test_partial_output_carried(self):
        r = CmdResult(exit_code=-1, stdout="", stderr="timeout after 5s",
                      failure_class="infra", partial_output="partial banner SSH-2.0")
        self.assertEqual(r.failure_class, "infra")
        self.assertIn("SSH-2.0", r.partial_output)


if __name__ == "__main__":
    unittest.main()
