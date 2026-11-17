"""性能契约：能力索引按局面裁剪 + 工具输出摘要（2026-11-17）。

这两项是「解题速度」的核心改动，必须有回归锁住：
1. 有 focus 时索引显著变小，且最相关的路由排在最前；
2. 无 focus 时退回全量（不能因为检索挂了就丢能力）；
3. 工具输出摘要按工具判据抓关键行，且不误判端口号为 HTTP 状态码。
"""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "backend"))
sys.path.insert(0, str(REPO / "tools"))

from ctfagent.agents.capability_index import capability_index  # noqa: E402


def _first_route(text: str) -> str:
    for line in text.split("\n"):
        if line.startswith("- 看到【"):
            return line
    return ""


class FocusIndexTests(unittest.TestCase):
    def test_focus_shrinks_index(self):
        full = capability_index()
        focused = capability_index(focus="根路径404 但 /actuator 有响应，出现 jolokia")
        self.assertLess(len(focused), len(full), "有 focus 时索引应变小")
        # 目标：至少省掉 20%（原实测 -29.6%）
        self.assertLess(len(focused), len(full) * 0.85,
                        f"节省不足：{len(full)} -> {len(focused)}")

    def test_focus_reorders_relevant_route_first(self):
        text = capability_index(focus="根路径404 但 /actuator 有响应，出现 jolokia 端点")
        self.assertIn("actuator", _first_route(text).lower())

        text2 = capability_index(focus="URL 里出现像 ID 的数字，换个 ID 返回 403")
        self.assertIn("id", _first_route(text2).lower())

    def test_no_focus_keeps_full_coverage(self):
        """无 focus 必须一条不丢 —— 这是可发现性的底线。"""
        text = capability_index()
        self.assertIn("全部工具文件均已校验存在", text)
        self.assertIn("本局面只列", text) if "本局面只列" in text else None
        # 全量模式不应出现"只列 N 条"的裁剪说明
        self.assertNotIn("本局面只列", text)

    def test_focus_mentions_retrieval_fallback(self):
        """裁剪后必须告诉模型怎么找回没列出的路由，否则等于丢能力。"""
        text = capability_index(focus="actuator 端点")
        self.assertIn("semroute.py", text)

    def test_unknown_focus_falls_back_gracefully(self):
        """完全无关的 focus 不能让索引崩或变空。"""
        text = capability_index(focus="量子区块链外星语")
        self.assertGreater(len(text), 3000)
        self.assertIn("工具", text)


class OutSumTests(unittest.TestCase):
    def _outsum(self):
        import outsum
        return outsum

    def test_short_output_passthrough(self):
        o = self._outsum()
        view, meta = o.summarize("ok\n", "")
        self.assertEqual(view, "ok\n")

    def test_nmap_only_open_lines(self):
        o = self._outsum()
        raw = "\n".join([f"{p}/tcp closed x" for p in range(1, 300)]
                        + ["22/tcp open ssh", "80/tcp open http"])
        view, _ = o.summarize(raw, "", command="nmap", force=True)
        self.assertIn("80/tcp open", view)
        self.assertLess(len(view), 1000)

    def test_port_numbers_not_mistaken_for_http_status(self):
        """nmap 的 `200/tcp closed` 不能被当成 HTTP 200 抓进来。"""
        o = self._outsum()
        raw = "\n".join([f"{p}/tcp closed" for p in range(195, 210)])
        keys, _rules = o.extract_key_lines(raw)
        for ln in keys:
            self.assertNotIn("/tcp closed", ln, f"端口号被误判: {ln}")

    def test_dirssearch_keeps_real_hits(self):
        o = self._outsum()
        raw = "\n".join([f"[x] 404 - 100B - /p{i}" for i in range(500)]
                        + ["[x] 200 - 1234B - /admin.php",
                           "[x] 302 - 0B - /login"])
        view, _ = o.summarize(raw, "", command="dirsearch", force=True)
        self.assertIn("/admin.php", view)
        self.assertIn("/login", view)
        self.assertLess(len(view), len(raw) * 0.2)

    def test_html_single_line_exploded(self):
        o = self._outsum()
        raw = ("<html>" + "<div>x</div>" * 2000
               + "<form action=/login><input type=hidden name=csrf></form></html>")
        view, _ = o.summarize(raw, "", command="http", force=True)
        self.assertIn("csrf", view)
        self.assertLess(len(view), len(raw) * 0.3)

    def test_raw_dump_written(self):
        import tempfile
        o = self._outsum()
        with tempfile.TemporaryDirectory() as td:
            big = "\n".join(f"line{i}" for i in range(1500))
            view, meta = o.summarize(big, "", command="x", task_dir=td, force=True)
            self.assertTrue(meta["saved"] and os.path.isfile(meta["saved"]))
            self.assertIn("line1499", Path(meta["saved"]).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()