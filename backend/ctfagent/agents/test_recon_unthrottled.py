"""P32 只读 recon 不占 per_project 写互斥闸。

背景：worker 真并行早已存在（run_turn 用 create_task + asyncio.wait 并发派发，
每角色独立 Pi 子进程）。真正的并行度瓶颈是资源闸与默认并发度：
- pi_per_project=4 → 从者占 1 槽，写互斥工人最多 3 个；
- recon（只读、无副作用，P26 实测 tactic 占比最高）此前与 web-exploit 共用同一道闸，
  开局只读侦察被写槽挤占。

本模块验证：recon 不占 per_project 写闸（仍占全局闸），开关关闭时回到旧行为。
"""
from __future__ import annotations

import unittest
from unittest import mock

from ..agents import pi_runtime as pr


class ReconUnthrottledTests(unittest.TestCase):
    def test_recon_not_counted_toward_per_project(self):
        with mock.patch.object(pr, "recon_unthrottled", return_value=True):
            self.assertFalse(pr._counts_toward_per_project("recon"))
            # 写互斥角色仍占槽
            self.assertTrue(pr._counts_toward_per_project("web-exploit"))
            self.assertTrue(pr._counts_toward_per_project("rce-hunt"))

    def test_switch_off_restores_old_behavior(self):
        with mock.patch.object(pr, "recon_unthrottled", return_value=False):
            self.assertTrue(pr._counts_toward_per_project("recon"))

    def test_cap_hunt_workers_recon_free(self):
        # per_project=4 → 写互斥名额 3；recon 不占，全部放行
        roles = ["web-exploit", "recon", "rce-hunt", "flag-hunt", "recon"]
        with mock.patch.object(pr, "recon_unthrottled", return_value=True):
            got = pr.cap_hunt_workers(roles, per_project=4)
        # 3 个写互斥（web-exploit/rce-hunt/flag-hunt）+ 1 个 recon（不占槽）
        self.assertIn("recon", got)
        self.assertIn("web-exploit", got)
        self.assertEqual(len([r for r in got if r == "recon"]), 1)  # 去重
        self.assertEqual(len(got), 4)

    def test_cap_hunt_workers_switch_off_caps_recon(self):
        # 开关关闭：recon 也占名额，per_project=3 → 名额 2，只放前 2 个
        roles = ["recon", "web-exploit", "rce-hunt"]
        with mock.patch.object(pr, "recon_unthrottled", return_value=False):
            got = pr.cap_hunt_workers(roles, per_project=3)
        self.assertEqual(len(got), 2)

    def test_review_and_oneshot_never_counted(self):
        self.assertFalse(pr._counts_toward_per_project("finding-review"))
        self.assertFalse(pr._counts_toward_per_project("finding-review:abc:secondary"))
        self.assertFalse(pr._counts_toward_per_project("supervisor"))
        self.assertFalse(pr._counts_toward_per_project("evolve"))


if __name__ == "__main__":
    unittest.main()
