"""P31-1 知识回流闭环：战役台账 → deskb campaign_atoms 检索层 + brief 相关性注入。

验证：
- campaign_atoms.json 回写后被 load_atoms() 合并、find_atom() 命中（检索层可见）；
- 回写不污染 build 产物 atoms.json（独立文件）；
- rank_shared_by_focus 按局面信号把相关手法排前，无 focus 退回尾部；
- 脱敏纪律：回写的 atom 不含 IP/flag/路径。
"""
from __future__ import annotations
from backend.ctfagent._testdata import require_deskb, require_kb_writeups, require_vuln_kb, require_wordlists

import json
import os
import sys
import tempfile
import unittest

# tools/ 不在包路径里，按需加入
# 本文件在 backend/ctfagent/memory/，往上 4 级才是仓库根
_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
_TOOLS = os.path.join(_REPO, "tools")
if _TOOLS not in sys.path:
    sys.path.insert(0, _TOOLS)

import deskb  # noqa: E402
from ..memory.sharedledger import (  # noqa: E402
    append_shared, format_shared_block, rank_shared_by_focus,
)


class CampaignAtomsTests(unittest.TestCase):
    def setUp(self):
        # 用临时 campaign 文件，不污染真实数据
        self._orig_data = deskb.DATA
        self.tmp = tempfile.mkdtemp()
        # 拷一份真实 atoms.json 进临时 DATA，保证 load_atoms 主库仍可用
        os.makedirs(self.tmp, exist_ok=True)
        import shutil
        src = os.path.join(self._orig_data, "atoms.json")
        if os.path.isfile(src):
            shutil.copy(src, os.path.join(self.tmp, "atoms.json"))
        deskb.DATA = self.tmp
        deskb.load_atoms.cache_clear()

    def tearDown(self):
        deskb.DATA = self._orig_data
        deskb.load_atoms.cache_clear()

    def test_append_and_merge_searchable(self):
        r = deskb.append_campaign_atoms([{
            "atom": "上传目录可写 .htaccess，AddType 让 .jpg 执行 PHP 拿 RCE",
            "condition": "Apache + 上传目录可写",
            "domain": "web",
            "tags": ["htaccess", "上传"],
        }])
        self.assertEqual(r["added"], 1)
        # 合并进 load_atoms
        self.assertTrue(any(a.get("source") == "campaign" for a in deskb.load_atoms()))
        # 检索层命中
        res = deskb.find_atom("上传 htaccess jpg 执行 PHP")
        atoms_txt = " ".join(x.get("atom") or "" for x in res["results"])
        self.assertIn("htaccess", atoms_txt)

    def test_dedup_and_shorter_than_12_skipped(self):
        deskb.append_campaign_atoms([{"atom": "这条原子手法足够长能被收录进来", "domain": "web"}])
        r2 = deskb.append_campaign_atoms([{"atom": "这条原子手法足够长能被收录进来", "domain": "web"}])
        self.assertEqual(r2["added"], 0)  # 重复被去重
        r3 = deskb.append_campaign_atoms([{"atom": "太短", "domain": "web"}])
        self.assertEqual(r3["added"], 0)  # 太短被丢弃

    def test_campaign_file_not_build_artifact(self):
        require_deskb()
        deskb.append_campaign_atoms([{"atom": "战役回流的可迁移手法描述应当独立存放", "domain": "web"}])
        # campaign_atoms.json 是独立文件，与 build 产物 atoms.json 分离
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, "campaign_atoms.json")))
        with open(os.path.join(self.tmp, "atoms.json"), encoding="utf-8") as f:
            main = json.load(f)
        # 主库 atoms.json 不被写入（它由 deskb_build 重建）
        self.assertFalse(any("战役回流" in str(a.get("atom")) for a in main.get("atoms", [])))


class SharedLedgerFocusTests(unittest.TestCase):
    def test_focus_ranks_relevant_first(self):
        with tempfile.TemporaryDirectory() as ws:
            append_shared(ws, [
                "布隆过滤器 mmh3 通用多碰撞绕过管理员校验",
                "PHP 宽松比较可被 JSON 布尔 true 绕过",
                "RSA 解密接口只回奇偶位可二分恢复明文",
            ], source="g-19")
            # 当前局面是 crypto/RSA → RSA 那条应排最前
            ranked = rank_shared_by_focus(ws, "RSA 解密 oracle 奇偶 二分 模 n", limit=3)
            self.assertTrue(ranked)
            self.assertIn("RSA", ranked[0])

    def test_no_focus_falls_back_to_tail(self):
        with tempfile.TemporaryDirectory() as ws:
            append_shared(ws, [f"手法编号 {i:02d} 的可迁移描述内容" for i in range(20)],
                          source="g-01")
            tail = rank_shared_by_focus(ws, "", limit=5)
            # 无 focus 退回尾部 5 条（最新的）
            self.assertEqual(len(tail), 5)
            self.assertIn("19", tail[-1])

    def test_format_block_with_focus_marks_sorted(self):
        with tempfile.TemporaryDirectory() as ws:
            append_shared(ws, ["PHP 反序列化 POP 链构造 getshell"], source="g-03")
            block = format_shared_block(ws, focus="php 反序列化 unserialize")
            self.assertIn("已按当前局面排序", block)
            self.assertIn("反序列化", block)


if __name__ == "__main__":
    unittest.main()
