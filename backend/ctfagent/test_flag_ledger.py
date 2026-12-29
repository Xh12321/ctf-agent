"""提交账本 + `+0` 语义 + 认证入口注入族的纪律（2026-12-24）。

## 从哪来

`COURSECRACK-COM2-001-LOG-ANALYSIS-2026-12-24.md` 复盘了 43 份平台会话，三个最贵的失真都
跟"说不清状态"有关：

1. 简报只有「已拿 6/9」一个数字 → 全部 thinking 里 **90 处**在对账"哪几面真被接受了"；
2. 「已接受(+0)」被写成"说明本机已采完" → COS 桶里判掉一个诱饵值就把整面降权，
   而满分日志的第 6 面旗正出在这一面；
3. 「不要回头只打登录表单注入」这条绝对禁令 → 满分日志的第 7、8 面旗（DB 口令 + 迁移密钥）
   恰恰都来自登录查询的注入。

对应三处改动：
- `flag_ledger.py`：每次平台判定后记 `{值哈希, 面, 回执, 得分, 实例epoch}`，简报读账本；
- `prompts.py`：`+0` 只说明"值不新"，面的关闭条件是"枚举到空"；
- `prompts.py`：认证入口注入族改成"无新证据才限流 1 次/轮"，不再整族封死。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import flag_ledger as L  # noqa: E402
import backend.ctfagent.projects as P  # noqa: E402
from backend.ctfagent.agents.prompts import build_brief  # noqa: E402


class _FakeProj:
    def __init__(self, cfg=None, *, boom=False):
        self.cfg = dict(cfg or {"benchmark": {"unique_code": "com-2-001"}})
        self.boom = boom

    async def get(self, pid):
        if self.boom:
            raise RuntimeError("db down")
        return {"id": pid, "config": dict(self.cfg)}

    async def update(self, pid, cfg):
        if self.boom:
            raise RuntimeError("db down")
        self.cfg = dict(cfg)


def _wire(monkeypatch, cfg=None, *, boom=False):
    fake = _FakeProj(cfg, boom=boom)
    monkeypatch.setattr(P, "get_project", fake.get)
    monkeypatch.setattr(P, "update_config", fake.update)
    return fake


# ---------------------------------------------------------------- 1) 值哈希 / 面名

def test_value_hash_is_short_and_stable():
    a = L.value_hash("flag{abc}")
    assert a == L.value_hash("  flag{abc}  ") and len(a) == 10
    assert a != L.value_hash("flag{abd}")


def test_surface_prefers_node_then_host_then_evidence():
    assert L.surface_of("vuln:sts-policy", "10.0.0.5", "读桶") == "vuln"
    assert L.surface_of("", "10.0.0.5:80", "读桶") == "10.0.0.5"
    assert L.surface_of("", "", "bucket/list 返回 export-verify-key") == "bucket/list"
    assert L.surface_of("", "", "") == ""


def test_surface_is_capped():
    assert len(L.surface_of("x" * 100)) == L.SURFACE_MAX


# ---------------------------------------------------------------- 2) 记录与汇总

def test_record_and_summary_counts(monkeypatch):
    _wire(monkeypatch)
    asyncio.run(L.record("p1", value="flag{a}", verdict="accepted", surface="sts-bucket", awarded=100))
    asyncio.run(L.record("p1", value="flag{b}", verdict="accepted", surface="xxe-file", awarded=100))
    asyncio.run(L.record("p1", value="flag{c}", verdict="duplicate", surface="bucket-backup"))
    asyncio.run(L.record("p1", value="flag{d}", verdict="rejected", surface="bucket-backup"))
    s = L.summary({"config": (asyncio.run(P.get_project("p1")))["config"]})
    assert (s["accepted"], s["duplicate"], s["rejected"]) == (2, 1, 1)
    assert s["surfaces"] == ["sts-bucket", "xxe-file"]
    # +0 的面必须单列：它就是"别把这一面关掉"的那份名单
    assert s["zeroed"] == ["bucket-backup"] and s["wrong"] == ["bucket-backup"]


def test_ledger_is_capped(monkeypatch):
    fake = _wire(monkeypatch)
    for i in range(L.MAX_ENTRIES + 30):
        asyncio.run(L.record("p1", value=f"flag{{v{i}}}", verdict="rejected"))
    assert len(fake.cfg[L.LEDGER_KEY]) == L.MAX_ENTRIES


def test_unknown_verdict_falls_back_to_error(monkeypatch):
    _wire(monkeypatch)
    asyncio.run(L.record("p1", value="flag{x}", verdict="???", surface="s"))
    assert L.summary({"flag_ledger": [{"v": "error", "surface": "s"}]})["error"] == 1


def test_record_never_raises_when_store_is_down(monkeypatch):
    _wire(monkeypatch, boom=True)
    asyncio.run(L.record("p1", value="flag{a}", verdict="accepted"))   # 不抛就是通过
    assert L.summary({"config": {"flag_ledger": []}})["total"] == 0


def test_empty_value_is_ignored(monkeypatch):
    fake = _wire(monkeypatch)
    asyncio.run(L.record("p1", value="   ", verdict="accepted"))
    assert L.LEDGER_KEY not in fake.cfg


# ---------------------------------------------------------------- 3) 换箱旧值

def test_stale_epoch_values_do_not_count_as_progress(monkeypatch):
    cfg = {"instance_epoch": 2,
           "flag_ledger": [{"v": "accepted", "surface": "sts-bucket", "epoch": 1},
                           {"v": "accepted", "surface": "xxe-file", "epoch": 2}]}
    s = L.summary({"config": cfg})
    assert s["accepted"] == 1 and s["stale"] == 1
    assert "旧实例值 1 条" in L.summary_line({"config": cfg})


# ---------------------------------------------------------------- 4) 简报口径

def test_summary_line_is_empty_without_ledger():
    assert L.summary_line({"config": {"description": "题"}}) == ""


def test_summary_line_says_plus_zero_is_not_done():
    line = L.summary_line({"config": {"flag_ledger": [
        {"v": "accepted", "surface": "forgot-code"},
        {"v": "duplicate", "surface": "bucket-backup"}]}})
    assert "已接受 1" in line and "bucket-backup" in line
    assert "不代表这些面采完" in line, "「+0 不代表面采完」这句没了，模型又会把面关掉"


def test_brief_carries_ledger_line():
    brief = build_brief({"config": {"objective": "flag", "description": "课程系统", "flag_count": 9,
                                    "flag_ledger": [{"v": "accepted", "surface": "sts-bucket"}]}})
    assert "账本：" in brief and "sts-bucket" in brief


def test_brief_from_ledger_alone_is_not_empty():
    brief = build_brief({"config": {"objective": "flag",
                                    "flag_ledger": [{"v": "duplicate", "surface": "bucket"}]}})
    assert brief.strip(), "只有账本时简报不能是空的，否则模型拿不到回执"


def test_redteam_objective_gets_no_ledger_line():
    brief = build_brief({"config": {"objective": "src", "description": "SRC 目标",
                                    "flag_ledger": [{"v": "accepted", "surface": "x"}]}})
    assert "账本：" not in brief


# ---------------------------------------------------------------- 5) 两条纪律的措辞

def _prompts_src() -> str:
    return (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")


def test_plus_zero_no_longer_means_surface_is_done():
    src = _prompts_src()
    assert "说明本机已采完" not in src, "旧口径回来了：+0 → 本机已采完 → 整面被关掉"
    assert "只说明**这个值不新**" in src


def test_login_injection_family_is_rate_limited_not_banned():
    src = _prompts_src()
    assert "不要回头只打登录表单注入或 HTML 反射" not in src, "绝对禁令会让登录注入这个出口被整族封死"
    assert "同一族一轮最多 1 次" in src
    # lead 与 worker 两份提示都要改，不能只改一份
    assert src.count("登录/找回/注册这三个认证入口") == 2


# ---------------------------------------------------------------- 6) 值边界（对照参照解）

def test_reference_flag_shapes_are_clean():
    """参照解里真正被判对的那些值，形状都该是"干净"的。"""
    for good in ("flag{e03aabaf-2323-4dbc-a72b-8c9d2f1e0a11}", "flag{95149118}", "flag{853c2c26}"):
        assert L.looks_like_extraction_artifact(good) == "", good


def test_key_name_taken_whole_is_flagged():
    """flag4 是 `backup/cred-backup-flag{...}.zip` 这个**键名里**的旗；整键搬过去必判错。"""
    why = L.looks_like_extraction_artifact("backup/cred-backup-flag{e03aabaf}.zip")
    assert "路径分隔符" in why or "文件名" in why


def test_csv_line_prefixed_value_is_flagged():
    """flag6 是 `# export-verify-key=flag{...}` 这一段；带上前缀/等号必判错。"""
    why = L.looks_like_extraction_artifact("export-verify-key=flag{48639ed6}")
    assert "=" in why or "空格" in why


def test_whole_line_is_flagged():
    why = L.looks_like_extraction_artifact("# export-verify-key=flag{48639ed6} 尾注")
    assert why


def test_overlong_value_is_flagged():
    assert "过长" in L.looks_like_extraction_artifact("flag{" + "a" * 120 + "}")


def test_rejection_receipt_carries_boundary_audit():
    """判错回执必须提示"只交 flag{...} 这一段"，否则模型会一直重交同一个错值。"""
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "【值边界自检】" in src
    assert "只交 `flag{...}` 这一段" in src


def test_ledger_digest_rejection_is_value_level_only(tmp_path):
    """台账摘要不能把 [REJECTED] 说成整面判死 —— 实测就是这样冻掉两面旗的。"""
    from backend.ctfagent.agents.findings_ledger import append_finding
    from backend.ctfagent.agents.prompts import findings_digest

    ws = str(tmp_path)
    append_finding(ws, kind="REJECTED", fact="backup CSV 的 export-verify-key 是诱饵",
                   evidence="平台判错 1 次")
    digest = findings_digest(ws)
    assert "本轮不得再验证" in digest
    assert "只否证" in digest and "不否证整面" in digest
    assert "先审值边界" in digest
