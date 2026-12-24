"""P29 skill 引用断链的回归测试（2026-11-19）。

## 问题（v1 试题集实战暴露）

系统提示与 `pentest-kit` 的 SKILL.md 里引用了**已被删除的静态 skill**：

- `skill waf-bypass-methodology`（×3）
- `skill recon-fanout` / `skill recon-spiral`（×2）

这些在 P14「架构收敛：下线静态 skill 层，知识迁 deskb、纪律内联提示词」
（commit c4d8917）时被删除，`project_skills.py` 的文档明确写着已下线 ——
**但引用没跟着清**。

实测后果：本场 63 题里 **28 条 thought 在 `find /` 全盘搜 skill 路径**
（涉及 b-01/a-05/a-15/a-17/a-18/a-06 六题），b-01 浪费 12 条。
模型以为要去磁盘找一个不存在的目录，而实际上：
- `pentest-kit` 是**动态生成**的（`.agents/skills/pentest-kit/SKILL.md`，
  由 `project_skills.install_into_workspace` 落盘，pi 用 `--skill` 加载）；
- 其它静态 skill **根本不存在**，内容已迁进 deskb 专题笔记。

## 本文件锁死的行为

1. **禁止引用已删除的 skill 名**（waf-bypass-methodology / recon-fanout /
   recon-spiral / desc-intake / ctf-playbook / lib-gadgets / src-hunt-playbook）；
2. 提示语必须告知「pentest-kit 已随本回合加载，不要去找文件」；
3. **实际加载的 skill 必须真实存在**（`skill_names()` 里每个名字都要有落盘的
   SKILL.md，防再次指向不存在的东西）；
4. 提到 WAF 绕过时必须指向真实存在的 deskb 笔记（而不是已删的 skill）；
5. 全套提示词里出现的 `skill xxx` 引用，**每一个都必须是真的**。
"""
from __future__ import annotations
from backend.ctfagent._testdata import require_deskb, require_kb_writeups, require_vuln_kb, require_wordlists

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import kali_kit  # noqa: E402
from backend.ctfagent.agents.project_skills import (  # noqa: E402
    KIT_SKILL,
    install_into_workspace,
    skill_names,
)

# P14 下线清单（project_skills.py 文档里明确写了已删除）
DELETED_SKILLS = (
    "desc-intake",
    "ctf-playbook",
    "recon-fanout",
    "lib-gadgets",
    "recon-spiral",
    "src-hunt-playbook",
    "waf-bypass-methodology",
)


# --------------------------------------------------------------------------
# 1. 禁止引用已删除的 skill
# --------------------------------------------------------------------------

def test_kali_kit_has_no_deleted_skill_reference():
    """SKILL.md 正文（KIT_RULES/KIT_SKILL_HINT 等）不得引用已删除的 skill。"""
    # 只看真正会进模型上下文的字符串，不看注释
    text = "\n".join([
        kali_kit.KIT_RULES,
        kali_kit.KIT_SKILL_HINT,
        kali_kit.commander_kit(str(REPO), objective="flag"),
    ])
    for name in DELETED_SKILLS:
        for pat in (f"skill `{name}`", f"skill {name}", f"`{name}`"):
            assert pat not in text, f"仍引用已删除的 skill: {pat}"


def test_prompts_have_no_deleted_skill_reference():
    """系统提示模板也不得引用已删除的 skill。"""
    src = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    # 去掉注释行再检查（注释里提到历史是允许的）
    body = "\n".join(
        ln for ln in src.splitlines() if not ln.lstrip().startswith("#")
    )
    for name in DELETED_SKILLS:
        # 允许出现在注释/文档字符串里的历史说明，禁止出现在 skill 调用语法里
        assert f"skill `{name}`" not in body, f"prompts.py 仍引用已删除的 skill: {name}"


# --------------------------------------------------------------------------
# 2. 必须告知「已加载，不要去找文件」
# --------------------------------------------------------------------------

def test_hint_says_already_loaded():
    """本场 28 条 thought 去 find / 找 skill —— 必须明确告知已加载。"""
    hint = kali_kit.KIT_SKILL_HINT
    assert "已随本回合自动加载" in hint or "自动加载" in hint
    assert "不要去找文件" in hint or "不要 find" in hint


def test_hint_points_to_real_deskb_docs():
    """WAF 绕过必须指向真实存在的 deskb 笔记。"""
    require_deskb()
    hint = kali_kit.KIT_SKILL_HINT
    assert "deskb.py doc" in hint
    assert "WAF编码绕过payload" in hint
    # 确认真实存在
    wp = REPO / "tools" / "deskb_data" / "docs"
    names = " ".join(p.name for p in wp.iterdir()) if wp.is_dir() else ""
    assert "WAF" in names, f"deskb docs 目录异常: {names[:120]}"


# --------------------------------------------------------------------------
# 3. 实际加载的 skill 必须真实存在
# --------------------------------------------------------------------------

def test_skill_names_are_materialized(tmp_path):
    """`skill_names()` 返回的每个名字，都要能真的落盘出 SKILL.md。

    防再次出现「提示词说调 skill X，但磁盘上没有 X」。
    """
    ws = tmp_path / "ws"
    ws.mkdir()
    for objective in ("flag", "getshell", "agent", "src"):
        names = skill_names(objective=objective)
        assert names, f"objective={objective} 没有任何 skill"
        got = install_into_workspace(str(ws), objective=objective)
        for n in got:
            p = ws / ".agents" / "skills" / n / "SKILL.md"
            assert p.is_file(), f"skill {n} 未落盘（objective={objective}）"
            assert p.stat().st_size > 200, f"skill {n} 内容过短"


def test_only_kit_skill_is_expected():
    """当前设计只保留动态生成的 pentest-kit（静态层已下线）。"""
    for objective in ("flag", "getshell"):
        assert skill_names(objective=objective) == [KIT_SKILL]


# --------------------------------------------------------------------------
# 4. 全文扫描：提示词里每个 `skill \`xxx\`` 都必须真实
# --------------------------------------------------------------------------

def test_every_skill_reference_in_prompts_resolves(tmp_path):
    """扫描提示词模板里所有 `skill \\`name\\`` 引用，逐个验证真实存在。

    这是本测试最有价值的一条：它会在**未来新增引用**时自动兜底，
    而不只是修当前这几处。
    """
    src = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    refs = set(re.findall(r"skill `([a-z0-9][a-z0-9-]*)`", src))
    # {kit_skill} 是模板变量，渲染成 KIT_SKILL
    refs.discard("kit_skill")
    live = set()
    ws = tmp_path / "ws"
    ws.mkdir()
    for objective in ("flag", "getshell", "agent", "src"):
        live |= set(install_into_workspace(str(ws), objective=objective))
    for name in sorted(refs):
        assert name in live, (
            f"提示词引用了不存在的 skill `{name}`；"
            f"当前真实可用的只有 {sorted(live)}"
        )


def test_no_unrendered_path_placeholder():
    """SKILL.md 与提示语里不得残留 `<REPO>` / `{repo}` 占位符。

    本场实测 28 条 thought 去 find / 搜 skill，部分是被未渲染的占位符带偏
    （模型不知道该往哪找，就去全盘搜）。
    """
    text = kali_kit.commander_kit(str(REPO), objective="flag")
    text += "\n" + kali_kit.kit_skill_hint(str(REPO))
    for bad in ("<REPO>", "{repo}", "{repo_root}"):
        assert bad not in text, f"残留未渲染占位符: {bad}"


def test_kit_skill_name_matches_project_skills():
    """prompts.KIT_SKILL_NAME 必须与 project_skills.KIT_SKILL 一致（防改名漂移）。"""
    from backend.ctfagent.agents.prompts import KIT_SKILL_NAME
    assert KIT_SKILL_NAME == KIT_SKILL
