"""本仓库猎面专用 skill —— 只保留**动态生成**的工具箱清单（pentest-kit）。

## 为什么只剩一个（2026-11-17 架构收敛）

上游 2.0 删掉 skills/ 间接层，纪律进系统提示；本仓库的 skills/ 里装的是
**知识资产**（pydash 路径语义、SSTI 矩阵、WAF payload 矩阵…），prompts.py
零覆盖，直接删会造成能力空洞。所以分流处理：

- **纪律条文** → 内联进 `prompts.py` 系统提示（改一行立刻生效，不再依赖
  模型是否真去 `read` 那个 SKILL.md）；
- **知识资产** → 迁入 `tools/deskb_data/docs/`（`tools/migrate_skill_refs.py`
  一次性搬迁），走 `deskb.py doc <主题> [节]` 检索，与 1049 篇 WP、67 张卡
  同一入口，比 skill 目录更易发现；
- **工具绝对路径清单** → 仍由 `kali_kit.commander_kit()` **动态生成**
  pentest-kit。它必须动态生成：仓库根随部署位置变，硬编码绝对路径会漂移。

静态 SKILL.md（desc-intake / ctf-playbook / recon-fanout / lib-gadgets /
recon-spiral / src-hunt-playbook / waf-bypass-methodology）已删除，其内容
分别落在提示词与 deskb 专题笔记里。

落地路径：`backend/data/workspaces/<pid>/.agents/skills/pentest-kit/`，
猎面 Pi 用 `--no-skills` + `--skill` 精确加载。不写 `~/.pi`。
"""
from __future__ import annotations

import shutil
from pathlib import Path

from ..objective import objective_allows_flag, objective_is_src

# 唯一保留的技能名：由 kali_kit 现场生成，不含静态 SKILL.md。
KIT_SKILL = "pentest-kit"


def skill_names(*, objective: str | None = None) -> list[str]:
    """返回要注入 Pi 的技能名。

    只返回动态生成的 pentest-kit —— 静态 skill 层已下线（内容进了系统提示
    与 deskb）。保留 objective 形参是为了不改调用方签名。
    """
    _ = objective_allows_flag, objective_is_src, objective  # 语义已并入提示词
    return [KIT_SKILL]


def _materialize_kali_kit(dst_root: Path) -> None:
    """用当前仓库根生成 pentest-kit，保证 JSFinder / bypass-403 绝对路径正确。"""
    from .kali_kit import skill_markdown
    dest = dst_root / KIT_SKILL
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "SKILL.md").write_text(skill_markdown(), encoding="utf-8")


def skill_abs_paths(workspace: str | Path, names: list[str] | None = None) -> list[str]:
    """工作区里已落地的 skill 目录绝对路径，供 Pi `--skill` 精确加载。"""
    root = Path(workspace) / ".agents" / "skills"
    out: list[str] = []
    for name in names or []:
        n = str(name or "").strip()
        if not n:
            continue
        p = (root / n).resolve()
        if p.is_dir() and (p / "SKILL.md").is_file():
            out.append(str(p))
    return out


def install_into_workspace(workspace: str | Path, *, objective: str | None = None) -> list[str]:
    """把本赛道 skill 落到猎面工作区，返回名称。

    只落 pentest-kit（现场生成）；旧版遗留的静态 skill 目录会被清掉。
    """
    names = skill_names(objective=objective)
    dst_root = Path(workspace) / ".agents" / "skills"
    try:
        dst_root.mkdir(parents=True, exist_ok=True)
        wanted = set(names)
        for extra in list(dst_root.iterdir()):
            if extra.is_dir() and extra.name not in wanted:
                shutil.rmtree(extra, ignore_errors=True)
        if KIT_SKILL in wanted:
            _materialize_kali_kit(dst_root)
    except OSError:
        pass
    return names