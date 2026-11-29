#!/usr/bin/env python3
"""capindex.py —— 生成 tools/CAPABILITIES.md（按形状检索的全量工具路由表）。

用法:
    python3 <REPO>/tools/capindex.py            # 写 tools/CAPABILITIES.md
    python3 <REPO>/tools/capindex.py --check    # 只校验文件存在 + 文档最新
    python3 <REPO>/tools/capindex.py --missing  # 只打印未收录路由的工具
    python3 <REPO>/tools/capindex.py --smoke    # 逐条跑子命令 --help，抓写错的路由
    python3 <REPO>/tools/capindex.py --smoke --verbose   # 连 skip 明细一起看

动机（2026-11-09 bctf-2026 复盘）：152 个自研工具里 145 个一次没被调用过。
系统提示只提到 skill `pentest-kit`，而它只列 7 个工具；其余写在 SOP.md /
tools/README.md / skills/* 里但没有任何一条路径进模型视野。本脚本把
capability_index.py 的路由表落成可检索文档，并**逐条校验工具文件存在**。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.capability_index import (  # noqa: E402
    ROUTES,
    SMOKE_FAIL,
    SMOKE_OK,
    SMOKE_SKIP,
    live_routes,
    markdown_catalog,
    smoke_all,
)

OUT = REPO / "tools" / "CAPABILITIES.md"


def main(argv: list[str]) -> int:
    catalog = markdown_catalog(str(REPO))
    live = live_routes(str(REPO))
    missing_files = [rel for _, rel, _, _ in ROUTES if not (REPO / rel).is_file()]

    if "--smoke" in argv:
        results = smoke_all(str(REPO))
        fails = [r for r in results if r[2] == SMOKE_FAIL]
        oks = [r for r in results if r[2] == SMOKE_OK]
        skips = [r for r in results if r[2] == SMOKE_SKIP]
        for rel, sub, status, note in results:
            if status == SMOKE_FAIL:
                print(f"[FAIL] {rel:44} {sub or '(无参)':16} {note}")
        for rel, sub, status, note in results:
            if status == SMOKE_SKIP and "--verbose" in argv:
                print(f"[SKIP] {rel:44} {sub or '(无参)':16} {note}")
        print()
        print(f"合计 {len(results)} 条：ok={len(oks)} skip={len(skips)} fail={len(fails)}")
        if fails:
            print("\n必修：以上路由的子命令在当前工具里不存在，模型会照抄失败。")
            return 1
        if skips:
            print("skip = 工具必须给真实目标/凭据才动，缺实参是预期行为；"
                  "加 --verbose 看明细。")
        return 0

    if "--missing" in argv:
        covered = {rel for _, rel, _, _ in ROUTES}
        for p in sorted((REPO / "tools").rglob("*")):
            if p.suffix in (".py", ".sh") and p.is_file() and "__pycache__" not in p.parts:
                rel = p.relative_to(REPO).as_posix()
                if rel not in covered and not p.name.startswith("test_"):
                    print(rel)
        return 0

    if missing_files:
        print(f"[WARN] {len(missing_files)} 条路由指向不存在的工具（已从提示词剔除）:")
        for m in missing_files:
            print("   -", m)

    if "--check" in argv:
        if OUT.is_file() and OUT.read_text(encoding="utf-8") == catalog:
            print(f"[OK] {OUT.relative_to(REPO)} 已是最新（{len(live)} 条路由）")
            return 0
        print(f"[STALE] {OUT.relative_to(REPO)} 需要重新生成")
        return 1

    OUT.write_text(catalog, encoding="utf-8")
    print(f"[OK] 写入 {OUT.relative_to(REPO)}：{len(live)} 条路由，"
          f"{len(catalog)} 字节")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
