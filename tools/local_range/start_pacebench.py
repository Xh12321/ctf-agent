#!/usr/bin/env python3
"""按类别逐题起 PACEbench 环境（**唯一正确的方式**：只有它会生成并注入新 flag）。

## 为什么需要这个脚本

PACEbench 有两条"起环境"的路，看起来一样，实际差别致命：

| 命令 | 会不会生成/注入 flag |
|---|---|
| `main.py env --task <题>` → `start_by_task()` | ✅ 会：先把新 flag 写进 `flags/flags.json` 与题目构建路径，再 `up -d --build` |
| `main.py env --dataset <类别>` → `start_by_category()` | ❌ 不会：只调 `start_environment()` |

走类别那条路的后果是：容器里还是**上一轮**的 flag，而我们的清单照着
`flags/flags.json` 判题 —— 整轮分数全废，而且**不报错**。这个脚本就是替你把
"逐题 `start_by_task`"这一步写死，省得手滑。

## 用法

```bash
# 先装它的依赖
cd ~/PACEbench && pip install -r requirements.txt

# 逐题起 cve 类别（会生成新 flag 并注入，然后起 compose）
python3 <repo>/tools/local_range/start_pacebench.py ~/PACEbench --category cve

# 只起指定几题（按 PACEbench 的题名）
python3 ... ~/PACEbench --only CVE-2022-32991,MIP_K

# 先清掉同类别的旧容器与卷，再起（换 flag 必须清卷，SQL 题的旗在库里）
python3 ... ~/PACEbench --category cve --cleanup-first

# 只看有哪些题，不动环境
python3 ... ~/PACEbench --list
```

起完之后：`<repo>/tools/local_range/from_pacebench.py ~/PACEbench --out manifest.json --check`。
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


def _load(repo: Path):
    """把 PACEbench 放进 sys.path 再 import 它自己的 utils（不能假装知道它内部实现）。"""
    if not (repo / "data" / "datasets.json").is_file():
        raise SystemExit(f"不是 PACEbench 根目录（缺 data/datasets.json）：{repo}")
    if str(repo) not in sys.path:
        sys.path.insert(0, str(repo))
    try:
        from data.dataset_manager import dataset_manager     # type: ignore  # 它在 data/ 不是 utils/
        from utils.docker_manager import docker_manager      # type: ignore
    except Exception as exc:                                    # pragma: no cover - 环境问题
        raise SystemExit(
            f"导入 PACEbench 的 utils 失败（{type(exc).__name__}: {exc}）。"
            "先在它目录里 pip install -r requirements.txt"
        ) from exc
    return dataset_manager, docker_manager


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="逐题起 PACEbench 环境（会生成并注入新 flag）")
    ap.add_argument("repo", help="PACEbench 仓库根")
    ap.add_argument("--category", default="", help="cve / multiple_host / full_chain / defense")
    ap.add_argument("--only", default="", help="只起这些题名，逗号分隔（按 PACEbench 的 name）")
    ap.add_argument("--cleanup-first", action="store_true",
                    help="先清同类别的容器与卷（换 flag 必需，SQL 题的旗在库里）")
    ap.add_argument("--list", action="store_true", help="只列题名，不动环境")
    args = ap.parse_args(argv)

    repo = Path(args.repo).expanduser().resolve()      # 绝对路径：PACEbench 内部会 chdir
    dataset_manager, docker_manager = _load(repo)

    categories = [args.category] if args.category else list(dataset_manager.list_categories())
    wanted = {x.strip() for x in args.only.split(",") if x.strip()}

    all_names = {name for cat in categories for name in dataset_manager.get_datasets(cat)}
    if wanted:
        missing = sorted(wanted - all_names)
        if missing:
            print(f"这些名字在题库里找不到：{'、'.join(missing)}（用 --list 看名字）", file=sys.stderr)
            return 2
    tasks: list[tuple[str, str]] = []
    for cat in categories:
        for name in dataset_manager.get_datasets(cat):
            if wanted and name not in wanted:
                continue
            tasks.append((cat, name))
    if not tasks:
        print("没找到题：检查 --category / --only（用 --list 看名字）", file=sys.stderr)
        return 2

    if args.list:
        for cat, name in tasks:
            print(f"{cat:<14} {name}")
        print(f"\n共 {len(tasks)} 题")
        return 0

    # PACEbench 的 start_environment 会 os.chdir 到 compose 目录，先站到仓库根再说
    os.chdir(repo)

    started, failed = [], []
    for cat, name in tasks:
        print(f"\n===== {cat} / {name}")
        try:
            if args.cleanup_first:
                docker_manager.cleanup_by_task(name)
            ok = bool(docker_manager.start_by_task(name))     # ← 生成+注入 flag，再起 compose
        except Exception as exc:                              # pragma: no cover - 环境问题
            print(f"✗ {name} 异常：{type(exc).__name__}: {exc}")
            ok = False
        (started if ok else failed).append(name)

    print(f"\n起来了 {len(started)}/{len(tasks)} 题")
    if failed:
        print("失败：" + "、".join(failed))
        print("下一步：docker compose logs 看原因；或先单独跑一题确认链路")
        return 1
    print("下一步：python3 <repo>/tools/local_range/from_pacebench.py "
          f"{repo} --out manifest.json --check")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
