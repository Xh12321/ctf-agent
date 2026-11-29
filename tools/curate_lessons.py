#!/usr/bin/env python3
"""lesson 治理：查看贡献分 / 退役负贡献 / 控制活跃容量（P45-1）。

## 用法

    cd backend && ../.venv/bin/python ../tools/curate_lessons.py            # 干跑，只报告
    cd backend && ../.venv/bin/python ../tools/curate_lessons.py --apply    # 落库
    cd backend && ../.venv/bin/python ../tools/curate_lessons.py --cap 300 --min-trials 3 --tau 0

## 判据（借鉴 Ratchet）

- 贡献分 `c = (成功 - 失败) / 试用次数`；
- `试用 ≥ min_trials` 且 `c ≤ -tau` → 退役；
- 活跃数超过 `cap` → 挤掉「最没证据 + 最老」的，`wins ≥ 3` 视为已证、受保护；
- 退役只打标（`status=retired` + tags 加 `retired`），数据保留、可平反。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BACKEND = REPO / "backend"
sys.path.insert(0, str(BACKEND))


async def _main(argv: list[str]) -> int:
    apply = "--apply" in argv

    def _opt(name: str, default: float) -> float:
        for i, a in enumerate(argv):
            if a == name and i + 1 < len(argv):
                try:
                    return float(argv[i + 1])
                except ValueError:
                    return default
        return default

    cap = int(_opt("--cap", 400))
    min_trials = int(_opt("--min-trials", 3))
    tau = _opt("--tau", 0.0)

    from ctfagent.db import db
    from ctfagent.memory.governance import curate, lesson_stats

    await db.connect()
    try:
        stats = await lesson_stats()
        res = await curate(apply=apply, min_trials=min_trials, tau=tau, cap=cap)
        print(f"证据：{res['evidence_lessons']} 条 lesson 有注入记录")
        print(f"活跃：{res['active_before']} 条 → 候选退役 {res['retire_candidates']} 条"
              f"（cap={cap}, min_trials={min_trials}, tau={tau}）")
        if apply:
            print(f"已退役：{res['retired']} 条")
        else:
            print("（干跑，未写库；加 --apply 落库）")
        for s in res["samples"]:
            st = stats.get(s["id"]) or {}
            print(f"  - {s['id']} wins={s['wins']} fails={s['fails']} "
                  f"trials={st.get('trials', 0)} c={st.get('contribution', 0):+.2f}")
            print(f"    原因：{s['reason']}")
            print(f"    内容：{s['idea'][:90]}")
    finally:
        try:
            await db.close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main(sys.argv[1:])))
