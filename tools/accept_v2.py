#!/usr/bin/env python3
"""accept_v2.py —— v2 能力层验收（合成实例 + 随机化泛化扫描）

两段式：
  A) 逐个引擎跑自测（子进程，计时）
  B) 对 mine.py 做"去掉一切已知结构"的泛化扫描：随机 P 盒（不是转置式）×3 种子，
     必须端到端恢复；再跑一个应判 infeasible 的族，确认引擎会诚实退出而不是硬跑
用法: python3 accept_v2.py [--seeds 3]
退出码: 0 全通过 / 1 有失败
"""
from __future__ import annotations

import argparse
import random
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ENGINES = ["transport.py", "mine.py", "decomp.py", "entropy.py", "search.py",
           "gate.py", "thrash.py", "disasm.py", "binmodel.py", "scheduler.py",
           "regress.py", "spec.py", "dataaudit.py", "relations.py", "board.py", "jailmodel.py", "flagscan.py", "dlp.py", "webprobe.py"]


def run_selftest(name):
    t0 = time.time()
    p = subprocess.run([sys.executable, str(HERE / name), "--selftest"],
                       capture_output=True, text=True)
    dt = time.time() - t0
    last = (p.stdout.strip().splitlines() or ["(无输出)"])[-1]
    return {"tool": name, "rc": p.returncode, "sec": round(dt, 2), "last": last[:70]}


def generality_sweep(seeds=3):
    sys.path.insert(0, str(HERE))
    import mine as M
    rows = []
    for i in range(seeds):
        rng = random.Random(1000 + i)
        wb, nw, rounds = 6, 16, 5
        sbox = list(range(64)); rng.shuffle(sbox)
        perm = list(range(wb * nw)); rng.shuffle(perm)      # 随机置换 P 盒
        model = M.SPN(sbox, perm, rounds, wb, nw,
                      M.KeySchedule([("sbox",), ("bitperm", perm)], sbox, wb, nw))
        master = [rng.randrange(64) for _ in range(nw)]
        orc = M.LocalOracle(model, master)
        got, rep = M.attack(model, orc, verbose=False)
        rows.append({"case": f"随机P盒 seed={1000+i}", "ok": got == master,
                     "blocks": orc.blocks, "verdict": rep.get("verdict")})
    # 不可行族：必须诚实退出
    rng = random.Random(77)
    sbox = list(range(256)); rng.shuffle(sbox)
    perm = list(range(8 * 8)); rng.shuffle(perm)
    model = M.SPN(sbox, perm, 5, 8, 8, M.KeySchedule([("sbox",), ("bitperm", perm)], sbox, 8, 8))
    got, rep = M.attack(model, M.LocalOracle(model, [rng.randrange(256) for _ in range(8)]),
                        verbose=False)
    rows.append({"case": "高扩散族(wb=8,nw=8)", "ok": rep.get("verdict") == "infeasible",
                 "blocks": 0, "verdict": rep.get("verdict")})
    return rows


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--seeds", type=int, default=3)
    a = ap.parse_args()
    print("A) 引擎自测")
    print(f"{'工具':<14}{'rc':<4}{'秒':<7}结果")
    print("-" * 62)
    fails = 0
    for name in ENGINES:
        r = run_selftest(name)
        fails += 0 if r["rc"] == 0 else 1
        print(f"{r['tool']:<14}{r['rc']:<4}{r['sec']:<7}{r['last']}")
    print("\nB) 泛化扫描（随机 P 盒 / 诚实退出）")
    print(f"{'用例':<22}{'结论':<8}{'blocks':<9}verdict")
    print("-" * 62)
    for r in generality_sweep(a.seeds):
        fails += 0 if r["ok"] else 1
        print(f"{r['case']:<22}{'PASS' if r['ok'] else 'FAIL':<8}{r['blocks']:<9}{r['verdict']}")
    print("-" * 62)
    print("验收结果:", "全绿" if fails == 0 else f"{fails} 项失败")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
