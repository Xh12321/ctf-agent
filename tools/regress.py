#!/usr/bin/env python3
"""regress.py —— 回归集（F2）：把"能解"固化成可重放、可对比的硬门槛

动机（复盘）：改一次工具就可能悄悄弄坏别的族；而"上次能解"只存在于记忆里。
本工具用清单驱动：
  · 每个用例 = {id, cmd, expect_rc, timeout, tags}
  · 跑完输出：通过率、逐例耗时、与基线的耗时对比（变慢 > slow_factor 标红）
  · 门槛：通过率 < threshold 或 任一会话变慢超阈值 → 退出码 1（CI 可拦）

清单示例（tools/regress_manifest.json）:
  {"cases": [
     {"id": "engine.spn", "cmd": "python3 tools/mine.py --selftest", "expect_rc": 0, "timeout": 300, "tags": ["crypto"]},
     {"id": "gate.breaker", "cmd": "python3 tools/gate.py --selftest", "expect_rc": 0, "timeout": 60, "tags": ["gate"]}
  ]}

用法:
  python3 regress.py --manifest tools/regress_manifest.json [--baseline ~/ctf-data/regress_base.json]
                     [--save-baseline] [--threshold 0.95] [--slow 2.0]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent


def run_case(case):
    cmd = case["cmd"].replace("<REPO>", str(REPO))
    t0 = time.time()
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                           timeout=case.get("timeout", 300))
        rc, out = p.returncode, (p.stdout + p.stderr)
    except subprocess.TimeoutExpired:
        rc, out = -1, "timeout"
    sec = round(time.time() - t0, 2)
    return {"id": case["id"], "rc": rc, "ok": rc == case.get("expect_rc", 0),
            "sec": sec, "tail": out.strip().splitlines()[-1][:80] if out.strip() else ""}


def run_manifest(manifest, baseline=None, threshold=0.95, slow=2.0, verbose=True):
    cases = manifest["cases"]
    results = [run_case(c) for c in cases]
    passed = sum(1 for r in results if r["ok"])
    rate = passed / max(1, len(results))
    slow_flags = []
    if baseline:
        for r in results:
            b = baseline.get(r["id"])
            if b and r["sec"] > b * slow and (r["sec"] - b) > 0.25:
                slow_flags.append({"id": r["id"], "now": r["sec"], "base": b})
    if verbose:
        print(f"{'用例':<26}{'rc':<5}{'判定':<6}{'秒':<8}基线")
        print("-" * 62)
        for r in results:
            b = baseline.get(r["id"]) if baseline else None
            print(f"{r['id']:<26}{r['rc']:<5}{'PASS' if r['ok'] else 'FAIL':<6}"
                  f"{r['sec']:<8}{b if b is not None else '-'}")
        print("-" * 62)
        print(f"通过率={rate:.0%}（{passed}/{len(results)}） 门槛={threshold:.0%} "
              f"变慢用例={[f['id'] for f in slow_flags]}")
    verdict = "pass" if rate >= threshold and not slow_flags else "fail"
    return {"rate": rate, "passed": passed, "total": len(results),
            "results": results, "slow": slow_flags, "verdict": verdict}


def selftest():
    import tempfile
    print("[selftest] 回归集（清单重放 / 基线对比 / 门槛）")
    ok_all = True
    tmp = Path(tempfile.mkdtemp())
    ok_script = tmp / "ok.py"
    ok_script.write_text("print('ok')\n")
    fail_script = tmp / "fail.py"
    fail_script.write_text("import sys; print('boom'); sys.exit(3)\n")
    slow_script = tmp / "slow.py"
    slow_script.write_text("import time; time.sleep(0.4); print('slow')\n")
    manifest = {"cases": [
        {"id": "quick.ok", "cmd": f"{sys.executable} {ok_script}", "expect_rc": 0},
        {"id": "expect.fail", "cmd": f"{sys.executable} {fail_script}", "expect_rc": 3},
        {"id": "slow.ok", "cmd": f"{sys.executable} {slow_script}", "expect_rc": 0},
    ]}
    r1 = run_manifest(manifest, verbose=False)
    ok_all &= r1["verdict"] == "pass" and r1["rate"] == 1.0
    print(f"  全通过清单：通过率={r1['rate']:.0%} verdict={r1['verdict']}")
    # 基线对比：把 slow 的基线设成 0.1s → 必须标为变慢
    base = {"quick.ok": 0.5, "expect.fail": 0.5, "slow.ok": 0.1}
    r2 = run_manifest(manifest, baseline=base, verbose=False)
    ok_all &= r2["verdict"] == "fail" and [s["id"] for s in r2["slow"]] == ["slow.ok"]
    print(f"  变慢检出={[s['id'] for s in r2['slow']]} verdict={r2['verdict']}")
    # 期望不符 → 通过率下降 + verdict fail
    bad_manifest = {"cases": [{"id": "wrong.expect", "cmd": f"{sys.executable} {fail_script}",
                               "expect_rc": 0}]}
    r3 = run_manifest(bad_manifest, verbose=False)
    ok_all &= r3["verdict"] == "fail" and r3["rate"] == 0.0
    print(f"  期望不符被拦：通过率={r3['rate']:.0%} verdict={r3['verdict']}")
    print("[selftest]", "全绿" if ok_all else "失败")
    return 0 if ok_all else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--manifest", default=str(HERE / "regress_manifest.json"))
    ap.add_argument("--baseline")
    ap.add_argument("--save-baseline")
    ap.add_argument("--threshold", type=float, default=0.95)
    ap.add_argument("--slow", type=float, default=2.0)
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    mpath = Path(a.manifest)
    if not mpath.exists():
        print(f"清单不存在: {mpath}"); return 2
    manifest = json.loads(mpath.read_text())
    baseline = json.loads(Path(a.baseline).expanduser().read_text()) if a.baseline else None
    r = run_manifest(manifest, baseline, a.threshold, a.slow)
    if a.save_baseline:
        Path(a.save_baseline).expanduser().write_text(
            json.dumps({x["id"]: x["sec"] for x in r["results"]}, indent=1))
        print(f"基线已保存 → {a.save_baseline}")
    return 0 if r["verdict"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
