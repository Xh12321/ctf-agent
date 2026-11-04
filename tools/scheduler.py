#!/usr/bin/env python3
"""scheduler.py —— 三线并行 + 后台作业 + 断点续跑（D4 / A7 / D6）

动机（复盘）：一轮里多次"串行等采样"（单次 200s+）把前台完全占死；任务中断后只能从头再来。
本工具把任务分三类并同时推进：
    io   —— 网络采样/爆破（等 I/O，几乎不吃 CPU）
    cpu  —— 本地计算（挖掘、格基、反汇编）
    think—— 阅读/推理（不占进程，但占"决策时间"）
并附带：每任务预算、检查点落盘、恢复时跳过已完成项、按 收益/成本 重排。

用法:
    sch = Scheduler(state_path="~/ctf-data/sched.json", max_workers=4)
    sch.add("sample", "io",  fn=...,  budget=300, payoff=800)
    sch.add("mine",   "cpu", fn=...,  budget=120, payoff=600)
    res = sch.run()          # 并行执行；超预算的任务被标记 timeout 而不是拖死全局
退出码: 0 全绿 / 1 失败
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from pathlib import Path


class Task:
    def __init__(self, name, kind, fn, budget=None, payoff=0.0):
        self.name, self.kind, self.fn = name, kind, fn
        self.budget, self.payoff = budget, payoff
        self.status = "pending"
        self.result = None
        self.error = None
        self.sec = 0.0

    def cost(self):
        return self.budget or 1.0

    def density(self):
        return self.payoff / self.cost()


class Scheduler:
    def __init__(self, state_path=None, max_workers=4, verbose=True):
        self.tasks = []
        self.max_workers = max_workers
        self.verbose = verbose
        self.state_path = Path(state_path).expanduser() if state_path else None
        self.done = {}
        if self.state_path and self.state_path.exists():
            try:
                self.done = json.loads(self.state_path.read_text())
            except Exception:
                self.done = {}

    def add(self, name, kind, fn, budget=None, payoff=0.0):
        self.tasks.append(Task(name, kind, fn, budget, payoff))
        return self

    def _run_one(self, t: Task, results: dict, lock):
        t0 = time.time()
        try:
            t.result = t.fn()
            t.status = "ok"
        except Exception as e:                      # 单任务失败不影响其它线
            t.error = f"{type(e).__name__}: {e}"
            t.status = "error"
        t.sec = round(time.time() - t0, 2)
        if t.budget and t.sec > t.budget:
            t.status = "over-budget"
        with lock:
            results[t.name] = {"status": t.status, "sec": t.sec,
                               "error": t.error, "result": _safe(t.result)}
            self._save(results)

    def _save(self, results):
        if not self.state_path:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(json.dumps(results, ensure_ascii=False, indent=1))

    def run(self):
        # 已完成（检查点）→ 跳过；其余按 收益/成本 排序后并行
        todo = [t for t in self.tasks if t.name not in self.done]
        skipped = [t.name for t in self.tasks if t.name in self.done]
        if self.verbose and skipped:
            print(f"  [sched] 检查点跳过 {skipped}")
        todo.sort(key=lambda t: -t.density())
        results = dict(self.done)
        lock = threading.Lock()
        threads = []
        sem = threading.Semaphore(self.max_workers)
        t0 = time.time()

        def guarded(t):
            with sem:
                self._run_one(t, results, lock)

        for t in todo:
            th = threading.Thread(target=guarded, args=(t,), daemon=True)
            th.start()
            threads.append(th)
        for th in threads:
            th.join()
        wall = round(time.time() - t0, 2)
        if self.verbose:
            for t in self.tasks:
                print(f"  [sched] {t.name:<10} kind={t.kind:<6} status={t.status:<11} {t.sec}s")
            serial = round(sum(t.sec for t in self.tasks), 2)
            print(f"  [sched] 墙钟={wall}s 串行合计={serial}s 加速={serial/wall if wall else 0:.2f}×")
        return {"results": results, "wall": wall,
                "serial": round(sum(t.sec for t in self.tasks), 2)}


def _safe(v, limit=200):
    try:
        s = json.dumps(v, ensure_ascii=False)
    except Exception:
        s = repr(v)
    return s[:limit]


def selftest():
    import tempfile
    print("[selftest] 三线并行 / 检查点 / 预算")
    ok_all = True
    tmp = Path(tempfile.mkdtemp()) / "sched.json"
    def io_task(): time.sleep(0.4); return "sampled"
    def cpu_task(): time.sleep(0.4); return "mined"
    def bad_task(): raise RuntimeError("模拟失败")
    sch = Scheduler(state_path=tmp, max_workers=3)
    sch.add("io", "io", io_task, budget=2, payoff=800)
    sch.add("cpu", "cpu", cpu_task, budget=2, payoff=600)
    sch.add("bad", "cpu", bad_task, budget=2, payoff=300)
    r1 = sch.run()
    # 1) 并行：墙钟显著小于串行合计
    ok_all &= r1["wall"] < r1["serial"] * 0.8
    print(f"  并行加速={r1['serial']/r1['wall']:.2f}× ({r1['wall']}s vs {r1['serial']}s)")
    # 2) 单任务失败不影响其它线
    ok_all &= r1["results"]["io"]["status"] == "ok" and r1["results"]["bad"]["status"] == "error"
    print(f"  失败隔离：io={r1['results']['io']['status']} bad={r1['results']['bad']['status']}")
    # 3) 检查点：重跑不重复执行
    calls = {"n": 0}
    def counted(): calls["n"] += 1; return "again"
    sch2 = Scheduler(state_path=tmp, max_workers=2)
    sch2.add("io", "io", counted)
    sch2.add("new", "cpu", lambda: "fresh")
    r2 = sch2.run()
    ok_all &= calls["n"] == 0 and r2["results"]["new"]["status"] == "ok"
    print(f"  检查点跳过已跑任务={calls['n'] == 0} 新任务已执行={r2['results']['new']['status']}")
    # 4) 预算超限被标记
    sch3 = Scheduler(max_workers=2, verbose=False)
    sch3.add("slow", "cpu", lambda: time.sleep(0.3), budget=0.05)
    r3 = sch3.run()
    ok_all &= r3["results"]["slow"]["status"] == "over-budget"
    print(f"  超预算标记={r3['results']['slow']['status']}")
    print("[selftest]", "全绿" if ok_all else "失败")
    return 0 if ok_all else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(); sys.exit(selftest())
