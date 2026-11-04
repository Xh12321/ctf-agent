#!/usr/bin/env python3
"""binmodel.py —— 二进制 → 行为模型（B2：黑盒对拍 → 可执行模型 → 求解 → 再对拍）

动机（复盘）：逆向题长期靠"人读汇编 + 手工试"；即使拿到了逻辑，也没有可对拍、
可搜索的模型。本工具把二进制包成**可探测预言机**，用两步把行为压成模型：

  1) 结构判定：score(x) 是否可写成  score = c + Σ_i f_i(x_i)     （逐位置可分离）
     —— 与解码/黑盒密码同一条判据：先问"单元之间是否耦合"，再谈求解
  2) 求解：可分离 → 逐位置独立爬山（每位置只需枚举一遍字符集）
           不可分离但单调（如返回"正确前缀长度"）→ 贪心加长
  3) 对拍：模型预测 vs 真实运行，N 组随机输入必须一致；不一致即判模型作废

用法:
    h = Harness(["./chall"])
    h.score = lambda r: float(re.search(rb"score (\\d+)", r["out"]).group(1))
    res = solve(h, length=11, charset=printable)
    verify_model(res["model"], h, n=30)
退出码: 0 全绿 / 1 失败
"""
from __future__ import annotations

import argparse
import itertools
import random
import re
import string
import subprocess
import sys
import time


PRINTABLE = [ord(c) for c in string.printable[:95]]


class Harness:
    """把可执行文件包成预言机：run(payload) -> {rc,out,err,ms}"""

    def __init__(self, argv, timeout=5.0, style="stdin", env=None):
        self.argv, self.timeout, self.style, self.env = argv, timeout, style, env
        self.runs = 0
        self.cache = {}
        self.score = None            # 用户提供的评分函数 result -> float

    def run(self, payload: bytes):
        if payload in self.cache:
            return self.cache[payload]
        t0 = time.time()
        try:
            if self.style == "stdin":
                p = subprocess.run(self.argv, input=payload, capture_output=True,
                                   timeout=self.timeout, env=self.env)
            else:                     # argv 风格：payload 作为最后一个参数
                p = subprocess.run(self.argv + [payload.decode("latin1")],
                                   capture_output=True, timeout=self.timeout, env=self.env)
            res = {"rc": p.returncode, "out": p.stdout, "err": p.stderr,
                   "ms": (time.time() - t0) * 1000}
        except subprocess.TimeoutExpired:
            res = {"rc": -1, "out": b"", "err": b"timeout", "ms": self.timeout * 1000}
        self.runs += 1
        self.cache[payload] = res
        return res

    def probe(self, payload: bytes) -> float:
        assert self.score, "先设置 h.score = lambda result: float(...)"
        return self.score(self.run(payload))


# ------------------------------------------------------- 逐位置可分离性 + 建模
def fit_additive(h, length, charset=PRINTABLE, verbose=True):
    """score(x) = c + Σ f_i(x_i) ？是则返回可预测模型"""
    base = bytes([charset[0]]) * length
    s0 = h.probe(base)
    tables = []
    for i in range(length):
        row = {}
        for v in charset:
            x = bytearray(base)
            x[i] = v
            row[v] = h.probe(bytes(x)) - s0
        tables.append(row)
        if verbose and (i + 1) % 4 == 0:
            print(f"  [fit] 位置 {i+1}/{length} 已建模（累计 {h.runs} 次运行）")
    model = AdditiveModel(s0, tables)

    def predict(x):
        return s0 + sum(tables[i][x[i]] for i in range(length))

    model.predict = predict
    model.predict_bytes = lambda b: predict(bytes(b))
    return model


class AdditiveModel:
    def __init__(self, c, tables):
        self.c, self.tables = c, tables
        self.predict = None

    def best(self, charset_ok=lambda v: True):
        out = []
        for row in self.tables:
            cand = [(v, s) for v, s in row.items() if charset_ok(v)]
            cand.sort(key=lambda kv: -kv[1])
            out.append(cand[0][0])
        return bytes(out)


def verify_model(model, h, length, charset=PRINTABLE, n=30, rng=None, extras=()):
    """对拍：模型预测与实际运行逐组比对（含 caller 指定的边界样本）"""
    rng = rng or random.Random(7)
    samples = [bytes([rng.choice(charset) for _ in range(length)]) for _ in range(n)]
    samples += [bytes(e) for e in extras]
    bad = []
    for x in samples:
        pred = model.predict(bytes(x))
        real = h.probe(bytes(x))
        if abs(pred - real) > 1e-9:
            bad.append((bytes(x), pred, real))
            if len(bad) >= 3:
                break
    return {"ok": not bad, "bad": bad, "n": len(samples)}


# -------------------------------------------------------------------- 求解器
def solve(h, length, charset=PRINTABLE, verbose=True):
    """两条路都走，用实测得分裁决：加法模型（可对拍）优先，贪心兜底"""
    t0 = time.time()
    model = fit_additive(h, length, charset, verbose=verbose)
    base_bytes = bytes([charset[0]]) * length
    base_score = h.probe(base_bytes)
    cand_add = model.best()
    score_add = h.probe(cand_add)
    chk = verify_model(model, h, length, charset, n=10, extras=[cand_add])
    if verbose:
        print(f"  [solve] 加法候选={cand_add!r} 得分={score_add} 对拍={'一致' if chk['ok'] else '不一致'}")
    cand_g, score_g = _greedy(h, length, charset, verbose=verbose)
    if verbose:
        print(f"  [solve] 贪心候选={cand_g!r} 得分={score_g}")
    if chk["ok"] and score_add >= score_g:
        return {"input": cand_add, "score": score_add, "model": model,
                "strategy": "additive+verified", "runs": h.runs, "sec": round(time.time()-t0, 2)}
    return {"input": cand_g, "score": score_g, "model": None,
            "strategy": "greedy", "runs": h.runs, "sec": round(time.time()-t0, 2)}


def _greedy(h, length, charset, verbose=True):
    cur = bytearray([charset[0]] * length)
    best = h.probe(bytes(cur))
    for i in range(length):
        improved = False
        for v in charset:
            trial = bytearray(cur)
            trial[i] = v
            s = h.probe(bytes(trial))
            if s > best:
                best, cur, improved = s, trial, True
                break
        if not improved and verbose:
            print(f"  [greedy] 位置 {i} 无增益")
    return bytes(cur), best


# ---------------------------------------------------------------------- 自测
SRC_ADDITIVE = r'''
#include <stdio.h>
#include <unistd.h>
static const char S[] = "flag{model}";
int main(void){ char b[64]={0};
  int n = read(0,b,63); if(n<0) return 1;
  int c=0; for(int i=0;i<11;i++) if(b[i]==S[i]) c++;
  printf("score %d\n", c); return 0; }
'''
SRC_PREFIX = r'''
#include <stdio.h>
#include <unistd.h>
static const char S[] = "flag{model}";
int main(void){ char b[64]={0};
  int n = read(0,b,63); if(n<0) return 1;
  int c=0; while(c<11 && b[c]==S[c]) c++;
  printf("score %d\n", c); return 0; }
'''


def _build(tmpdir, name, src):
    import os
    c = os.path.join(tmpdir, name + ".c")
    b = os.path.join(tmpdir, name)
    open(c, "w").write(src)
    r = subprocess.run(["gcc", "-O1", "-o", b, c], capture_output=True, text=True)
    return b if r.returncode == 0 else None


def selftest():
    import tempfile
    print("[selftest] 二进制 → 行为模型（对拍 / 建模 / 求解）")
    ok_all = True
    tmp = tempfile.mkdtemp()
    pat = re.compile(rb"score (\d+)")

    for name, src, expect_model in (("add", SRC_ADDITIVE, True),
                                    ("prefix", SRC_PREFIX, False)):
        binp = _build(tmp, name, src)
        if not binp:
            print("  gcc 不可用，SKIP")
            return 0
        h = Harness([binp], timeout=5)
        h.score = lambda r: float(pat.search(r["out"]).group(1)) if pat.search(r["out"]) else 0.0
        res = solve(h, length=11, verbose=False)
        good = res["input"] == b"flag{model}" and res["score"] >= 11
        ok_all &= good
        print(f"  {name}: 恢复={res['input']!r} 得分={res['score']} "
              f"runs={res['runs']} {res['sec']}s 建模={'加法' if res['model'] else '贪心'}")
        if res["model"]:
            v = verify_model(res["model"], h, 11, n=20)
            ok_all &= v["ok"]
            print(f"    对拍 {v['n']} 组：{'一致' if v['ok'] else v['bad'][:1]}")
    # 反向证明：错误的模型必须被对拍否掉
    h = Harness([_build(tmp, "add2", SRC_ADDITIVE)])
    h.score = lambda r: float(pat.search(r["out"]).group(1)) if pat.search(r["out"]) else 0.0
    m = fit_additive(h, 11, verbose=False)
    m.predict = lambda x: 0.0            # 人为破坏模型
    m.predict_bytes = lambda x: 0.0
    v = verify_model(m, h, 11, n=5, extras=[b"flag{model}"])
    ok_all &= not v["ok"]
    print(f"  错误模型被对拍否掉={not v['ok']}")
    print("[selftest]", "全绿" if ok_all else "失败")
    return 0 if ok_all else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--binary")
    ap.add_argument("--length", type=int, default=11)
    ap.add_argument("--score-regex", default=r"score (\d+)")
    a = ap.parse_args()
    if a.selftest or not a.binary:
        sys.exit(selftest())
    h = Harness([a.binary])
    pat = re.compile(a.score_regex.encode())
    h.score = lambda r: float(pat.search(r["out"]).group(1)) if pat.search(r["out"]) else 0.0
    res = solve(h, a.length)
    print(res)
