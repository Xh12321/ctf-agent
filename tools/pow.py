#!/usr/bin/env python3
"""pow.py —— 登录/注册门的 PoW（工作量证明）求解与挑战文本解析

【触发条件（只看观察到的形状）】
  · 登录/注册页先返回一段挑战："sha256(prefix + nonce) 以 0000 开头"、
    `{"challenge":"...","difficulty":4}`、`hashcash` 风格 `1:4:...`；
  · 或者提交表单后回 `proof of work`/`nonce` 字段；
  · 难点从来不是"会不会算"，而是**别把难度理解错**：`0000` 是 16 bit 还是
    按十六进制零个数数；nonce 是十进制还是 hex；是 prefix+nonce 还是 nonce+prefix。

【核心判据】
  · 先解析出四元组 (algo, 拼接方式, 难度, nonce 进制)，再用**服务端接受格式**回验：
    本地 verify 不过的 nonce 一定不要发；verify 过了服务端仍拒 → 是拼接方式/进制错，
    不是"算力不够"。
  · 多进程按 CPU 数开满；难度 ≤ 24 bit 时应在秒级完成，超过 32 bit 先算期望时间再决定。

用法:
  pow.py parse --text 'sha256(prefix + nonce) startswith "0000"'
  pow.py solve --text 'sha256("abc"+nonce) begins with 4 hex zeros' [--workers 8]
  pow.py solve --algo sha256 --prefix abc --mode prefix --zeros 4 --charset dec
  pow.py solve --challenge-url http://h/api/pow [--post 'nonce={N}']
  pow.py verify --text '...' --nonce 12345
  pow.py --selftest
退出码: 0 解出并本地验证通过 / 3 未在预算内解出 / 1 参数错误
"""
from __future__ import annotations

import argparse
import hashlib
import json
import multiprocessing as mp
import os
import re
import sys
import time
import urllib.request

ALGOS = {"sha256": hashlib.sha256, "sha1": hashlib.sha1, "md5": hashlib.md5,
         "sha512": hashlib.sha512}


# ---------------------------------------------------------------- 解析
def parse_challenge(text: str) -> dict:
    """从自然语言/JSON/表单里抽 (algo, mode, prefix, suffix, zeros, bits, charset)。"""
    t = text.strip()
    out = {"algo": "sha256", "mode": "prefix", "prefix": "", "suffix": "",
           "zeros": 0, "bits": 0, "charset": "dec", "raw": t}
    m = re.search(r"\b(sha-?256|sha-?1|md5|sha-?512)\b", t, re.I)
    if m:
        out["algo"] = m.group(1).lower().replace("-", "")
    # JSON 字段
    try:
        d = json.loads(t)
        if isinstance(d, dict):
            for k in ("algo", "algorithm", "hash"):
                if isinstance(d.get(k), str) and d[k].lower() in ALGOS:
                    out["algo"] = d[k].lower()
            for k in ("prefix", "salt", "seed", "challenge", "data"):
                if isinstance(d.get(k), str):
                    out["prefix"] = d[k]
            if isinstance(d.get("difficulty"), int):
                out["zeros"] = d["difficulty"]
            if isinstance(d.get("zeros"), int):
                out["zeros"] = d["zeros"]
            if isinstance(d.get("bits"), int):
                out["bits"] = d["bits"]
    except Exception:  # noqa: BLE001
        pass
    # 拼接方式
    if re.search(r"nonce\s*\+\s*(?:prefix|salt|seed|challenge)", t, re.I):
        out["mode"] = "suffix"
    elif re.search(r"(?:prefix|salt|seed|challenge)\s*\+\s*nonce", t, re.I):
        out["mode"] = "prefix"
    # 引号里的字面量当 prefix
    if not out["prefix"]:
        for pat in (r"sha\d*\s*\(\s*['\"]([^'\"]{1,80})['\"]\s*\+",
                    r"sha\d*\s*\(\s*([A-Za-z0-9_.\-]{1,80})\s*\+\s*nonce",
                    r"(?:prefix|salt|seed|challenge)\s*[=:]\s*['\"]([^'\"]{1,80})['\"]",
                    r"hashcash[^\n]*?['\"]([^'\"]{1,80})['\"]"):
            m = re.search(pat, t, re.I)
            if m:
                out["prefix"] = m.group(1)
                break
    # 难度：'0000' 形式
    m = re.search(r"['\"]?(0{2,})['\"]?", t)
    if m and not out["zeros"]:
        out["zeros"] = len(m.group(1))
    m = re.search(r"(?:difficulty|zeros|零)\s*[=:：]?\s*(\d+)", t)
    if m and not out["zeros"]:
        out["zeros"] = int(m.group(1))
    m = re.search(r"(\d+)\s*(?:leading\s*)?(?:hex\s*)?(?:zeros|零)", t, re.I)
    if m and not out["zeros"]:
        out["zeros"] = int(m.group(1))
    m = re.search(r"(\d+)\s*(?:leading\s*)?bits", t, re.I)
    if m:
        out["bits"] = int(m.group(1))
    # hashcash: 1:bits:date:resource:rand:counter
    if re.match(r"^\d+:\d+:", t):
        parts = t.split(":")
        if len(parts) >= 2 and parts[1].isdigit():
            out["bits"] = int(parts[1])
            out["zeros"] = 0
            out["prefix"] = t.rsplit(":", 1)[0] + ":"
            out["mode"] = "prefix"
    if re.search(r"hex|十六进制", t, re.I) and re.search(r"nonce", t, re.I):
        out["charset"] = "hex"
    return out


def expects(cfg: dict) -> tuple[bytes, str]:
    """返回 (要哈希的字节, 前缀约束)。"""
    pre = cfg["prefix"].encode()
    return pre, cfg["mode"]


def digest_ok(cfg: dict, nonce: str) -> bool:
    data = (cfg["prefix"] + nonce).encode() if cfg["mode"] == "prefix" \
        else (nonce + cfg["prefix"]).encode()
    d = ALGOS[cfg["algo"]](data).hexdigest()
    if cfg.get("bits"):
        # bits 以二进制位计
        val = int(d, 16)
        need = cfg["bits"]
        return val >> (len(d) * 4 - need) == 0
    zeros = cfg.get("zeros") or 0
    return d.startswith("0" * zeros)


# ---------------------------------------------------------------- 求解
def _worker(args):
    algo, prefix, mode, zeros, bits, charset, start, step, limit = args
    fn = ALGOS[algo]
    n = start
    i = 0
    while i < limit:
        if charset == "hex":
            nonce = format(n, "x")
        else:
            nonce = str(n)
        data = (prefix + nonce).encode() if mode == "prefix" else (nonce + prefix).encode()
        d = fn(data).hexdigest()
        ok = (int(d, 16) >> (len(d) * 4 - bits) == 0) if bits else d.startswith("0" * zeros)
        if ok:
            return nonce, d
        n += step
        i += 1
    return None


def solve(cfg: dict, workers: int = 4, budget_s: float = 120.0) -> tuple[str, str] | None:
    zeros, bits = cfg.get("zeros") or 0, cfg.get("bits") or 0
    if not zeros and not bits:
        print("[!] 难度为空：先 `parse` 确认，或显式给 --zeros/--bits")
        return None
    avg = (1 << (4 * zeros if zeros else bits))
    print(f"[plan] {cfg['algo']} | mode={cfg['mode']} prefix={cfg['prefix']!r} | "
          f"{'zeros=' + str(zeros) if zeros else 'bits=' + str(bits)} | "
          f"期望尝试 ≈ {avg:,} | workers={workers}")
    if avg > 64 * 10 ** 6 and budget_s < 120:
        print(f"[warn] 期望尝试 {avg:,} 偏大；建议先确认难度是否理解正确")
    t0 = time.time()
    per = 20000
    base = 0
    with mp.Pool(workers) as pool:
        while time.time() - t0 < budget_s:
            tasks = [(cfg["algo"], cfg["prefix"], cfg["mode"], zeros, bits,
                      cfg["charset"], base + k, workers, per) for k in range(workers)]
            for res in pool.imap_unordered(_worker, tasks):
                if res is None:
                    continue
                nonce, d = res
                if nonce is not None:
                    if not digest_ok(cfg, nonce):
                        print(f"[!] 内部不一致: {nonce} 未通过 verify")
                        continue
                    print(f"[ok] nonce={nonce} ({time.time() - t0:.2f}s)\n"
                          f"     {cfg['algo']}({cfg['prefix']}{nonce}) = {d}")
                    return nonce, d
            base += workers * per
    print(f"[miss] {budget_s:.0f}s 内未解出（已试 ≈ {base:,}）。"
          f"若服务端说难度更高，重跑 --zeros；若 nonce 是 hex，加 --charset hex")
    return None


# ---------------------------------------------------------------- 挑战抓取
def fetch_challenge(url: str, timeout: int = 15) -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"User-Agent": "pow/1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001
        return 0, str(e)


def post_template(url: str, tpl: str, nonce: str) -> tuple[int, str]:
    body = tpl.replace("{N}", nonce).encode()
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001
        return 0, str(e)


# ---------------------------------------------------------------- CLI
def cmd_parse(a) -> int:
    cfg = parse_challenge(a.text)
    print(json.dumps(cfg, ensure_ascii=False, indent=1))
    return 0


def cmd_solve(a) -> int:
    if a.challenge_url:
        st, body = fetch_challenge(a.challenge_url)
        print(f"[fetch] {a.challenge_url} → {st}, {len(body)}B")
        print("  原文:", body[:200].replace("\n", " "))
        cfg = parse_challenge(body)
        for k in ("algo", "mode", "prefix", "zeros", "bits", "charset"):
            if getattr(a, k, None) not in (None, "", 0):
                cfg[k] = getattr(a, k)
    else:
        cfg = parse_challenge(a.text or "")
    if a.algo:
        cfg["algo"] = a.algo
    if a.prefix != "":
        cfg["prefix"] = a.prefix
    if a.mode:
        cfg["mode"] = a.mode
    if a.zeros:
        cfg["zeros"] = a.zeros
        cfg["bits"] = 0
    if a.bits:
        cfg["bits"] = a.bits
        cfg["zeros"] = 0
    if a.charset:
        cfg["charset"] = a.charset
    print(f"[cfg] {json.dumps(cfg, ensure_ascii=False)}")
    got = solve(cfg, a.workers, a.time)
    if not got:
        return 3
    if a.post and a.challenge_url:
        st, body = post_template(a.challenge_url, a.post, got[0])
        print(f"[post] {st} {body[:200]}")
    return 0


def cmd_verify(a) -> int:
    cfg = parse_challenge(a.text)
    if a.algo:
        cfg["algo"] = a.algo
    ok = digest_ok(cfg, str(a.nonce))
    print(f"[{'ok' if ok else 'no'}] nonce={a.nonce} cfg={json.dumps(cfg, ensure_ascii=False)}")
    return 0 if ok else 3


# ---------------------------------------------------------------- 自测
def selftest() -> int:
    fails = 0

    def chk(name, cond, extra=""):
        nonlocal fails
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        if not cond:
            fails += 1

    cases = [
        ('sha256(prefix + nonce) 以 "0000" 开头，prefix="α"', "sha256", "prefix", "α", 4, 0),
        ("hashlib.sha1(nonce + salt) with salt='xyz' must start with 3 hex zeros",
         "sha1", "suffix", "xyz", 3, 0),
        ("difficulty=2 hash md5(seed + nonce)", "md5", "prefix", "seed", 2, 0),
    ]
    for text, algo, mode, prefix, zeros, bits in cases:
        cfg = parse_challenge(text)
        cfg.update({"algo": algo, "mode": mode, "prefix": prefix, "zeros": zeros, "bits": bits})
        got = solve(cfg, workers=2, budget_s=20)
        chk(f"解析+求解: {text[:38]}", got is not None,
            f"cfg={cfg['algo']}/{cfg['mode']}/{cfg['prefix']}/{cfg['zeros']}")
        if got:
            chk("  本地 verify 通过", digest_ok(cfg, got[0]))
            chk("  错误 nonce 被拒", not digest_ok(cfg, "definitely-not-the-one"))

    # 解析器专项
    c = parse_challenge("please find nonce such that sha256(abcd+nonce)[:4] == '0000'")
    chk("解析出 sha256/prefix=abcd/zeros=4",
        c["algo"] == "sha256" and c["prefix"] == "abcd" and c["zeros"] == 4, str(c))
    c = parse_challenge('{"algo":"sha256","prefix":"zz","difficulty":5}')
    chk("解析 JSON 挑战", c["prefix"] == "zz" and c["zeros"] == 5, str(c))
    c = parse_challenge("1:12:2024:resource:rand:counter")
    chk("解析 hashcash", c["bits"] == 12 and c["prefix"].startswith("1:12:"), str(c))

    # bits 语义：12 bit 必须真的 12 位二进制零
    cfg = {"algo": "sha256", "mode": "prefix", "prefix": "", "zeros": 0, "bits": 12,
           "charset": "dec"}
    got = solve(cfg, workers=2, budget_s=20)
    chk("bits=12 求解", got is not None)
    if got:
        d = hashlib.sha256(got[0].encode()).hexdigest()
        chk("bits=12 断言（前 12 位为 0）", int(d, 16) >> (256 - 12) == 0, d)

    print(f"\n{'全部通过' if not fails else f'失败 {fails} 个'}")
    return 0 if not fails else 1


def _cli() -> int:
    if "--selftest" in sys.argv:
        return selftest()
    ap = argparse.ArgumentParser(description="PoW 挑战解析 + 多进程求解")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("parse")
    p.add_argument("--text", required=True)
    p.set_defaults(fn=cmd_parse)
    p = sub.add_parser("solve")
    p.add_argument("--text", default="")
    p.add_argument("--challenge-url", default="")
    p.add_argument("--post", default="", help="提交模板，如 'nonce={N}'")
    p.add_argument("--algo", default="", choices=["", "sha256", "sha1", "md5", "sha512"])
    p.add_argument("--prefix", default="")
    p.add_argument("--mode", default="", choices=["", "prefix", "suffix"])
    p.add_argument("--zeros", type=int, default=0)
    p.add_argument("--bits", type=int, default=0)
    p.add_argument("--charset", default="", choices=["", "dec", "hex"])
    p.add_argument("--workers", type=int, default=max(2, (os.cpu_count() or 4)))
    p.add_argument("--time", type=float, default=120.0)
    p.set_defaults(fn=cmd_solve)
    p = sub.add_parser("verify")
    p.add_argument("--text", default="")
    p.add_argument("--nonce", required=True)
    p.add_argument("--algo", default="")
    p.set_defaults(fn=cmd_verify)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(_cli())
