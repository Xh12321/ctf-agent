#!/usr/bin/env python3
"""proof.py —— 口令爆破的「送达率」凭证（给 coverproof.py check 认的那一份）。

## 为什么（hideonbush 2026-12-12 那一轮）

两轮各在这上面烧了 1~2 小时：004 的 743 组候选里 **243 组根本没送达**
（`Error reading SSH protocol banner` / `Exceeded MaxStartups`），却按"试过了"记账，
最后写成「口令面已否证」。条数够、送达不够 —— 这是**两种不同的失败**，台账必须分开。

`coverproof.py` 现在只数条数（面×N 全 404）。这个模块补上另一半：把
「候选 N / 送达 D / 未送达 U / 命中」写成一份 JSON，`coverproof.py check` 直接认，
送达率不到阈值就判不合格（`[LOW-CONF]`，不许写 `[REJECTED]`）。

用法（由 ssh_brute.py / http_brute.py 调用，也可手写一份）：
    from proof import brute_proof, write_proof
    write_proof("proof.json", brute_proof(tool="ssh_brute", target="10.0.0.5:22",
                                          candidates=183, delivered=183, undelivered=0,
                                          hits=[], elapsed=42.0))
退出码约定在 coverproof.py 里（check: 0 合格 / 1 不合格）。
"""
from __future__ import annotations

import json
import time
from typing import Any

KIND = "brute"
MIN_DELIVERED_RATIO = 0.95     # 送达率低于这个数，"未命中"不可信
MIN_CANDIDATES = 8             # 少于这个数只是"试了一下"


def brute_proof(*, tool: str, target: str, candidates: int, delivered: int,
                undelivered: int = 0, hits: Any = None, elapsed: float = 0.0,
                extra: dict | None = None) -> dict:
    """拼一份证明（纯函数，不落盘；给测试和两个爆破器共用）。"""
    hits = list(hits or [])
    cand = max(0, int(candidates))
    dlv = max(0, int(delivered))
    und = max(0, int(undelivered))
    proof = {
        "kind": KIND,
        "tool": str(tool),
        "target": str(target),
        "candidates": cand,
        "delivered": dlv,
        "undelivered": und,
        "hits": [list(h) if isinstance(h, (list, tuple)) else [str(h)] for h in hits],
        "elapsed": round(float(elapsed), 1),
        "min_delivered_ratio": MIN_DELIVERED_RATIO,
        "min_candidates": MIN_CANDIDATES,
        "written_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    if extra:
        proof.update({k: v for k, v in extra.items() if k not in proof})
    proof["claim"] = claim(proof)
    return proof


def deliver_ratio(proof: dict) -> float:
    cand = int(proof.get("candidates") or 0)
    if cand <= 0:
        return 0.0
    return int(proof.get("delivered") or 0) / cand


def claim(proof: dict) -> str:
    """一行可粘进 FINDINGS 的话术。只表达事实，不替你判死。"""
    cand = int(proof.get("candidates") or 0)
    dlv = int(proof.get("delivered") or 0)
    und = int(proof.get("undelivered") or 0)
    hits = proof.get("hits") or []
    label = f"{proof.get('tool') or 'brute'} {proof.get('target') or '?'}"
    if hits:
        head = "；".join(":".join(str(x) for x in h[:2]) for h in hits[:3])
        return f"- [CONFIRMED] {label} 命中 {len(hits)} 组（{head}）"
    ok = deliver_ratio(proof) >= float(proof.get("min_delivered_ratio") or MIN_DELIVERED_RATIO)
    if cand < int(proof.get("min_candidates") or MIN_CANDIDATES):
        return (f"- [LOW-CONF] {label} 只试了 {cand} 组（<" 
                f"{proof.get('min_candidates') or MIN_CANDIDATES}）：覆盖不足，不能判死")
    if not ok:
        pct = deliver_ratio(proof) * 100
        return (f"- [LOW-CONF] {label} 口令×{cand} 只送达 {dlv}（{pct:.0f}%，未送达 {und}）："
                "通道故障不是口令不对，先降并发/回队重试再判")
    return f"- [REJECTED] {label} 口令×{cand} 送达 {dlv}/{cand} 全拒"


def write_proof(path: str, proof: dict) -> bool:
    """落盘。失败不抛（爆破结论比落盘重要），但要能让调用方知道。"""
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(proof, fh, ensure_ascii=False, indent=1)
        return True
    except OSError:
        return False
