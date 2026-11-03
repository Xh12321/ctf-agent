#!/usr/bin/env python3
"""infotheory.py — "先算信息率，再决定打不打"的可行性闸门（P8 工具 #8）

来自两题的真实代价（都是 900 分档、都被拖到 60 min 以上）：
  g-38（900，64 min 通关）：CRC16 带噪预言机，每轮 13 个候选只有 1 个真。
  g-01（900，67 min 未通关）：同类题的加强版，"噪声更多、查询更少"。
当时没有先做这道算术，导致在一道**信息量根本不够**的题上烧掉一小时。

本工具把"这题能不能做"变成一条命令：
  输入  = 密钥/未知量维度 + 每轮查询能拿到的有效信息 + 允许的查询预算
  输出  = 需要多少轮 / 现有预算够不够 / 是否需要离线碰撞或换攻击面

用法:
  infotheory.py crc   --keybits 512 --candidates 13 --queries 200
  infotheory.py nonce --poollog2 32 --samples 1000          # 生日碰撞可行性
  infotheory.py lcg   --knownbits 40 --statebits 128         # 已知明文位能否定参
  infotheory.py --selftest
退出码: 0=预算充足可打 / 3=信息不足, 建议止损(与 budget.py 一致) / 1=输入错误
"""
from __future__ import annotations

import argparse
import math
import sys

# 判定线：所需轮数 > 预算 × 该倍率 时视为"武器不足"
FEASIBLE_RATIO = 1.0


def bits_per_query(candidates: int, noisy: bool = True) -> float:
    """k 选 1 -> log2(k) bit；若只有一个真值且带噪，有效信息就是 log2(k)。"""
    if candidates <= 1:
        return 0.0
    return math.log2(candidates)


def crc(keybits: int, candidates: int, queries: int, safety: float = 1.15) -> dict:
    per = bits_per_query(candidates)
    need_raw = keybits / per if per else float("inf")
    need = need_raw * safety                      # 解线性组需要的冗余
    feasible = queries >= need
    return {
        "kind": "crc-linear",
        "keybits": keybits,
        "bits_per_query": round(per, 3),
        "need_queries": round(need, 1),
        "budget": queries,
        "ratio": round(queries / need, 2) if need else float("inf"),
        "feasible": feasible,
        "advice": _crc_advice(feasible, per, keybits, need, queries),
    }


def _crc_advice(feasible: bool, per: float, keybits: int, need: float, queries: int) -> str:
    if feasible:
        return (f"信息量足够：每轮 {per:.2f} bit × {queries} 轮 ≈ {per*queries:.0f} bit "
                f"≥ 密钥 {keybits} bit。可直接建 GF(2) 线性组，构造成 "
                f"{int(need)} 行后解方程。")
    short = need - queries
    return (f"信息量不足：还差 {short:.0f} 轮（{short/per:.0f} 次查询）。三条路——"
            f"① 找更强的泄漏（别的输出位/别的端点）；② 降低有效维度（密钥是否可分段恢复）；"
            f"③ 换攻击面（如题面给了密文，先试 'key 是否可重生成'）。"
            f"若三条都不成立，按 budget.py 记 stall 并止损。")


def nonce(poollog2: float, samples: int, need_collision: bool = True) -> dict:
    """生日界：N 个可能值里，采样 n 个出现碰撞的期望 n ≈ sqrt(pi*N/2) ≈ 1.25*2^(bits/2)。"""
    root = 2 ** (poollog2 / 2)
    need = 1.2533 * root if need_collision else root
    feasible = samples >= need
    return {
        "kind": "nonce-birthday",
        "pool_bits": poollog2,
        "need_samples": round(need),
        "budget": samples,
        "ratio": round(samples / need, 3),
        "feasible": feasible,
        "advice": (f"池子 2^{poollog2:g} → 生日界约需 {need:.0f} 个样本；"
                   + ("预算够，做碰撞即可。" if feasible else
                      f"还差 {need-samples:.0f} 个。若能批量采（一次连接多个请求）就采；"
                      f"若池子实际是 2^128（bits>64），本路直接判死。")
                   + " 注意: 池子大小必须先**实测估计**（重复率/计数器行为），不能凭题面假设。"),
    }


def lcg(knownbits: int, statebits: int, streams: int = 2) -> dict:
    """已知明文位 vs LCG 未知参数量。低位优先: 解出低 k bit 参数只需 k bit 已知信息。"""
    unknown = statebits * 3 * streams      # 每条流 M,A,C 各 statebits
    feasible_low = knownbits >= 16          # 低位逐层解的最低要求
    return {
        "kind": "lcg-bitwise",
        "known_bits": knownbits,
        "unknown_params_bits": unknown,
        "feasible": feasible_low,
        "advice": ("可以从**低位**起逐层解参数（模 2^k 只需 k bit 已知信息），16 bit 就够启动。"
                   if feasible_low else
                   "已知位不足 16 bit：先找已知明文（flag 格式/协议头/已知回显）。"),
        "note": f"整参数直接格攻击需要 {unknown} bit 已知信息，通常不可行 —— 别走这条路。",
    }


def render(r: dict) -> str:
    print(f"== {r['kind']} ==")
    for k, v in r.items():
        if k in ("kind", "advice", "note"):
            continue
        print(f"  {k:14} {v}")
    print(f"  判定          {'可行' if r['feasible'] else '不可行/武器不足'}")
    print(f"  → {r['advice']}")
    if r.get("note"):
        print(f"  注: {r['note']}")
    return 0 if r["feasible"] else 3


def selftest() -> int:
    fails = []

    # 1) g-38 实际情形: 512 bit 密钥, 13 选 1, 约 200 次查询
    r = crc(512, 13, 200)
    if not r["feasible"]:
        fails.append("crc: g-38 的 200 次查询应该判可行")
    # 512 / log2(13)=3.7004 = 138.4, ×1.15 安全系数 = 159.1
    if not (150 < r["need_queries"] < 165):
        fails.append(f"crc: 需要轮数应约 159, 实得 {r['need_queries']}")

    # 2) g-01 情形: 噪声更多(候选更多) + 查询更少 -> 必须判不可行
    r2 = crc(512, 64, 60)
    if r2["feasible"]:
        fails.append("crc: 64 选 1 且仅 60 次查询必须判不可行")
    if r2["ratio"] >= 1:
        fails.append("crc: 不足情形的 ratio 应 < 1")

    # 3) 边界: 恰好够时不得误判为不足
    need = math.ceil(512 / math.log2(13) * 1.15)
    if not crc(512, 13, need + 5)["feasible"]:
        fails.append("crc: 预算略高于需求时应判可行")

    # 4) nonce: 2^32 池, 1000 样本 -> 需要约 8.3 万, 判不足
    r3 = nonce(32, 1000)
    if r3["feasible"]:
        fails.append("nonce: 2^32 池用 1000 样本必须判不足")
    if not (80000 < r3["need_samples"] < 87000):
        fails.append(f"nonce: 生日界应约 8.3 万, 实得 {r3['need_samples']}")
    # 5) nonce: 2^16 池, 1000 样本 -> 够
    if not nonce(16, 1000)["feasible"]:
        fails.append("nonce: 2^16 池用 1000 样本应判可行")
    # 6) nonce: 真 128 bit 池 -> 永不可行（判死纪律）
    if nonce(128, 10**9)["feasible"]:
        fails.append("nonce: 2^128 池再多样本也应判不可行")

    # 7) lcg: 已知 40 bit(flag 前缀 5 字符) 可行；0 bit 不可行
    if not lcg(40, 128)["feasible"]:
        fails.append("lcg: 40 bit 已知信息应判可行")
    if lcg(0, 128)["feasible"]:
        fails.append("lcg: 无已知信息应判不可行")

    # 8) 退出码契约: 不可行 -> 3（与 budget.py 的止损码一致）
    class _Cap:
        def __init__(self): self.s = 0
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc_bad = render(r2)
        rc_ok = render(r)
    if rc_bad != 3:
        fails.append(f"render: 不可行应返回 3, 实得 {rc_bad}")
    if rc_ok != 0:
        fails.append(f"render: 可行应返回 0, 实得 {rc_ok}")

    if fails:
        for f in fails:
            print("  FAIL", f)
        print(f"[selftest] {len(fails)} 项失败")
        return 1
    print("[selftest] 全部通过 (CRC 线性 / 生日界 / LCG 低位 / 退出码契约)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="信息率可行性闸门")
    sub = ap.add_subparsers(dest="cmd")
    c = sub.add_parser("crc"); c.add_argument("--keybits", type=int, required=True)
    c.add_argument("--candidates", type=int, required=True)
    c.add_argument("--queries", type=int, required=True)
    n = sub.add_parser("nonce"); n.add_argument("--poollog2", type=float, required=True)
    n.add_argument("--samples", type=int, required=True)
    l = sub.add_parser("lcg"); l.add_argument("--knownbits", type=int, required=True)
    l.add_argument("--statebits", type=int, default=128)
    l.add_argument("--streams", type=int, default=2)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    if a.cmd == "crc":
        return render(crc(a.keybits, a.candidates, a.queries))
    if a.cmd == "nonce":
        return render(nonce(a.poollog2, a.samples))
    if a.cmd == "lcg":
        return render(lcg(a.knownbits, a.statebits, a.streams))
    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
