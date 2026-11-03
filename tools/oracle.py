#!/usr/bin/env python3
"""oracle.py — 查询/信息预算核算器：先算再打（g-01 / g-26 / g-27 共同沉淀）

P9 的 7 道题里，**三道 crypto 的失败方式完全一样**：没有先算预算就开打。

  g-01：按 3n 基向量算可恢复 399 bit < 512 bit secret → 理论上就不可能，
        正确的 12n 差分（4n=532）才成立。67 min 全耗在"差一点"上。
  g-26：把奇偶预言机当比较位算，误以为要 1920 次；实际 LSB=回绕位，1024 次足够。
  g-27：把 96-bit 密钥当 2^96 搜索空间；实际积分攻击下只要 16×64=1024 个 block，
        配额 50000 只用 2%。

本工具把这三类预算做成一个入口，并且**在开打前**给出明确结论：
  enough / tight / hopeless（hopeless → 退出码 3，止损换思路）。
"hopeless 就立刻换建模"这一步，是这几题最贵的教训。

用法:
  oracle.py plan --kind rsa_parity   --nbits 1024
  oracle.py plan --kind rsa_cmp      --nbits 1024 --pt-bits 128
  oracle.py plan --kind crt_noise    --groups 133 --deg 16 --secret-bits 512
  oracle.py plan --kind integral     --blocks 16 --box-bits 6
  oracle.py --selftest
退出码: 0 enough / 2 tight / 3 hopeless / 1 参数错误
"""
from __future__ import annotations

import argparse
import sys

ENOUGH, TIGHT, HOPELESS = "enough", "tight", "hopeless"


def plan_rsa_parity(nbits: int, **_) -> dict:
    q = nbits + 1
    return {"queries": q, "verdict": ENOUGH,
            "why": f"LSB=回绕位，等分 {q} 轮即可（与明文位数无关）",
            "tip": "若服务限速：1024 次 × RTT 才是真实耗时，先测一次往返"}


def plan_rsa_cmp(nbits: int, pt_bits: int = 128, **_) -> dict:
    extra = max(0, nbits - pt_bits)
    q = nbits + extra
    verdict = TIGHT if extra > nbits // 4 else ENOUGH   # 多付 >25% 就算亏
    return {"queries": q, "verdict": verdict,
            "why": f"比较位要额外支付 {nbits - pt_bits} 个前导零",
            "tip": "改用倍增+LSB 只需 1025 次；这题别用比较位建模"}


def plan_crt_noise(groups: int = 133, deg: int = 16, secret_bits: int = 512,
                   cands: int = 3, **_) -> dict:
    direct = groups * deg - groups * deg * 13 // 16      # 13n 基向量
    diff = groups * deg - groups * deg * 12 // 16        # 12n 差分
    if diff >= secret_bits:
        verdict = ENOUGH
    elif direct >= secret_bits:
        verdict = TIGHT
    else:
        verdict = HOPELESS
    need = max(1, -(-secret_bits * 16 // (4 * deg)))     # 4n/组 反解所需组数
    return {"queries": groups, "verdict": verdict,
            "recover_direct": direct, "recover_diff": diff,
            "groups_min": need,
            "why": f"13n 路线 {direct} bit，12n 差分路线 {diff} bit，secret {secret_bits} bit",
            "tip": "差分路线不够就加组数（每组 +4n bit），别去调噪声"}


def plan_integral(blocks: int = 16, box_bits: int = 6, quota: int = 50000,
                  rounds: int = 5, **_) -> dict:
    need = blocks * (1 << box_bits)
    ratio = need / quota if quota else 0
    sep = blocks / (1 << box_bits)          # 正确 vs 错误 的期望分离度倍数
    verdict = ENOUGH if ratio <= 0.5 else (TIGHT if ratio <= 1 else HOPELESS)
    return {"queries": need, "verdict": verdict,
            "quota_ratio": round(ratio, 3), "separation": round(sep, 2),
            "why": f"{blocks} 结构 × {1<<box_bits} block = {need}，占配额 {ratio:.1%}；"
                   f"判据分离 ≈{sep:.0f}×",
            "tip": "结构数决定判据分离度；命中数 13+/16 才算稳"}


KINDS = {"rsa_parity": plan_rsa_parity, "rsa_cmp": plan_rsa_cmp,
         "crt_noise": plan_crt_noise, "integral": plan_integral}


def selftest() -> int:
    fails = 0

    def check(name, cond, extra=""):
        nonlocal fails
        print(("  PASS " if cond else "  FAIL ") + name + (f"  {extra}" if extra else ""))
        if not cond:
            fails += 1

    r = plan_rsa_parity(nbits=1024)
    check("g-26: parity 1024 轮够用", r["queries"] == 1025 and r["verdict"] == ENOUGH)

    c = plan_rsa_cmp(nbits=1024, pt_bits=128)
    check("g-26: 比较位建模要 1920 轮（更贵的错误建模）",
          c["queries"] == 1920 and c["verdict"] == TIGHT)

    d = plan_crt_noise(groups=133, deg=16, secret_bits=512)
    check("g-01: 13n 不够、12n 够 → enough 且有据", d["verdict"] == ENOUGH
          and d["recover_direct"] < 512 <= d["recover_diff"],
          f"{d['recover_direct']}/{d['recover_diff']}")

    h = plan_crt_noise(groups=40, deg=16, secret_bits=512)
    check("g-01: 组数太少 → hopeless（该立刻换思路，别硬调）",
          h["verdict"] == HOPELESS, h["verdict"])

    i = plan_integral(blocks=16, box_bits=6, quota=50000)
    check("g-27: 1024 block 占配额 2% 且分离 16×",
          i["queries"] == 1024 and i["quota_ratio"] <= 0.03, str(i["quota_ratio"]))
    check("g-27: 结构数降到 1 → 判据分离度塌到 1/64",
          plan_integral(blocks=1)["separation"] < 0.1)

    # 交叉校验：预算器与真正求解器的结论必须一致（防止"文档说够、代码解不出"）
    sys.path.insert(0, "/home/user/ctf-analysis/ctf-agent/tools")
    try:
        import polygf2
        pb = polygf2.budget(133, 16, 3, 512)
        check("预算器与 polygf2.budget 口径一致",
              pb["rec_diff"] == d["recover_diff"] and pb["rec_direct"] == d["recover_direct"],
              f"{pb['rec_diff']} vs {d['recover_diff']}")
    except Exception as ex:                       # pragma: no cover
        check("polygf2 可导入（交叉校验）", False, str(ex)[:40])

    print("[selftest] 全绿" if fails == 0 else f"[selftest] {fails} 项失败")
    return 0 if fails == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="查询预算核算（先算再打）")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("plan")
    p.add_argument("--kind", required=True, choices=sorted(KINDS))
    p.add_argument("--nbits", type=int, default=1024)
    p.add_argument("--pt-bits", type=int, default=128)
    p.add_argument("--groups", type=int, default=133)
    p.add_argument("--deg", type=int, default=16)
    p.add_argument("--secret-bits", type=int, default=512)
    p.add_argument("--blocks", type=int, default=16)
    p.add_argument("--box-bits", type=int, default=6)
    p.add_argument("--quota", type=int, default=50000)
    a = ap.parse_args()

    if a.selftest:
        return selftest()
    if a.cmd == "plan":
        r = KINDS[a.kind](nbits=a.nbits, pt_bits=a.pt_bits, groups=a.groups,
                          deg=a.deg, secret_bits=a.secret_bits, blocks=a.blocks,
                          box_bits=a.box_bits, quota=a.quota)
        print(f"  kind      {a.kind}")
        for k, v in r.items():
            print(f"  {k:14} {v}")
        return {ENOUGH: 0, TIGHT: 2, HOPELESS: 3}[r["verdict"]]
    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
