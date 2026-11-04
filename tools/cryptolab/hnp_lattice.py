#!/usr/bin/env python3
"""hnp_lattice —— 隐藏数问题(HNP)通用格求解器。

问题形态:模数 n 已知,m 为小未知数(m ≪ n),拿到一组乘法关系
    r_i · m mod n = β_i,且知道 β_i 的上界 2^bits_i
(上界来自侧信道或结构保证)。恢复 m。

典型来源:
  * RSA 解密 oracle 的 MSB/移位/清移位泄漏(端点只移一格 ⇒ 4^cnt 界);
  * 时间/错误侧信道给出的区间信息;
  * 任何"乘法掩码下的小秘密 + 区间约束"结构。

方法:标准 HNP 加权格 + LLL(fpylll);鲁棒性:drop-retry 阶梯——
个别关系上界虚高/误判时,从最紧的关系开始逐个/批量丢弃重试。

库:
    from hnp_lattice import solve_hnp
    m = solve_hnp(n, m_bits, relations, verify)
    # relations = [(r_i, bits_i)]  含义: r_i*m mod n < 2^bits_i
    # verify(cand) -> bool  最终确认回调,如 pow(cand, e, n) == c
CLI: --selftest 合成端到端(30 真关系 + 4 故意虚紧的假关系)。
"""
import argparse
import random


def _lll_rows(n, m_bits, rel):
    from fpylll import IntegerMatrix, LLL
    d = len(rel)
    Us = [b for _, b in rel]
    maxU = max(Us)
    W = [1 << (maxU - u) for u in Us]
    Wm = 1 << max(0, maxU - m_bits)
    B = IntegerMatrix(d + 1, d + 1)
    for i, (r, _) in enumerate(rel):
        B[i, i] = n * W[i]
        B[d, i] = r * W[i]
    B[d, d] = Wm
    LLL.reduction(B)
    return [[B[i, j] for j in range(d + 1)] for i in range(d + 1)], Wm


def _extract(rows, Wm, n, verify):
    cands = set()
    for row in rows:
        if row[-1] % Wm == 0:
            v = row[-1] // Wm
            cands.update([v, -v % n])
    rs = sorted(rows, key=lambda r: max(abs(x) for x in r))
    for i in range(min(10, len(rs))):
        for j in range(i, min(14, len(rs))):
            s = rs[i][-1] + rs[j][-1]
            if s % Wm == 0:
                cands.update([s // Wm, -(s // Wm) % n])
    for cand in cands:
        if 0 < cand < n and (verify is None or verify(cand)):
            return cand
    return None


def solve_hnp(n, m_bits, relations, verify=None, log=print):
    """relations = [(r, bits)]:每个关系断言 r*m mod n < 2^bits。返回 m 或 None。

    假关系(断言过紧)由 drop-retry 阶梯兜底:从声称最紧(=bits 最小)
    的关系开始丢弃——侧信道误判通常表现为"声称的界比真实更紧"。
    """
    rows, Wm = _lll_rows(n, m_bits, relations)
    m = _extract(rows, Wm, n, verify)
    if m is not None:
        return m
    log("[-] 直接提取失败,drop-retry 阶梯…")
    order = sorted(range(len(relations)), key=lambda i: relations[i][1])
    for drop in order[:10]:
        sub = [x for k, x in enumerate(relations) if k != drop]
        rows, Wm = _lll_rows(n, m_bits, sub)
        m = _extract(rows, Wm, n, verify)
        if m is not None:
            log("[-] 丢弃关系 #%d 后恢复" % drop)
            return m
    for k in (5, 10):
        sub = [x for i, x in enumerate(relations) if i not in set(order[:k])]
        rows, Wm = _lll_rows(n, m_bits, sub)
        m = _extract(rows, Wm, n, verify)
        if m is not None:
            log("[-] 丢弃最紧的 top-%d 关系后恢复" % k)
            return m
    return None


def selftest():
    try:                      # 依赖闸门：没装 fpylll 就如实 SKIP，而不是崩栈
        import fpylll  # noqa: F401
    except Exception as e:
        print(f"hnp_lattice selftest SKIP（缺 fpylll: {e}；装 pip install fpylll 后可跑）")
        return 0
    rng = random.Random(1234)
    n = rng.getrandbits(1024) | (1 << 1023) | 1  # 奇模数即可,格不要求素数
    e = 65537
    m = rng.getrandbits(128)
    assert __import__("math").gcd(m, n) == 1
    c = pow(m, e, n)
    verify = lambda x: pow(x, e, n) == c
    minv = pow(m, -1, n)

    # 真关系:β 构造为 ~600 bit(模拟侧信道只报"β 很小"的事件,
    # 每条信息量 = 1024-600 ≈ 424 bit),r = β·m^-1 mod n 保证断言成立
    rel = []
    while len(rel) < 30:
        tight = rng.randrange(560, 640)
        beta = rng.getrandbits(tight) | (1 << (tight - 1))
        r = beta * minv % n
        rel.append((r, beta.bit_length()))
    # 假关系:声称 550(比所有真界更紧 = 侧信道误报的典型形态)
    for _ in range(4):
        rel.append((rng.randrange(1, n), 550))
    rng.shuffle(rel)
    got = solve_hnp(n, 128, rel, verify)
    assert got == m, (got, m)
    print("hnp_lattice selftest PASS(30 真 + 4 假关系,drop-retry 鲁棒)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        selftest()
    else:
        print(__doc__)
