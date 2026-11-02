#!/usr/bin/env python3
"""gf2poly —— GF(2)[x] 多项式工具 + 带噪 oracle 攻击两族沉淀。

勿再手写第三遍。纯 Python int 位串表示(低开销场景已够,全解秒级);
大运算可换 flint(见 bootstrap wheels)。

用法:
  库:  from gf2poly import pmod, pmul, pinv, crt_idempotents, ...
  CLI: python3 gf2poly.py --selftest

带噪 CRC oracle 两板斧(见 skills/ctf-playbook/references/cipher-attacks.md §2):
  1) 退化模: g = h << (deg16 - deg h) ⇒ 真值低位恒 0(结构滤除 junk)
  2) λ-松弛: noisy_crt_recover(queries, secret_deg) 一函数解 13^n 组合
"""
import sys

# ---------- 基础算术(poly = int,bit i = x^i 系数) ----------

def pdeg(a):
    return a.bit_length() - 1


def pmod(a, b):
    db = pdeg(b)
    while a and pdeg(a) >= db:
        a ^= b << (pdeg(a) - db)
    return a


def pdiv(a, b):
    db = pdeg(b)
    q = 0
    while a and pdeg(a) >= db:
        d = pdeg(a) - db
        q |= 1 << d
        a ^= b << d
    return q, a


def pmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
    return r


def pinv(a, m):
    """a^-1 mod m(互素)。扩展欧几里得。"""
    r0, r1 = m, pmod(a, m)
    s0, s1 = 0, 1
    while r1:
        q = pdiv(r0, r1)[0]
        r0, r1 = r1, r0 ^ pmul(q, r1)
        s0, s1 = s1, s0 ^ pmul(q, s1)
    if r0 != 1:
        raise ValueError("not invertible")
    return pmod(s0, m)


def ppow(a, e, m):
    r = 1
    a = pmod(a, m)
    while e:
        if e & 1:
            r = pmul(r, a)
        a = pmul(a, a)
        e >>= 1
    return pmod(r, m)


def xinv_pow(e, g):
    """x^-e mod g(g 奇 ⇒ x 可逆)。"""
    return ppow(pinv(2, g), e, g)


def prot(x, n):
    """x 循环右移 n 位(限定 deg<96 类;通用按位)。"""
    L = x.bit_length()
    return ((x << (L - n)) | (x >> n)) & ((1 << L) - 1) if n else x


# ---------- 不可约多项式(Eratosthenes 风格筛法) ----------

def sieve_irreducibles(limit=1 << 17, lo=1 << 16, hi=1 << 17, count=None):
    isI = [True] * limit
    out = []
    for f in range(2, limit):
        if isI[f]:
            if lo <= f < hi:
                out.append(f)
                if count and len(out) >= count:
                    return out
            ls = [0]
            cur = f
            while cur < limit:
                ls = ls + [y ^ cur for y in ls]
                cur <<= 1
            for g in ls[2:]:
                if g < limit:
                    isI[g] = False
    return out


def is_irreducible(p):
    """朴素判定(小次数够用;大批量用 sieve_irreducibles)。"""
    return p >= 2 and _naive_irred(p)


def _naive_irred(p):
    d = pdeg(p)
    for e in range(1, d // 2 + 1):
        for q in range((1 << e) | 1, 1 << (e + 1), 2):
            if pmod(p, q) == 0:
                return False
    return True


# ---------- CRT ----------

def crt_idempotents(gs):
    """A_i ≡ 1 (mod g_i), ≡ 0 (mod g_j≠i)。"""
    M = 1
    for g in gs:
        M = pmul(M, g)
    As = []
    for g in gs:
        mi = pdiv(M, g)[0]
        inv = pinv(pmod(mi, g), g)
        As.append(pmod(pmul(mi, inv), M))
    return M, As


# ---------- 线性求解:XOR-子集(vectors) == rhs ----------

def lin_solve(vectors, rhs, verbose=False):
    """返回 λ bitmask 使 ⊕_{j∈λ} vectors[j] == rhs;无解返回 None。
    核向量不改变组合 ⇒ 仿射解空间给出同一 ⊕ 结果(秩亏无害)。"""
    pivots = {}
    for j, v in enumerate(vectors):
        cur_v, cur_m = v, 1 << j
        while cur_v:
            p = cur_v.bit_length() - 1
            if p in pivots:
                pv, pm = pivots[p]
                cur_v ^= pv
                cur_m ^= pm
            else:
                pivots[p] = (cur_v, cur_m)
                break
    if verbose:
        print("[lin_solve] %d pivots / %d vectors" % (len(pivots), len(vectors)))
    cur_v, cur_m = rhs, 0
    while cur_v:
        p = cur_v.bit_length() - 1
        if p not in pivots:
            return None
        pv, pm = pivots[p]
        cur_v ^= pv
        cur_m ^= pm
    return cur_m


# ---------- 带噪 CRT 攻击(λ-松弛线性化) ----------

def noisy_crt_recover(queries, secret_deg, shift=0, verbose=True):
    """queries: [(g, [候选...])](候选= (secret*x^shift) mod g 的 16-bit 值)。
    λ-松弛线性化恢复 secret(deg < secret_deg)。shift: CRC 的 msg<<shift。
    计数条件: 16n - secret_deg > (k-1)*n。返回 secret 或 None。"""
    n = len(queries)
    M, As = crt_idempotents([g for g, _ in queries])
    C = 0
    Ds = []
    for idx, (g, cands) in enumerate(queries):
        cs = [pmod(pmul(c, xinv_pow(shift, g)), g) for c in cands]
        c0 = cs[0]
        C ^= pmod(pmul(c0, As[idx]), M)
        for j in range(1, len(cs)):
            d = cs[j] ^ c0
            if d:
                Ds.append(pmod(pmul(d, As[idx]), M))
    LO, HI = secret_deg, pdeg(M)
    mask = (1 << (HI - LO)) - 1
    vecs = [(D >> LO) & mask for D in Ds]
    rhs = (C >> LO) & mask
    if verbose:
        print("[noisy-crt] n=%d unknowns=%d eqs=%d margin=%d"
              % (n, len(vecs), HI - LO, HI - LO - len(vecs)))
    lam = lin_solve(vecs, rhs, verbose=verbose)
    if lam is None:
        return None
    full = C
    j = 0
    while lam:
        if lam & 1:
            full ^= Ds[j]
        lam >>= 1
        j += 1
    if pdeg(full) >= secret_deg:
        return None
    return full


# ---------- 退化模攻击 ----------

def degenerate_g(h):
    """g = x^(16-deg h)·h(要求 h(0)=1,即 h 奇),真 CRC 值 =
    x^(16-deg h)·((secret·x^deg h) mod h) ⇒ 低 16-deg h 位恒 0。"""
    assert h & 1, "h must have nonzero constant term"
    t = pdeg(h)
    return h << (16 - t)


def structural_filter(cands, t):
    """保留低 16-t 位为 0 的候选(junk 滤除)。t = deg h。"""
    mask = (1 << (16 - t)) - 1
    return [c for c in cands if (c & mask) == 0]


def crc16(msg, gen_poly):
    """与题面同款 CRC(消息多项式 mod gen_poly,再 <<16 的余数)。"""
    msglen = msg.bit_length()
    msg <<= 16
    for i in range(msglen - 1, -1, -1):
        if (msg >> (i + 16)) & 1:
            msg ^= (gen_poly << i)
    return msg


# ---------- selftest ----------

def selftest():
    import secrets, random
    # 算术对拍
    for _ in range(200):
        a, b = random.randrange(1, 1 << 64), random.randrange(1, 1 << 16)
        q, r = pdiv(a, b)
        assert pmul(q, b) ^ r == a
        assert pdeg(r) < pdeg(b)
    for _ in range(50):
        m = random.randrange(1 << 15, 1 << 16) | 1
        a = random.randrange(1, m)
        try:
            inv = pinv(a, m)
        except ValueError:
            continue
        assert pmod(pmul(a, inv), m) == 1
    # 不可约筛:对拍朴素判定
    irr = sieve_irreducibles(1 << 12, 1 << 10, 1 << 12)
    naive = [p for p in range(1 << 10 | 1, 1 << 12, 2) if _naive_irred(p)]
    assert irr == naive, (len(irr), len(naive))
    print("[ok] arithmetic + sieve")

    # λ-松弛端到端(13 候选,132 查询)
    for trial in range(2):
        secret = secrets.randbits(512)
        gs = sieve_irreducibles(1 << 17, 1 << 16, 1 << 17, count=133)
        queries = []
        for g in gs[:132]:
            res = [secrets.randbits(16) for _ in range(13)]
            res[secrets.randbelow(13)] = crc16(secret, g)
            queries.append((g, res))
        rec = noisy_crt_recover(queries, 512, shift=16, verbose=False)
        assert rec == secret, "noisy CRT recovery failed"
        assert crc16(rec, gs[132]) is not None
    print("[ok] noisy_crt_recover (13-cand, n=132) x2")

    # 退化模端到端(3 候选)
    for trial in range(2):
        secret = secrets.randbits(512)
        hs = []
        for t in range(1, 10):  # deg 1..9, Σdeg=975 ≥ 512
            hs += [h for h in sieve_irreducibles(1 << (t + 1), 1 << t, 1 << (t + 1))
                   if h & 1]  # h(0)=1 才能做 x^-t 归一化(h=2 是 x,不可逆)
        M, R = 1, 0
        for h in hs:
            g = degenerate_g(h)
            res = [secrets.randbits(16) for _ in range(3)]
            res[secrets.randbelow(3)] = crc16(secret, g)
            cand = structural_filter(res, pdeg(h))
            if len(cand) != 1:
                continue  # 歧义跳过,冗余足够
            u = cand[0] >> (16 - pdeg(h))
            r_h = pmod(pmul(u, pinv(ppow(2, pdeg(h), h), h)), h)  # u·x^-t mod h
            minv = pinv(pmod(M, h), h)
            R ^= pmul(M, pmod(pmul(r_h ^ pmod(R, h), minv), h))
            M = pmul(M, h)
        assert pdeg(M) >= 512, "insufficient modulus"
        assert R == secret, "degenerate recovery failed"
    print("[ok] degenerate-mod recovery (3-cand) x2")
    print("gf2poly selftest ALL PASS")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        print(__doc__)
