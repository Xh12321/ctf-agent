#!/usr/bin/env python3
"""csidh —— 纯 python CSIDH 群作用库 + 小密钥空间恢复。

不依赖 Sage:F_{p^2} 算术、短 Weierstrass 群律、Vélu **构造式**求同源
(phi(P) = P + Σ_{Q∈ker*} ((P+Q) − Q),codomain 由两个像点解线性方程
并多点验证)——公式无需记忆,正确性由 selftest 全套断言。

攻击能力:CSIDH 类题密钥空间被实现缩水时(去重/裁剪/范围限制,
security_level 按多重集计数而群作用按集合去重之类),实际空间
11^|S| 级别 ⇒ 直接枚举 [v]E0 匹配公钥 j-invariant 恢复密钥。

库:
    S, P, p = find_prime_set(4, 150)     # 最小可用素数集(p=4·Πl−1)
    ab = action(E0_SHORT, v, S, p, rng)  # 确定性群作用
    recover via enum_all(S, p, rng, lo, hi) 匹配 j
CLI: --selftest(群律/超奇异/Vélu 同态/交换性 + 小密钥恢复端到端)
"""
import random
import itertools

# ---------------- F_{p^2} = F_p[i], i^2 = -1 ----------------

def f2_add(x, y, p): return ((x[0] + y[0]) % p, (x[1] + y[1]) % p)
def f2_sub(x, y, p): return ((x[0] - y[0]) % p, (x[1] - y[1]) % p)
def f2_neg(x, p): return ((-x[0]) % p, (-x[1]) % p)
def f2_mul(x, y, p):
    a, b = x; c, d = y
    return ((a * c - b * d) % p, (a * d + b * c) % p)
def f2_sq(x, p): return f2_mul(x, x, p)
def f2_inv(x, p):
    a, b = x
    n = pow(a * a + b * b, -1, p)
    return (a * n % p, (-b * n) % p)
def f2_div(x, y, p): return f2_mul(x, f2_inv(y, p), p)
def f2_scal(k, x, p): return (k * x[0] % p, k * x[1] % p)
def f2_eq(x, y): return x[0] == y[0] and x[1] == y[1]

# ---------------- short Weierstrass y^2 = x^3 + a x + b over F_{p^2} ----------------

def pt_add(P, Q, a, p):
    if P is None: return Q
    if Q is None: return P
    x1, y1 = P; x2, y2 = Q
    if f2_eq(x1, x2):
        if f2_eq(y1, f2_neg(y2, p)):
            return None
        num = f2_add(f2_scal(3, f2_sq(x1, p), p), (a, 0), p)   # 3x^2 + a
        den = f2_scal(2, y1, p)
        lam = f2_div(num, den, p)
        x3 = f2_sub(f2_sq(lam, p), f2_scal(2, x1, p), p)
        y3 = f2_sub(f2_mul(lam, f2_sub(x1, x3, p), p), y1, p)
        return (x3, y3)
    lam = f2_div(f2_sub(y2, y1, p), f2_sub(x2, x1, p), p)
    x3 = f2_sub(f2_sub(f2_sq(lam, p), x1, p), x2, p)
    y3 = f2_sub(f2_mul(lam, f2_sub(x1, x3, p), p), y1, p)
    return (x3, y3)

def pt_neg(P, p):
    if P is None: return None
    return (P[0], f2_neg(P[1], p))

def pt_mul(P, k, a, p):
    R = None
    while k:
        if k & 1:
            R = pt_add(R, P, a, p)
        P = pt_add(P, P, a, p)
        k >>= 1
    return R

def on_curve(P, a, b, p):
    if P is None: return True
    x, y = P
    return f2_eq(f2_sq(y, p), f2_add(f2_add(f2_mul(f2_sq(x, p), x, p), f2_scal(a, x, p), p), (b, 0), p))

def j_short(a, b, p):
    num = 1728 * 4 * a % p * a % p * a % p
    den = (4 * a % p * a % p * a % p + 27 * b % p * b % p) % p
    if den == 0: return None
    return num * pow(den, -1, p) % p

def j_mont(A, p):
    A2 = A * A % p
    den = (A2 - 4) % p
    if den == 0: return None
    return 256 * pow((A2 - 3) % p, 3, p) % p * pow(den, -1, p) % p

# ---------------- Velu by construction ----------------

def phi_eval(P, ker, a, p):
    """Velu construction: phi_x(P) = x_P + sum_Q (x_{P+Q} - x_Q)  [FIELD sums!],
    phi_y(P) = y_P + sum_Q (y_{P+Q} - y_Q); inner P+Q uses the group law on E.
    Returns image point (on the codomain E'), or None if image is O."""
    xP, yP = P
    X, Y = xP, yP
    for Q in ker:
        PQ = pt_add(P, Q, a, p)
        if PQ is None:
            return None  # P in kernel -> maps to O
        X = f2_add(X, f2_sub(PQ[0], Q[0], p), p)
        Y = f2_add(Y, f2_sub(PQ[1], Q[1], p), p)
    return (X, Y)

def codomain(ker, a, b, p, rng):
    """solve E': y^2 = x^3 + a'x + b' from two phi-images; verify on two more."""
    imgs = []
    tries = 0
    while len(imgs) < 4 and tries < 200:
        tries += 1
        P = sample_pt(a, b, p, rng, 1 if rng.random() < .5 else -1)
        if P is None: continue
        R = phi_eval(P, ker, a, p)
        if R is None: continue
        if any(f2_eq(R[0], I[0]) for I in imgs): continue
        if R[0] == (0, 0): continue
        imgs.append(R)
    if len(imgs) < 2:
        raise RuntimeError('codomain: not enough images')
    (X1, Y1), (X2, Y2) = imgs[0], imgs[1]
    W1 = f2_sub(f2_sq(Y1, p), f2_mul(f2_sq(X1, p), X1, p), p)
    W2 = f2_sub(f2_sq(Y2, p), f2_mul(f2_sq(X2, p), X2, p), p)
    dX = f2_sub(X1, X2, p)
    if f2_eq(dX, (0, 0)):
        raise RuntimeError('degenerate')
    ap = f2_div(f2_sub(W1, W2, p), dX, p)
    bp = f2_sub(W1, f2_mul(ap, X1, p), p)
    if ap[1] != 0 or bp[1] != 0:
        raise RuntimeError('codomain not over F_p')
    ap, bp = ap[0], bp[0]
    for I in imgs[2:]:
        if not on_curve(I, ap, bp, p):
            raise RuntimeError('image not on solved codomain')
    return ap, bp

def sample_pt(a, b, p, rng, direction):
    """point with X in F_p and Y in F_p (+1) or i*F_p (-1) on y^2=x^3+ax+b"""
    while True:
        X = rng.randrange(1, p)
        u = (X * X % p * X + a * X + b) % p
        if u == 0: continue
        chi = pow(u, (p - 1) // 2, p)
        if direction > 0 and chi != 1: continue
        if direction < 0 and chi != p - 1: continue
        if chi == 1:
            Y = (pow(u, (p + 1) // 4, p), 0)
        else:
            Y = (0, pow((-u) % p, (p + 1) // 4, p))
        return ((X, 0), Y)

def iso_step(ab, l, p, rng, direction):
    """one l-isogeny step; returns new (a, b)."""
    a, b = ab
    while True:
        P = sample_pt(a, b, p, rng, direction)
        R = pt_mul(P, (p + 1) // l, a, p)
        if R is None: continue
        ker = []
        Q = R
        for _ in range(l - 1):
            ker.append(Q)
            Q = pt_add(Q, R, a, p)
        return codomain(ker, a, b, p, rng)

def action(ab0, es, S, p, rng):
    ab = ab0
    for l, e in zip(S, es):
        for _ in range(abs(e)):
            ab = iso_step(ab, l, p, rng, 1 if e > 0 else -1)
    return ab

# ---------------- point counting (self-test) ----------------

def count_short(a, b, p):
    cnt = 1
    for x in range(p):
        u = (x * x % p * x + a * x + b) % p
        if u == 0: cnt += 1
        elif pow(u, (p - 1) // 2, p) == 1: cnt += 2
    return cnt

# ---------------- prime set search ----------------

def find_prime_set(n_primes=4, max_prime=150):
    from sympy import isprime, primerange
    ps = list(primerange(3, max_prime))
    best = None
    for combo in itertools.combinations(ps, n_primes):
        P = 1
        for l in combo: P *= l
        p = 4 * P - 1
        if isprime(p):
            if best is None or p < best[2]:
                best = (list(combo), P, p)
    return best

E0_SHORT = (1, 0)   # Montgomery A=0 -> short Weierstrass

# ---------------- DFS enumeration of all [v]E0 ----------------

def enum_all(S, p, rng, lo=-5, hi=5):
    """returns list of (v, j) for all v in [lo,hi]^len(S) (DFS, incremental)."""
    out = []
    n = len(S)

    def children(ab, l):
        res = {}
        cur = ab
        for _ in range(-lo):
            cur = iso_step(cur, l, p, rng, -1)
        res[lo] = cur
        for e in range(lo + 1, 0):
            cur = iso_step(cur, l, p, rng, +1)
            res[e] = cur
        res[0] = ab
        cur = ab
        for e in range(1, hi + 1):
            cur = iso_step(cur, l, p, rng, +1)
            res[e] = cur
        return res

    def rec(ab, idx, vec):
        if idx == n:
            out.append((tuple(vec), j_short(ab[0], ab[1], p)))
            return
        ch = children(ab, S[idx])
        for e in range(lo, hi + 1):
            rec(ch[e], idx + 1, vec + [e])

    rec(E0_SHORT, 0, [])
    return out

# ---------------- self tests ----------------

def self_test(S, p):
    rng = random.Random(1234)
    assert p % 4 == 3 and (p + 1) % 4 == 0
    for l in S:
        assert (p + 1) % l == 0 and (p + 1) % (l * l) != 0
    print(f"[T] S={S} p={p}")
    # group law sanity
    a, b = E0_SHORT
    for _ in range(20):
        P = sample_pt(a, b, p, rng, 1)
        Q = sample_pt(a, b, p, rng, 1)
        R = sample_pt(a, b, p, rng, 1)
        assert on_curve(P, a, b, p)
        L = pt_add(pt_add(P, Q, a, p), R, a, p)
        Rr = pt_add(P, pt_add(Q, R, a, p), a, p)
        assert (L is None) == (Rr is None) and (L is None or L == Rr), 'assoc failed'
    print("[T] group law associative: OK")
    assert count_short(a, b, p) == p + 1, f"#E0={count_short(a,b,p)}"
    print(f"[T] #E0(F_p) = {p+1}: OK")
    # random walks stay supersingular
    for _ in range(5):
        ab = E0_SHORT
        for _ in range(5):
            l = S[rng.randrange(len(S))]
            d = 1 if rng.random() < .5 else -1
            ab = iso_step(ab, l, p, rng, d)
        assert count_short(ab[0], ab[1], p) == p + 1, 'walk left supersingular set'
    print("[T] random walks supersingular: OK")
    # determinism
    v = (2, -3, 1, 4)
    A1 = action(E0_SHORT, v, S, p, random.Random(7))
    A2 = action(E0_SHORT, v, S, p, random.Random(99))
    assert A1 == A2, 'non-deterministic'
    print(f"[T] deterministic: OK ({A1})")
    # commutativity via j
    v1, v2 = (1, 2, -1, 0), (0, -1, 2, 3)
    j1 = j_short(*action(E0_SHORT, tuple(x + y for x, y in zip(v1, v2)), S, p, rng), p)
    j2 = j_short(*action(action(E0_SHORT, v1, S, p, rng), v2, S, p, rng), p)
    assert j1 == j2, 'not commutative'
    print("[T] commutative: OK")
    # velu: kernel killed + homomorphism + j actually moves
    ab = E0_SHORT
    a, b = ab
    while True:
        P = sample_pt(a, b, p, rng, 1)
        R = pt_mul(P, (p + 1) // S[0], a, p)
        if R is not None: break
    ker = [pt_mul(R, i, a, p) for i in range(1, S[0])]
    assert phi_eval(R, ker, a, p) is None, 'kernel not killed'
    a2, b2 = codomain(ker, a, b, p, rng)
    assert count_short(a2, b2, p) == p + 1, 'codomain not supersingular'
    assert j_short(a2, b2, p) != j_short(a, b, p), 'codomain j unchanged?!'
    ok = 0
    for _ in range(15):
        P1 = sample_pt(a, b, p, rng, 1); P2 = sample_pt(a, b, p, rng, 1)
        I1, I2 = phi_eval(P1, ker, a, p), phi_eval(P2, ker, a, p)
        if I1 is None or I2 is None: continue
        P12 = pt_add(P1, P2, a, p)
        if P12 is None: continue
        I12 = phi_eval(P12, ker, a, p)
        if I12 is None: continue
        rhs = pt_add(I1, I2, a2, p)
        assert rhs is not None
        assert I12 == rhs, 'homomorphism FAILED'
        ok += 1
    assert ok >= 3, 'too few homomorphism samples'
    print(f"[T] velu kernel-killed / supersingular codomain / j moves / homomorphism ({ok} samples): OK")




# ---------------- 小密钥空间恢复(攻击面) ----------------

def recover_small_key(pub_ab, S, p, rng, lo=-5, hi=5):
    """公钥 pub_ab = action(E0, v, S, p, ·) 且 |v_i| ≤ hi 时,枚举恢复 v。

    返回满足 j(action(E0, v)) == j(pub_ab) 的向量(可能与原 v 不同但
    同 j,对 CTF 足够);找不到返回 None。
    """
    tgt = j_short(pub_ab[0], pub_ab[1], p)
    for v, j in enum_all(S, p, rng, lo, hi):
        if j == tgt:
            return v
    return None


def _selftest():
    rng = random.Random(1234)
    S, P, p = find_prime_set(4, 150)
    self_test(S, p)                       # 数学正确性全套
    # 小密钥恢复端到端(攻击能力)
    v_true = tuple(rng.randrange(-3, 4) for _ in S)
    pub = action(E0_SHORT, v_true, S, p, random.Random(7))
    got = recover_small_key(pub, S, p, random.Random(7), lo=-3, hi=3)
    assert got is not None, "枚举未命中"
    j_got = j_short(*action(E0_SHORT, got, S, p, random.Random(7)), p)
    assert j_got == j_short(pub[0], pub[1], p), "恢复的 v 与公钥 j 不符"
    print("小密钥空间恢复: v_true=%s -> 恢复 v=%s(j 匹配) OK" % (v_true, got))
    print("csidh selftest PASS(群作用正确性 + 小密钥恢复端到端)")


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        _selftest()
    else:
        print(__doc__)
