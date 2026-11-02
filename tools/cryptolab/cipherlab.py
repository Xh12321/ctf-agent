#!/usr/bin/env python3
"""cipherlab —— 黑盒密码结构自动分析:先测结构,再谈攻击。

动机(实战教训):分离性→非仿射→GF(2^8) 数乘掩码 这条推导链手工走了两轮,
其中手写 GF(2) 消元还出过 off-by-one 差点带偏结论。本工具把整条链一次跑完,
数学原语全部过 selftest(随机已知结构回填验证)。

用法:
  python3 <REPO>/tools/cryptolab/cipherlab.py analyze --pairs pairs.json
      # pairs.json = [[in_hex, out_hex], ...](如 [nonce_hex, ct_hex])
  python3 <REPO>/tools/cryptolab/cipherlab.py analyze --records s.jsonl \
      --nonce-key nonce --ct-key ct      # query.py 采样落盘格式
  python3 <REPO>/tools/cryptolab/cipherlab.py analyze ... --out result.json
  python3 <REPO>/tools/cryptolab/cipherlab.py --selftest

分析电池(自动全跑,按证据链输出):
  1) 长度模型(in/out 字节关系)
  2) 分离性与块周期:全样本对 XOR 周期检测 → 块长 B;KS(b,p)=A(b,p)⊕B(n,p)
  3) A(b) 的 GF(2^8) 数乘掩码拟合:A(b,p)=w_b·mask[p](跨 b 一致,输出
     mask 与 w_b 序列/比值;比值恒定 ⇒ 可外推)
  4) B(n) 的 GF(2) 仿射拟合:逐输出位高斯消元;消元矛盾 或 留出集不符
     ⇒ 判非仿射(双保险,不再被实现 bug 骗)
  5) 结论 + 固定决策树的下一步建议
"""
import argparse
import hashlib
import json
import os
import random
import sys

# ---------------- GF(2^8)(AES 多项式 x^8+x^4+x^3+x+1) ----------------


def xtime(a):
    a <<= 1
    return (a ^ 0x1B) & 0xFF if a & 0x100 else a


def gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = xtime(a)
        b >>= 1
    return r


_INV = [0] * 256
for _a in range(1, 256):
    for _b in range(1, 256):
        if gmul(_a, _b) == 1:
            _INV[_a] = _b
            break


def gdiv(a, b):
    if b == 0:
        raise ZeroDivisionError("GF(2^8) 除 0")
    return gmul(a, _INV[b])


def pow_gf(a, e):
    r = 1
    for _ in range(e):
        r = gmul(r, a)
    return r


# ---------------- GF(2) 线性方程(位行高斯消元) ----------------

def gf2_solve(rows, rhs):
    """解 GF(2) 线性方程组。rows[i]=未知数位掩码, rhs[i]=0/1。
    返回 (status, sol, rank):status ∈ {'consistent','contradiction'};
    sol 仅 consistent 时给出(自由变量取 0)。RREF,增广位在最高位。
    已过随机回填测试(见 selftest)。"""
    nbits = max((r.bit_length() for r in rows), default=0)
    aug = [rows[i] | (rhs[i] << nbits) for i in range(len(rows))]
    pivots = []
    r = 0
    for c in range(nbits):
        pr = next((i for i in range(r, len(aug)) if (aug[i] >> c) & 1), None)
        if pr is None:
            continue
        aug[r], aug[pr] = aug[pr], aug[r]
        for i in range(len(aug)):
            if i != r and (aug[i] >> c) & 1:
                aug[i] ^= aug[r]
        pivots.append(c)
        r += 1
        if r == len(aug):
            break
    for i in range(r, len(aug)):
        if aug[i] == (1 << nbits):  # 0 = 1 矛盾
            return ("contradiction", None, len(pivots))
    sol = 0
    for row, c in zip(aug[:r], pivots):
        if (row >> nbits) & 1:
            sol |= 1 << c
    return ("consistent", sol, len(pivots))


def gf2_affine_fit(inputs, outputs, fit_ratio=0.8):
    """拟 outputs[k][p] 对输入位的 GF(2) 仿射关系(逐输出位独立解)。
    常数项作为额外未知数(位 nb)。前 fit_ratio 样本拟合,其余做留出验证。
    返回 {status: consistent|contradiction|heldout_fail, heldout_fail, sols}。"""
    nb = 8 * len(inputs[0])
    n = len(inputs)
    nfit = max(2, int(n * fit_ratio))
    ins_fit, ins_ho = inputs[:nfit], inputs[nfit:]
    outs_fit, outs_ho = outputs[:nfit], outputs[nfit:]
    rows = [int.from_bytes(i, "big") | (1 << nb) for i in ins_fit]
    statuses, sols = [], []
    for p in range(len(outputs[0])):
        for j in range(8):
            rhs = [(o[p] >> j) & 1 for o in outs_fit]
            st, sol, _rank = gf2_solve(rows, rhs)
            statuses.append(st)
            sols.append(sol)
    if "contradiction" in statuses:
        return {"status": "contradiction", "heldout_fail": 0, "sols": None}
    hf = 0
    for k, iv in enumerate(ins_ho):
        v = int.from_bytes(iv, "big") | (1 << nb)
        for p in range(len(outputs[0])):
            pred = 0
            for j in range(8):
                if bin(v & sols[p * 8 + j]).count("1") & 1:
                    pred |= 1 << j
            if pred != outs_ho[k][p]:
                hf += 1
                break
    return {"status": "consistent" if hf == 0 else "heldout_fail",
            "heldout_fail": hf, "sols": sols}


def gf2_affine_apply(in_bytes, sols, n_out):
    """用 gf2_affine_fit 的 sols 预测输出(32 字节内 nonce 均可)。"""
    nb = 8 * len(in_bytes)
    v = int.from_bytes(in_bytes, "big") | (1 << nb)
    out = bytearray(n_out)
    for p in range(n_out):
        for j in range(8):
            if bin(v & sols[p * 8 + j]).count("1") & 1:
                out[p] |= 1 << j
    return bytes(out)


# ---------------- 分离性 / 周期 / 掩码 ----------------

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def find_period(cts, min_b=4, max_b=64):
    """找块长 B:所有样本对 XOR 后呈周期 B(⇒ KS(b,p)=A(b,p)⊕B(n,p))。"""
    L = len(cts[0])
    if any(len(c) != L for c in cts):
        return None
    for B in range(min_b, min(max_b, L // 2) + 1):
        ok = True
        for i in range(len(cts)):
            for j in range(i + 1, len(cts)):
                x = xor(cts[i], cts[j])
                if any(x[p] != x[p + B] for p in range(L - B)):
                    ok = False
                    break
            if not ok:
                break
        if ok:
            return B
    return None


def extract_A(cts, B):
    """A(b,p)=ct[b*B+p]^ct[p](b=0 基准吸收进 B(n));跨样本一致性校验。"""
    L = len(cts[0])
    A = [bytes(cts[0][b * B + p] ^ cts[0][p] for p in range(B))
         for b in range(1, L // B)]
    for c in cts[1:]:
        for bi in range(1, L // B):
            acc = bytes(c[bi * B + p] ^ c[p] for p in range(B))
            if acc != A[bi - 1]:
                return None, bi
    return A, None


def fit_mask_scalar(A_blocks):
    """拟合 A(b,p)=w_b·mask[p](GF(2^8) 数乘,mask 跨 b 一致)。
    返回 (mask(锚点归一), w_list) 或 None。"""
    if len(A_blocks) < 2:
        return None
    B = len(A_blocks[0])
    for p0 in range(B):
        if any(ab[p0] == 0 for ab in A_blocks):
            continue
        mask, ok = [], True
        for p in range(B):
            vals = {gdiv(ab[p], ab[p0]) for ab in A_blocks}
            if len(vals) != 1:
                ok = False
                break
            mask.append(vals.pop())
        if ok and len(set(mask)) >= 2:
            return mask, [ab[p0] for ab in A_blocks]
    return None


# ---------------- 分析主流程 ----------------

def load_pairs(path):
    d = json.load(open(path))
    if isinstance(d, dict) and "pairs" in d:
        d = d["pairs"]
    return [(bytes.fromhex(a), bytes.fromhex(b)) for a, b in d]


def load_records(path, nonce_key, ct_key):
    pairs = []
    for line in open(path):
        r = json.loads(line)
        if r.get("kind") != "q" or ct_key not in r:
            continue
        n = r.get(nonce_key) or ("00" * 12)
        pairs.append((bytes.fromhex(n), bytes.fromhex(r[ct_key])))
    return pairs


def analyze(pairs):
    ins = [p[0] for p in pairs]
    outs = [p[1] for p in pairs]
    R = {"n_samples": len(pairs)}
    print(f"[*] 样本 {len(pairs)};in={len(ins[0])}B out={len(outs[0])}B")
    if len(set(map(len, outs))) > 1 or len(set(map(len, ins))) > 1:
        print("[-] 样本长度不一致:先固定输入长度重采")
        R["len_model"] = "unequal"
        return R
    print(f"[*] 长度模型:out/in = {len(outs[0])}/{len(ins[0])}"
          f" = {len(outs[0]) / max(1, len(ins[0])):.2f}")
    B = find_period(outs)
    R["block"] = B
    if B is None:
        print("[-] 未发现块周期/分离性(样本对 XOR 非周期)→ 非分离结构。"
              "下一步:输入语义校准(calib.py)、差分/代数攻击、搜原题")
        return R
    print(f"[+] 分离性成立:块长 B={B} ⇒ KS(b,p)=A(b,p)⊕B(n,p)")
    A, bad = extract_A(outs, B)
    if A is None:
        print(f"[-] A(b) 跨样本不一致(块 {bad})→ 模型不纯,谨慎")
        return R
    for b, a in enumerate(A, 1):
        print(f"    A({b}) = {a.hex()}")
    R["A"] = [a.hex() for a in A]
    ms = fit_mask_scalar(A)
    if ms:
        mask, ws = ms
        ratios = [gdiv(ws[i + 1], ws[i]) for i in range(len(ws) - 1)]
        print(f"[+] A(b,p)=w_b·mask[p] 成立:mask={bytes(mask).hex()}")
        print(f"    w 序列={[f'{w:02x}' for w in ws]}  比值={[f'{r:02x}' for r in ratios]}"
              + ("  ← 比值恒定 ⇒ w_b 几何序列,可外推!" if len(set(ratios)) == 1 else ""))
        R["mask"] = bytes(mask).hex()
        R["w"] = [f"{w:02x}" for w in ws]
    else:
        print("[-] A(b) 非 GF(2^8) 数乘掩码结构")
    Bn = [o[:B] for o in outs]
    need = int((8 * len(ins[0]) + 1) * 1.2)
    if len(pairs) < need:
        print(f"[!] 样本不足做 GF(2) 仿射拟合(需 ≳{need},现有 {len(pairs)})"
              f"→ query.py sample 补采后重跑")
        R["affine"] = "insufficient"
        return R
    fit = gf2_affine_fit(ins, Bn)
    st = fit["status"]
    R["affine"] = st
    if st == "consistent":
        print("[+] B(n) GF(2) 仿射成立!→ 解出线性部分,可预测任意 nonce"
              "(gf2_affine_apply)")
    else:
        why = ("消元矛盾" if st == "contradiction"
               else f"留出集 {fit['heldout_fail']} 样本不符")
        print(f"[-] B(n) 非 GF(2) 仿射({why})→ 存在非线性混淆(S-box/哈希类)。"
              "下一步:GF(2^8)/GF(2^4) nibble 级线性、低位数多项式、"
              "强指纹搜原题(题名/来源赛/独特 banner)")
    return R


# ---------------- selftest ----------------

def _synth(n_samples, B, affine_bn, seed=1):
    """合成已知结构密码:KS(b,p)=Bn(n,p) ⊕ w_b·mask[p],ct=4 块。"""
    rnd = random.Random(seed)
    mask = [rnd.choice([1, 1, 2, 3, 4, 5, 6, 7]) for _ in range(B)]
    mask[1] = 1
    w1, r = rnd.randrange(1, 256), rnd.randrange(1, 256)
    ws = [pow_gf(r, i) for i in range(4)]
    ws = [gmul(w1, w) for w in ws]
    coef = [rnd.randrange(1, 256) for _ in range(B)]
    ins, outs = [], []
    for _ in range(n_samples):
        nonce = rnd.randbytes(12)
        if affine_bn:  # Bn(p) = coef[p]·nonce[0] ^ const[p](仿射,确定性)
            bn = bytes(gmul(coef[p], nonce[0]) ^ (0x11 * p + 3 & 0xFF)
                       for p in range(B))
        else:          # 非线性:sha256
            bn = hashlib.sha256(nonce + b"salt").digest()[:B]
        ct = bytearray(bn)
        for b in range(1, 4):
            ct += bytes(bn[p] ^ gmul(ws[b - 1], mask[p]) for p in range(B))
        ins.append(nonce)
        outs.append(bytes(ct))
    return ins, outs, mask, ws, coef


def selftest():
    # GF(2^8) 已知值:AES 文档 gmul(0x57,0x83)=0xc1
    assert gmul(0x57, 0x83) == 0xC1, "gmul(0x57,0x83) 应为 0xc1"
    assert all(gmul(a, _INV[a]) == 1 for a in range(1, 256, 7))
    assert gdiv(0xC1, 0x83) == 0x57
    assert pow_gf(2, 3) == 8
    # GF(2) 解:随机仿射回填(含常数位)
    rnd = random.Random(7)
    for _ in range(5):
        nv = 40
        sol = rnd.getrandbits(nv + 1)
        rows = [rnd.getrandbits(nv) | (1 << nv) for _ in range(60)]
        rhs = [bin(rw & sol).count("1") & 1 for rw in rows]
        st, s, _ = gf2_solve(rows, rhs)
        assert st == "consistent" and s == sol, (st, hex(s), hex(sol))
    # GF(2) 矛盾检出
    st, _, _ = gf2_solve([0b11, 0b10, 0b01], [1, 1, 1])
    assert st == "contradiction", "非线性应出矛盾"
    # 全链:分离性/掩码/仿射(线性与非线性两型都验证)
    for affine, seed in ((True, 3), (False, 5)):
        ins, outs, mask, ws, coef = _synth(130, 16, affine, seed=seed)
        B = find_period(outs)
        assert B == 16, f"周期检测失败: {B}"
        A, bad = extract_A(outs, B)
        assert A is not None, f"A 不一致: 块 {bad}"
        ms = fit_mask_scalar(A)
        assert ms, "掩码拟合失败"
        m2, w2 = ms
        anchor = m2.index(1)
        assert all(m2[p] == gdiv(mask[p], mask[anchor]) for p in range(16)), \
            (m2, mask, anchor)
        fit = gf2_affine_fit(ins, [o[:16] for o in outs])
        if affine:
            assert fit["status"] == "consistent", fit["status"]
            # 预测任意 nonce 的 B(n)
            for t in range(3):
                nn = rnd.randbytes(12)
                want = bytes(gmul(coef[p], nn[0]) ^ (0x11 * p + 3 & 0xFF)
                             for p in range(16))
                got = gf2_affine_apply(nn, fit["sols"], 16)
                assert got == want, (got.hex(), want.hex())
        else:
            assert fit["status"] != "consistent", "非线性被误判仿射"
    print("cipherlab selftest: PASS(GF(2^8) 值/逆/幂、GF(2) 消元回填+矛盾检出、"
          "周期/分离/掩码/仿射/预测全链合成验证)")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["analyze"], nargs="?")
    ap.add_argument("--pairs")
    ap.add_argument("--records")
    ap.add_argument("--nonce-key", default="nonce")
    ap.add_argument("--ct-key", default="ct")
    ap.add_argument("--out", help="结果 JSON 落盘")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.pairs:
        pairs = load_pairs(a.pairs)
    elif a.records:
        pairs = load_records(a.records, a.nonce_key, a.ct_key)
    else:
        ap.error("需要 --pairs 或 --records")
    R = analyze(pairs)
    if a.out:
        json.dump(R, open(a.out, "w"), ensure_ascii=False, indent=1)
        print(f"[*] 结果 → {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
