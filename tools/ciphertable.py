#!/usr/bin/env python3
"""ciphertable.py — "逐字节非线性层 ∘ 已知线性层" 分组密码的查表攻击（g-18 教训）

病根（实测代价 103 min 未通关）:
  当时把整个密码建模成 E(x) = Λ(SB(x⊕k0)) ⊕ k1（单 S 盒 + 线性层），
  于是尝试跨 query 恢复逐字节密钥。**模型是错的**:
  前 10 轮是 10 次 SubBytes + 10 次 AddRoundKey 的复合,每字节经过的不是
  一个 S 盒而是一条 10 层复合函数 f_i(·),再叠加一个固定常量 d_i。

正确模型:
  E(x) = L( F(x) ),  F(x)[i] = f_i(x[i]) ^ d_i
  其中 L 是**已知**线性层（ShiftRows/MixColumns 之类）。
  → 不需要恢复任何密钥: 逆掉 L 之后, 每个字节位置得到一个**独立的查表函数**。
  → 只要收集到足够多 (输入字节, 逆线性后的输出字节) 就填满 16 张表, 直接解密目标。

本工具做三件事:
  build  : 从 (明文, 密文keystream) 对填充 16 张表, 检测冲突（模型是否成立的判据）
  decrypt: 用表重建任意 block 的 keystream 并解出密文
  selftest: 本地按 g-18 的真实结构（10 轮逐字节 + 10 轮线性）建模并端到端验证

冲突检测是本工具的核心价值: 如果同一输入字节映射到两个不同输出,
说明"逐字节独立"不成立 → 模型错了, 立刻换方向（这就是我当时缺的那道闸门）。

用法:
  ciphertable.py selftest
  ciphertable.py build --pairs pairs.json [--rounds 10] [--out tables.json]
  ciphertable.py decrypt --tables tables.json --nonce <hex> --ct <hex>
退出码: 0 成功 / 1 模型不成立(有冲突) / 2 数据不足
"""
from __future__ import annotations

import argparse
import json
import sys

# ---------------- 线性层（AES 风格，g-18 用的就是这套） ----------------

def gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def mix_columns(b: bytearray) -> None:
    for i in range(4):
        c = i * 4
        v0, v1, v2, v3 = b[c], b[c + 1], b[c + 2], b[c + 3]
        b[c] = gmul(v0, 2) ^ gmul(v1, 3) ^ v2 ^ v3
        b[c + 1] = v0 ^ gmul(v1, 2) ^ gmul(v2, 3) ^ v3
        b[c + 2] = v0 ^ v1 ^ gmul(v2, 2) ^ gmul(v3, 3)
        b[c + 3] = gmul(v0, 3) ^ v1 ^ v2 ^ gmul(v3, 2)


def mix_columns_inv(b: bytearray) -> None:
    for i in range(4):
        c = i * 4
        v0, v1, v2, v3 = b[c], b[c + 1], b[c + 2], b[c + 3]
        b[c] = gmul(v0, 14) ^ gmul(v1, 11) ^ gmul(v2, 13) ^ gmul(v3, 9)
        b[c + 1] = gmul(v0, 9) ^ gmul(v1, 14) ^ gmul(v2, 11) ^ gmul(v3, 13)
        b[c + 2] = gmul(v0, 13) ^ gmul(v1, 9) ^ gmul(v2, 14) ^ gmul(v3, 11)
        b[c + 3] = gmul(v0, 11) ^ gmul(v1, 13) ^ gmul(v2, 9) ^ gmul(v3, 14)


def shift_rows(b: bytearray) -> None:
    b[1], b[5], b[9], b[13] = b[5], b[9], b[13], b[1]
    b[2], b[6], b[10], b[14] = b[10], b[14], b[2], b[6]
    b[3], b[7], b[11], b[15] = b[15], b[3], b[7], b[11]


def shift_rows_inv(b: bytearray) -> None:
    b[5], b[9], b[13], b[1] = b[1], b[5], b[9], b[13]
    b[10], b[14], b[2], b[6] = b[2], b[6], b[10], b[14]
    b[15], b[3], b[7], b[11] = b[3], b[7], b[11], b[15]


def apply_linear(b: bytearray, rounds: int) -> bytearray:
    b = bytearray(b)
    for _ in range(rounds):
        shift_rows(b)
        mix_columns(b)
    return b


def apply_linear_inv(b: bytearray, rounds: int) -> bytearray:
    b = bytearray(b)
    for _ in range(rounds):
        mix_columns_inv(b)
        shift_rows_inv(b)
    return b


# ---------------- 表构建 / 解密 ----------------

class TableError(Exception):
    pass


def add_pairs(tables, pairs, rounds: int = 10):
    """增量填表（避免每轮重建的 O(n²)）。返回冲突列表。"""
    conflicts = []
    for inp, ks in pairs:
        inv = apply_linear_inv(bytearray(ks), rounds)
        for i in range(16):
            k, v = inp[i], inv[i]
            if k in tables[i] and tables[i][k] != v:
                conflicts.append((i, k, tables[i][k], v))
            else:
                tables[i][k] = v
    return conflicts


def build_tables(pairs, rounds: int = 10, strict: bool = True):
    """pairs: [(input_block_16B, keystream_16B)] -> (tables, stats)

    逆掉线性层后, 每个位置 i 得到 f_i(x[i]) ^ d_i, d_i 与输入无关,
    所以表本身就吸收了 d_i —— 不需要单独求它（这是参考解的关键观察）。
    """
    tables = [dict() for _ in range(16)]
    conflicts = 0
    conflict_examples = []
    for inp, ks in pairs:
        if len(inp) != 16 or len(ks) != 16:
            raise TableError("block 必须是 16 字节")
        inv = apply_linear_inv(bytearray(ks), rounds)
        for i in range(16):
            k, v = inp[i], inv[i]
            if k in tables[i] and tables[i][k] != v:
                conflicts += 1
                if len(conflict_examples) < 3:
                    conflict_examples.append((i, k, tables[i][k], v))
                continue
            tables[i][k] = v
    stats = {
        "fills": [len(t) for t in tables],
        "min_fill": min(len(t) for t in tables),
        "conflicts": conflicts,
        "conflict_examples": conflict_examples,
        "model_ok": conflicts == 0,
    }
    if strict and conflicts:
        raise TableError(f"模型不成立: {conflicts} 处冲突 {conflict_examples[:2]}")
    return tables, stats


def keystream_from_tables(tables, block_input: bytes, rounds: int = 10) -> bytes | None:
    try:
        f = bytes(tables[i][block_input[i]] for i in range(16))
    except KeyError:
        return None
    return bytes(apply_linear(bytearray(f), rounds))


def decrypt_with_tables(tables, nonce: bytes, ct: bytes, ctr_be32: bool = True,
                        rounds: int = 10):
    """CTR: block i 的输入 = nonce || counter_be32(i)。返回明文或 None(表未填满)。"""
    out = b""
    nblocks = (len(ct) + 15) // 16
    missing = []
    for bi in range(nblocks):
        ctr = bi.to_bytes(4, "big") if ctr_be32 else bi.to_bytes(4, "little")
        ks = keystream_from_tables(tables, nonce + ctr, rounds)
        if ks is None:
            missing.append(bi)
            continue
        chunk = ct[bi * 16:(bi + 1) * 16]
        out += bytes(c ^ k for c, k in zip(chunk, ks))
    if missing:
        return None, missing
    return out, []


# ---------------- 本地模拟：g-18 的真实结构 ----------------

def _make_sbox(seed: int):
    import random
    rng = random.Random(seed)
    p = list(range(256))
    rng.shuffle(p)
    return p


def _make_key(rng, n):
    return [bytes(rng.randrange(256) for _ in range(16)) for _ in range(n)]


def cipher_encrypt(state: bytes, round_keys, sbox, rounds: int = 10) -> bytes:
    """严格照参考解的结构: 前 rounds 轮 SubBytes+AddRoundKey, 后 rounds 轮
    ShiftRows+MixColumns+AddRoundKey。"""
    st = bytearray(x ^ k for x, k in zip(state, round_keys[0]))
    for i in range(1, rounds + 1):
        st = bytearray(sbox[b] for b in st)                 # SubBytes
        st = bytearray(x ^ k for x, k in zip(st, round_keys[i]))
    for i in range(rounds + 1, 2 * rounds + 1):
        shift_rows(st)
        mix_columns(st)
        st = bytearray(x ^ k for x, k in zip(st, round_keys[i]))
    return bytes(st)


def selftest() -> int:
    import random
    fails = []

    rng = random.Random(20231103)
    sbox = _make_sbox(7)
    rks = _make_key(rng, 21)
    rounds = 10

    # --- 1) 线性层逆运算正确性 ---
    v = bytes(rng.randrange(256) for _ in range(16))
    if apply_linear_inv(apply_linear(bytearray(v), rounds), rounds) != bytearray(v):
        fails.append("L⁻¹∘L 不是恒等")

    # --- 2) 结构性质: E(x) = L(F(x)), F 逐字节独立 ---
    #     用同一字节位置、不同输入字节验证: 逆线性后同一输入必得同一输出(无冲突)
    pairs = []
    for _ in range(900):
        inp = bytes(rng.randrange(256) for _ in range(16))
        ks = cipher_encrypt(inp, rks, sbox, rounds)   # 把密文当 keystream 用
        pairs.append((inp, ks))
    try:
        tables, stats = build_tables(pairs, rounds)
    except TableError as e:
        fails.append(f"查表模型应当成立, 但报冲突: {e}")
        tables, stats = None, {}
    if stats.get("conflicts"):
        fails.append(f"冲突数应为 0, 实得 {stats['conflicts']}")

    # --- 3) 反例闸门: 故意打乱一个字节, 必须报冲突(证明冲突检测有效) ---
    bad = list(pairs)
    inp, ks = bad[0]
    bad[0] = (inp, bytes([ks[0] ^ 0x01]) + ks[1:])
    _, stats_bad = build_tables(bad, rounds, strict=False)
    if stats_bad["conflicts"] == 0:
        fails.append("故意破坏数据后应检测到冲突, 但没检测到")

    # --- 4) 端到端: 用表解出 CTR 加密的 flag ---
    flag = b"gctf{test_flag_1234567890}"
    nonce = bytes(rng.randrange(256) for _ in range(12))
    nblocks = (len(flag) + 15) // 16
    ct = b""
    for bi in range(nblocks):
        ks = cipher_encrypt(nonce + bi.to_bytes(4, "big"), rks, sbox, rounds)
        chunk = flag[bi * 16:(bi + 1) * 16]
        ct += bytes(c ^ k for c, k in zip(chunk, ks))

    # 模拟"查询 oracle 拿 keystream 填表"
    pairs2 = []
    tables_inc = [dict() for _ in range(16)]
    queries = 0
    while True:
        plain = bytes(rng.randrange(256) for _ in range(16 * nblocks))
        ks_all = b""
        for bi in range(nblocks):
            ks_all += cipher_encrypt(nonce + bi.to_bytes(4, "big") if False else
                                     nonce + bi.to_bytes(4, "big"), rks, sbox, rounds)
        # 上面的 nonce 应为每次查询服务端新给的 nonce; 这里直接用随机 nonce 更贴近真实
        qnonce = bytes(rng.randrange(256) for _ in range(12))
        ks_all = b""
        for bi in range(nblocks):
            ks_all += cipher_encrypt(qnonce + bi.to_bytes(4, "big"), rks, sbox, rounds)
        newpairs = [(qnonce + bi.to_bytes(4, "big"), ks_all[bi * 16:(bi + 1) * 16])
                    for bi in range(nblocks)]
        if add_pairs(tables_inc, newpairs, rounds):
            fails.append("增量填表出现冲突（不应发生）")
        queries += 1
        got, missing = decrypt_with_tables(tables_inc, nonce, ct, rounds=rounds)
        if got is not None:
            break
        if queries > 4000:
            fails.append("4000 次查询内未能填满表")
            break
    if got != flag:
        fails.append(f"端到端解出 {got!r} != {flag!r}")

    if fails:
        for f in fails:
            print("  FAIL", f)
        print(f"[selftest] {len(fails)} 项失败")
        return 1
    print(f"[selftest] 全部通过: 线性层可逆 / 逐字节模型无冲突 / 冲突检测有效 / "
          f"端到端 {queries} 次查询解出 {flag.decode()}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="逐字节∘线性 分组密码查表攻击")
    sub = ap.add_subparsers(dest="cmd")
    ap.add_argument("--selftest", action="store_true")
    b = sub.add_parser("build"); b.add_argument("--pairs", required=True)
    b.add_argument("--rounds", type=int, default=10); b.add_argument("--out")
    d = sub.add_parser("decrypt"); d.add_argument("--tables", required=True)
    d.add_argument("--nonce", required=True); d.add_argument("--ct", required=True)
    d.add_argument("--rounds", type=int, default=10)
    sub.add_parser("selftest")
    a = ap.parse_args(argv)
    if a.selftest or a.cmd == "selftest":
        return selftest()
    if a.cmd == "build":
        raw = json.load(open(a.pairs))
        pairs = [(bytes.fromhex(p), bytes.fromhex(k)) for p, k in raw]
        try:
            tables, stats = build_tables(pairs, a.rounds)
        except TableError as e:
            print(f"[!] {e}")
            print("    → 说明 E ≠ L∘F, 逐字节独立不成立。别再试着恢复密钥, 换模型。")
            return 1
        print(f"[+] 表已建好, 各位置填充: {stats['fills']}  最小 {stats['min_fill']}")
        if a.out:
            json.dump([{str(k): v for k, v in t.items()} for t in tables], open(a.out, "w"))
            print(f"[+] 写入 {a.out}")
        return 0 if stats["min_fill"] > 0 else 2
    if a.cmd == "decrypt":
        raw = json.load(open(a.tables))
        tables = [{int(k): v for k, v in t.items()} for t in raw]
        pt, missing = decrypt_with_tables(tables, bytes.fromhex(a.nonce),
                                          bytes.fromhex(a.ct), rounds=a.rounds)
        if pt is None:
            print(f"[!] 表未覆盖这些 block: {missing[:10]}（继续查询补表）")
            return 2
        print(pt)
        return 0
    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
