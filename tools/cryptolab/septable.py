#!/usr/bin/env python3
"""septable.py —— 线性尾部黑盒分组密码：可分离性判定 + 逐字节查表恢复（不需恢复密钥）

【触发条件（只看运行时观察，不看题名）】
  · 能反复问一个分组变换 E:16B -> 16B，输入由服务端随机给出（nonce||counter 之类）；
  · 观察到「块间差分恒定」：任意两块的 keystream 满足 ks_i ^ ks_0 与输入/随机段无关
    → 计数器/索引只在输出端做了常数差分，**尾部必是线性层**；
  · 对**单字节扰动**测差分：张成的 GF(2) 维数 <= 8（每个输入字节位置一块 8 维子空间），
    而全轮扩散型结构会给出接近 128 维 → 这是「先非线性后线性」错位 SPN 的指纹。

【建模（唯一假设，可被留出验证证伪）】
      E(x) = L(F(x)),   F 逐字节非线性（每位置独立），L 为 GF(2) 线性层
  "若干轮 SubBytes/AddRoundKey 之后再若干轮 ShiftRows/MixColumns/AddRoundKey" 这类
  结构全都落在这一类；XOR 的轮密钥是仿射常量，不影响 L，会被查表吸收。

【为什么"仿射拟合/单字节依赖"必然失败】
  逐字节非线性一旦经过 MixColumns，**每个输出字节都依赖全部输入字节**。
  所以"输出字节 vs nonce 比特"的仿射拟合、单/双字节依赖扫描一定不一致——
  这不是题不可做，是模型选错了。正确顺序：
      先逆掉线性层 → 回到逐字节域 → 建 16 张 256 项表 → 查表 → 正向过线性层。

【三个通过判据（缺一不可）】
  ① 逆线性后每个输出字节 = 单个输入字节的函数（冲突数 0）；
  ② 留出样本逐位一致（held-out exact match）——没有这一步等于没建模；
  ③ 目标块所需表项全部已覆盖（否则报告还差哪几个字节值，继续采样）。

用法:
  septable.py probe  --pairs pairs.json [--linear aes10|identity] [--rounds 10]
  septable.py solve  --pairs pairs.json [--target target.json] [--linear aes10] [--rounds 10]
  septable.py --selftest
数据格式（都是 JSON）:
  pairs.json   [{"in": "<hex16>", "out": "<hex16>"}, ...]     # 随机输入样本，越多越好(>=600)
  target.json  {"nonce": "<hex12>", "ct": "<hex*>", "ctr_start": 0,
                "ctr": "be32" | "le32", "mode": "ctr"}          # 目标密文 + 计数块拼法
退出码: 0 通过 / 3 结构不成立(换模型) / 1 参数错误
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys

BS = 16
ROUNDS = 10
PSIZE = 256


# ---------------- AES 类线性层（通用候选：SR/MC 组合的 R 轮） ----------------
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


def mix_columns(b: bytes) -> bytes:
    out = bytearray(b)
    for i in range(4):
        c = i * 4
        v0, v1, v2, v3 = b[c], b[c + 1], b[c + 2], b[c + 3]
        out[c] = gmul(v0, 2) ^ gmul(v1, 3) ^ v2 ^ v3
        out[c + 1] = v0 ^ gmul(v1, 2) ^ gmul(v2, 3) ^ v3
        out[c + 2] = v0 ^ v1 ^ gmul(v2, 2) ^ gmul(v3, 3)
        out[c + 3] = gmul(v0, 3) ^ v1 ^ v2 ^ gmul(v3, 2)
    return bytes(out)


def mix_columns_inv(b: bytes) -> bytes:
    out = bytearray(b)
    for i in range(4):
        c = i * 4
        v0, v1, v2, v3 = b[c], b[c + 1], b[c + 2], b[c + 3]
        out[c] = gmul(v0, 14) ^ gmul(v1, 11) ^ gmul(v2, 13) ^ gmul(v3, 9)
        out[c + 1] = gmul(v0, 9) ^ gmul(v1, 14) ^ gmul(v2, 11) ^ gmul(v3, 13)
        out[c + 2] = gmul(v0, 13) ^ gmul(v1, 9) ^ gmul(v2, 14) ^ gmul(v3, 11)
        out[c + 3] = gmul(v0, 11) ^ gmul(v1, 13) ^ gmul(v2, 9) ^ gmul(v3, 14)
    return bytes(out)


def shift_rows(b: bytes) -> bytes:
    m = list(b)
    m[1], m[5], m[9], m[13] = b[5], b[9], b[13], b[1]
    m[2], m[6], m[10], m[14] = b[10], b[14], b[2], b[6]
    m[3], m[7], m[11], m[15] = b[15], b[3], b[7], b[11]
    return bytes(m)


def shift_rows_inv(b: bytes) -> bytes:
    m = list(b)
    m[5], m[9], m[13], m[1] = b[1], b[5], b[9], b[13]
    m[10], m[14], m[2], m[6] = b[2], b[6], b[10], b[14]
    m[15], m[3], m[7], m[11] = b[3], b[7], b[11], b[15]
    return bytes(m)


def lin_forward(b: bytes, rounds: int = ROUNDS) -> bytes:
    """正向线性层 L = (MC∘SR)^rounds（不含任何 XOR 常量——常量被查表吸收）"""
    for _ in range(rounds):
        b = mix_columns(shift_rows(b))
    return b


def lin_inverse(b: bytes, rounds: int = ROUNDS) -> bytes:
    """L^-1 = (SR^-1∘MC^-1)^rounds"""
    for _ in range(rounds):
        b = shift_rows_inv(mix_columns_inv(b))
    return b


LINEARS = {
    "aes10": lambda b: lin_inverse(b, ROUNDS),
    "identity": lambda b: b,
}


# ---------------- 核心：探针 / 建表 / 判定 ----------------
def _positions_for(pairs, inv):
    """对给定样本集求 (positions, conflicts, constants)。"""
    inv_out = [inv(o) for _, o in pairs]
    positions, conflicts, constants = [], [], []
    for j in range(BS):
        vals = [io[j] for io in inv_out]
        if len(set(vals)) == 1:
            positions.append(-1); conflicts.append(0); constants.append(vals[0])
            continue
        best = None
        for p in range(BS):
            tab: dict[int, int] = {}
            conf = 0
            for (x, _), v in zip(pairs, vals):
                k = x[p]
                if k in tab and tab[k] != v:
                    conf += 1
                else:
                    tab[k] = v
            cand = (conf, -len(tab), p)
            if best is None or cand < best:
                best = cand
        conf, negcov, p = best
        positions.append(p); conflicts.append(conf); constants.append(None)
    return positions, conflicts, constants


def probe(pairs, inv=None, min_samples: int = 600) -> dict:
    """判定「逆线性后是否逐字节可分离」。

    pairs: [(in_bytes, out_bytes)]
    通过判据（三条都要）:
      ① 每个输出位的最佳候选冲突数为 0；
      ② 非恒定输出位的位置映射是双射（不同输出位不该来自同一输入位）；
      ③ **半样本交叉验证**：奇/偶两半各自求出的映射必须一致（防止小样本巧合）。
    """
    inv = inv or LINEARS["aes10"]
    n = len(pairs)
    if n < 50:
        return {"ok": False, "why": f"样本太少({n})，至少 50（建议 >=600）"}

    positions, conflicts, constants = _positions_for(pairs, inv)
    pos_a, conf_a, _ = _positions_for(pairs[::2], inv)
    pos_b, conf_b, _ = _positions_for(pairs[1::2], inv)
    half_ok = (pos_a == pos_b)

    bad = [j for j, c in enumerate(conflicts) if c > 0]
    used = [p for p in positions if p >= 0]
    ok = (not bad) and len(set(used)) == len(used) and half_ok
    return {"ok": ok, "positions": positions, "conflicts": conflicts,
            "constants": constants, "n": n, "used": used,
            "bad_positions": bad, "half_agree": half_ok}


def build_tables(pairs, positions, inv=None):
    """T[j][input[positions[j]]] = inv_linear(out)[j]"""
    inv = inv or LINEARS["aes10"]
    tables = [dict() for _ in range(BS)]
    inconsistent = 0
    for x, o in pairs:
        io = inv(o)
        for j, p in enumerate(positions):
            if p < 0:                      # 常量位：被轮密钥常量吸收，记下来即可
                tables[j][-1] = io[j]
                continue
            k = x[p]
            if k in tables[j] and tables[j][k] != io[j]:
                inconsistent += 1
            tables[j][k] = io[j]
    return tables, inconsistent


def add_tables(tables, positions, new_pairs, inv=None):
    """增量建表（采样循环里用；避免每轮全量重建的 O(n^2)）。返回新冲突数。"""
    inv = inv or LINEARS["aes10"]
    inc = 0
    for x, o in new_pairs:
        io = inv(o)
        for j, p in enumerate(positions):
            if p < 0:
                tables[j][-1] = io[j]
                continue
            k = x[p]
            if k in tables[j] and tables[j][k] != io[j]:
                inc += 1
            tables[j][k] = io[j]
    return inc


def predict(inp: bytes, positions, tables, fwd=None):
    """查表 → 正向线性层；任一表项缺失返回 None"""
    fwd = fwd or lin_forward
    mid = bytearray(BS)
    for j, p in enumerate(positions):
        if p < 0:
            mid[j] = tables[j].get(-1, 0)
            continue
        v = tables[j].get(inp[p])
        if v is None:
            return None
        mid[j] = v
    return fwd(bytes(mid))


def missing_entries(inputs, positions, tables):
    need = []
    for inp in inputs:
        for j, p in enumerate(positions):
            if p < 0:
                continue
            if inp[p] not in tables[j]:
                need.append((j, p, inp[p]))
    return sorted(set(need))


def ctr_blocks(nonce: bytes, nblocks: int, ctr: str = "be32", start: int = 0):
    out = []
    for i in range(nblocks):
        c = start + i
        pre = c.to_bytes(4, "big" if ctr == "be32" else "little")
        out.append(nonce + pre)
    return out


# ---------------- 自测：合成同类密码（无任何题目标识/数据） ----------------
def _synth(seed: int = 7, rounds: int = ROUNDS):
    """造一个"先 rounds 轮逐字节非线性、再 rounds 轮线性"的密码（随机轮密钥/S 盒）。"""
    import random
    rng = random.Random(seed)
    sboxes = []
    for _ in range(BS):
        perm = list(range(PSIZE))
        rng.shuffle(perm)
        sboxes.append(perm)
    nr_keys = [[rng.randrange(256) for _ in range(BS)] for _ in range(rounds + 1)]
    lin_keys = [[rng.randrange(256) for _ in range(BS)] for _ in range(rounds + 1)]

    def xr(b, k):
        return bytes(x ^ y for x, y in zip(b, k))

    def enc(block: bytes) -> bytes:
        s = xr(block, nr_keys[0])
        for r in range(1, rounds + 1):
            s = bytes(sboxes[i][s[i]] for i in range(BS))
            s = xr(s, nr_keys[r])
        for r in range(1, rounds + 1):
            s = mix_columns(shift_rows(s))
            s = xr(s, lin_keys[r])
        return s

    return enc


def _print_probe(rep: dict) -> None:
    print(f"  样本 {rep.get('n')}  可分离={rep['ok']}  冲突位={len(rep.get('bad_positions') or [])}")
    if rep.get("bad_positions"):
        print(f"  冲突的前几个输出位: {rep['bad_positions'][:6]}")
    used = rep.get("used") or []
    if used:
        print(f"  发现的位置映射(输出位->输入位): {used}")


def selftest() -> int:
    import random
    ok = True

    def check(name, cond, extra=""):
        nonlocal ok
        print(f"  [{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        ok = ok and cond

    enc = _synth(seed=11)
    rng = random.Random(1234)

    # 1) 结构指纹：恒定块间差分（等价于"尾部线性"）在合成密码上必然成立
    x = bytes(rng.randrange(256) for _ in range(BS))
    a, b = enc(x), enc(bytes(rng.randrange(256) for _ in range(BS)))
    check("合成密码可加密", len(a) == BS and a != b)

    # 2) 逆线性后逐字节可分离；identity 模型必须判否 —— 反例检验
    # 输入结构与真实 CTR 一致：nonce(12B 随机) || counter_be32(0..2)
    #   → 尾部 3 个输入字节恒为 0（常量位）、最低字节只有 3 种取值（部分覆盖）。
    pairs = []
    for _ in range(400):
        nonce = bytes(rng.randrange(256) for _ in range(12))
        for i in range(3):
            inp = nonce + i.to_bytes(4, "big")
            pairs.append((inp, enc(inp)))

    # 线性层正逆必须严格互逆（否则"常量位"是假象）
    check("lin_forward/lin_inverse 严格互逆",
          all(lin_inverse(lin_forward(b)) == b
              for b in (bytes(rng.randrange(256) for _ in range(BS)) for _ in range(50))))

    rep_ok = probe(pairs, LINEARS["aes10"])
    check("aes10 逆线性后可分离", rep_ok["ok"], f"冲突位 {len(rep_ok['bad_positions'])}")

    rep_bad = probe(pairs, LINEARS["identity"])
    check("identity(不做逆线性) 被正确否决", not rep_bad["ok"],
          f"冲突位 {len(rep_bad['bad_positions'])}/16")

    # 3) 仿射拟合在同一密码上必然失败 —— 用**无结构随机输入**（counter 结构会让样本秩不足）
    rows, rhs = [], []
    for _ in range(220):
        xi = bytes(rng.randrange(256) for _ in range(BS))
        rows.append(int.from_bytes(xi, "big"))
        rhs.append(enc(xi)[0] & 1)
    # 简单一致性检查：相同输入位模式不同输出位 -> 直接不一致；这里用解线性系统判一致
    def gf2_consistent(rows, rhs, ncol=128):
        rws = [(rows[i] | (1 << ncol), rhs[i]) for i in range(len(rows))]  # 附带常量列
        r = 0
        for col in range(ncol, -1, -1):
            piv = next((i for i in range(r, len(rws)) if (rws[i][0] >> col) & 1), None)
            if piv is None:
                continue
            rws[r], rws[piv] = rws[piv], rws[r]
            for i in range(len(rws)):
                if i != r and ((rws[i][0] >> col) & 1):
                    rws[i] = (rws[i][0] ^ rws[r][0], rws[i][1] ^ rws[r][1])
            r += 1
        return not any(rw[0] == 0 and rw[1] == 1 for rw in rws[r:])

    check("逐比特仿射模型被正确否决", not gf2_consistent(rows, rhs))

    # 4) 建表 + 留出验证 + 用 CTR 解一段合成明文
    pos = rep_ok["positions"]
    tables, incons = build_tables(pairs, pos)
    check("建表无冲突", incons == 0, f"inconsistent={incons}")

    held = [(bytes(rng.randrange(256) for _ in range(BS)), None) for _ in range(1)]
    nrng = random.Random(999)
    nonce = bytes(nrng.randrange(256) for _ in range(12))
    nblocks = 3

    # 采样直到目标块所需表项齐备（模拟真实服务：只能拿随机 nonce，counter 仍按 0..2）
    for _ in range(4000):
        need = missing_entries(ctr_blocks(nonce, nblocks), pos, tables)
        if not need:
            break
        nn = bytes(rng.randrange(256) for _ in range(12))
        batch = [(nn + i.to_bytes(4, "big"),
                  enc(nn + i.to_bytes(4, "big"))) for i in range(nblocks)]
        pairs.extend(batch)
        incons += add_tables(tables, pos, batch)
    need = missing_entries(ctr_blocks(nonce, nblocks), pos, tables)
    check("目标块表项已覆盖", not need, f"缺 {len(need)} 项")

    # 留出验证：按真实输入结构生成全新样本，只统计"表项已覆盖"的（未覆盖=采样问题，不是模型错）
    good = tried = 0
    for _ in range(400):
        if tried >= 10:
            break
        hn = bytes(rng.randrange(256) for _ in range(12))
        k = rng.randrange(nblocks)
        xi = hn + k.to_bytes(4, "big")
        if missing_entries([xi], pos, tables):
            continue
        tried += 1
        pr = predict(xi, pos, tables)
        if pr is not None and pr == enc(xi):
            good += 1
    check("留出样本逐位一致", good == tried and tried == 10, f"{good}/{tried}")

    # 合成明文 CTR 加密 -> 用表恢复 keystream 解密
    msg = b"FLAG{synthetic_self_test_only_0123456789}"[:16 * nblocks]
    msg = msg + b"\x00" * (16 * nblocks - len(msg) if len(msg) < 16 * nblocks else 0)
    ct = b""
    for blk in ctr_blocks(nonce, nblocks):
        ks = enc(blk)
        seg = msg[len(ct):len(ct) + 16]
        ct += bytes(a ^ b for a, b in zip(seg, ks))
    rec = b""
    for i, blk in enumerate(ctr_blocks(nonce, nblocks)):
        ks = predict(blk, pos, tables)
        rec += bytes(a ^ b for a, b in zip(ct[i * 16:(i + 1) * 16], ks))
    check("CTR 合成明文端到端复原", rec == msg, f"got={rec[:20]!r}")

    print("\nseptable selftest", "OK" if ok else "FAILED")
    return 0 if ok else 1


def collect(adapter_path: str, out_pairs: str, out_target: str | None = None,
            min_samples: int = 900, max_queries: int = 6000, blocks: int = 3,
            linear: str = "aes10"):
    """从真实服务采样并**自闭环到目标可解**：采样 → 结构判定 → 查缺表项 → 继续采样。

    适配器需实现
        boot() -> (flag_nonce: bytes, flag_ct: bytes)
        encrypt(pt: bytes) -> (nonce: bytes, ct: bytes)   # CTR 形状：ct = pt XOR E(nonce||ctr)
    已有 out_pairs 时按续采处理（append），不会丢掉前一轮进度。
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location("septable_adapter", adapter_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn, fc = mod.boot()
    if out_target:
        json.dump({"nonce": fn.hex(), "ct": fc.hex(), "ctr": "be32", "ctr_start": 0},
                  open(out_target, "w"))
    pairs = []
    if out_pairs and os.path.exists(out_pairs):
        try:
            pairs = _load_pairs(out_pairs)
        except Exception:
            pairs = []
    tgt_blocks = ctr_blocks(fn, (len(fc) + BS - 1) // BS)
    inv = LINEARS[linear]
    covered = False
    q = 0
    rep = None
    positions = None
    tables = None
    while q < max_queries:
        pt = b"\x00" * (BS * blocks)
        nonce, ct = mod.encrypt(pt)
        batch = [(nonce + i.to_bytes(4, "big"), ct[i * BS:(i + 1) * BS]) for i in range(blocks)]
        pairs.extend(batch)
        q += 1
        if rep is None:
            if len(pairs) >= min_samples and q % 50 == 0:      # 结构未判定：攒够样本再判
                rep = probe(pairs, inv)
                if rep["ok"]:
                    positions = rep["positions"]
                    tables, _ = build_tables(pairs, positions, inv)
                else:
                    rep = None
        else:
            add_tables(tables, positions, batch, inv)          # 已判定：增量续表 + 每次查覆盖
            if not missing_entries(tgt_blocks, positions, tables):
                covered = True
                break
    json.dump([{"in": a.hex(), "out": b.hex()} for a, b in pairs], open(out_pairs, "w"))
    return {"pairs": len(pairs), "queries": q, "covered": covered,
            "flag_nonce": fn.hex(), "flag_ct_len": len(fc)}


# ---------------- CLI ----------------
def _load_pairs(path):
    raw = json.load(open(path, encoding="utf-8"))
    out = []
    for r in raw:
        x = bytes.fromhex(r["in"] if "in" in r else r["input"])
        o = bytes.fromhex(r["out"] if "out" in r else r["output"])
        if len(x) == BS and len(o) == BS:
            out.append((x, o))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="线性尾部黑盒密码：可分离性 + 逐字节查表")
    ap.add_argument("cmd", nargs="?", choices=["probe", "solve", "collect"])
    ap.add_argument("--pairs")
    ap.add_argument("--target")
    ap.add_argument("--adapter", help="collect 用：实现 boot()/encrypt(pt)")
    ap.add_argument("--out", help="collect 输出 pairs.json")
    ap.add_argument("--min-samples", type=int, default=600)
    ap.add_argument("--max-queries", type=int, default=6000)
    ap.add_argument("--blocks", type=int, default=3)
    ap.add_argument("--linear", default="aes10", choices=sorted(LINEARS))
    ap.add_argument("--rounds", type=int, default=ROUNDS)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()

    if a.selftest:
        return selftest()
    if a.cmd == "collect":
        if not a.adapter or not a.out:
            ap.print_help()
            return 1
        info = collect(a.adapter, a.out, a.target, a.min_samples, a.max_queries, a.blocks)
        print(json.dumps(info, ensure_ascii=False))
        a.pairs = a.out
        if not a.cmd:
            return 0
    if not a.cmd or not a.pairs:
        ap.print_help()
        return 1

    inv = LINEARS[a.linear]
    pairs = _load_pairs(a.pairs)
    rep = probe(pairs, inv, a.min_samples)
    print(f"[probe] linear={a.linear} 样本={rep['n']} 可分离={rep['ok']}")
    _print_probe(rep)
    if not rep["ok"]:
        print("[!] 结构不成立：换线性层候选，或此题不是「线性尾部 + 逐字节」族（rc=3）")
        return 3
    if a.cmd == "probe":
        return 0

    tables, incons = build_tables(pairs, rep["positions"], inv)
    print(f"[tables] 冲突 {incons}（应为 0）")
    if incons:
        return 3
    if a.target:
        t = json.load(open(a.target, encoding="utf-8"))
        nonce = bytes.fromhex(t["nonce"])
        ct = bytes.fromhex(t["ct"])
        nblocks = (len(ct) + BS - 1) // BS
        blocks = ctr_blocks(nonce, nblocks, t.get("ctr", "be32"), t.get("ctr_start", 0))
        need = missing_entries(blocks, rep["positions"], tables)
        if need:
            print(f"[!] 还缺 {len(need)} 个表项（(输出位,输入位,字节值)）: {need[:10]}")
            print("    继续用同一线性层候选采样后重跑；缺项越少越快收敛。")
            return 2
        pt = b""
        for i, blk in enumerate(blocks):
            ks = predict(blk, rep["positions"], tables)
            pt += bytes(a ^ b for a, b in zip(ct[i * BS:(i + 1) * BS], ks))
        print("[plaintext]", pt.decode(errors="replace"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
