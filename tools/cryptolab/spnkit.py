#!/usr/bin/env python3
"""spnkit —— 自定义 AES/SPN 变体黑盒攻击套件(黑盒变体实战 retrofit)。

动机(黑盒变体实战复盘):定常掩码其实 = GF(2^8) 数乘 × AES MixColumns 列,
第一天就该认出;E(x)=L(F(x)) 分解用 1 条多块查询即可证明,却盲推了数小时
代数模型(MT19937/仿射/S盒复合全灭)。本工具把三件事固化:

  triage  常量指纹:任意 hex 常量/模式 vs 已知密码族常量(AES MC/SBOX/Rcon/
         MC^-1,GF(2^8) 数乘共轭意义下匹配)—— "constants before models"
  probe   结构发现:吃采样 jsonl,自动判 输入语义/ct 分半/块长/CTR 输入布局/
         线性层族与轮数/(关键)L∘F 分解的碰撞一致性证明
  tables  离线建表:逐字节 T_i[输入字节]=逆线性输出,报告碰撞一致性与覆盖
  attack  在线查表攻击:连 oracle 自动打 flag(coupon collector 自动预算)

用法:
  python3 spnkit.py triage --hex <定常模式hex>
  python3 spnkit.py probe  --records <采样.jsonl>
  python3 spnkit.py tables --records <采样.jsonl>
  python3 spnkit.py attack --host 10.0.x.x --port 1337 [--rounds 10]
  python3 spnkit.py --selftest
"""
import argparse
import json
import os
import random
import re
import socket
import sys
import time

# ---------------- GF(2^8)(AES 多项式) ----------------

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

INV = [0] * 256
for _a in range(1, 256):
    for _b in range(1, 256):
        if gmul(_a, _b) == 1:
            INV[_a] = _b
            break

# ---------------- AES 线性层 ----------------

def shift_rows(b):
    b[1], b[5], b[9], b[13] = b[5], b[9], b[13], b[1]
    b[2], b[6], b[10], b[14] = b[10], b[14], b[2], b[6]
    b[3], b[7], b[11], b[15] = b[15], b[3], b[7], b[11]

def shift_rows_inv(b):
    b[5], b[9], b[13], b[1] = b[1], b[5], b[9], b[13]
    b[10], b[14], b[2], b[6] = b[2], b[6], b[10], b[14]
    b[15], b[3], b[7], b[11] = b[3], b[7], b[11], b[15]

def mix_columns(b):
    for i in range(4):
        c = i * 4
        v0, v1, v2, v3 = b[c], b[c+1], b[c+2], b[c+3]
        b[c]   = gmul(v0, 2) ^ gmul(v1, 3) ^ v2 ^ v3
        b[c+1] = v0 ^ gmul(v1, 2) ^ gmul(v2, 3) ^ v3
        b[c+2] = v0 ^ v1 ^ gmul(v2, 2) ^ gmul(v3, 3)
        b[c+3] = gmul(v0, 3) ^ v1 ^ v2 ^ gmul(v3, 2)

def mix_columns_inv(b):
    for i in range(4):
        c = i * 4
        v0, v1, v2, v3 = b[c], b[c+1], b[c+2], b[c+3]
        b[c]   = gmul(v0, 14) ^ gmul(v1, 11) ^ gmul(v2, 13) ^ gmul(v3, 9)
        b[c+1] = gmul(v0, 9)  ^ gmul(v1, 14) ^ gmul(v2, 11) ^ gmul(v3, 13)
        b[c+2] = gmul(v0, 13) ^ gmul(v1, 9)  ^ gmul(v2, 14) ^ gmul(v3, 11)
        b[c+3] = gmul(v0, 11) ^ gmul(v1, 13) ^ gmul(v2, 9)  ^ gmul(v3, 14)

def lin_inv(block, rounds):
    """逆 (MC∘SR)^rounds,密钥 XOR 被吸收进常量 c'。"""
    x = bytearray(block)
    for _ in range(rounds):
        mix_columns_inv(x)
        shift_rows_inv(x)
    return x

def lin_fwd(block, rounds):
    x = bytearray(block)
    for _ in range(rounds):
        shift_rows(x)
        mix_columns(x)
    return x

# ---------------- 已知密码族常量库 ----------------

def _cyc(v):
    return {tuple(v[(i + j) % 4] for j in range(4)) for i in range(4)}

AES_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8]

# MC 行/列的循环族;MC^-1 列族;以及 MC^k 派生(常见自定义层都逃不出这些的数乘共轭)
FAMILY = set()
FAMILY |= _cyc([2, 3, 1, 1])            # MC 行
FAMILY |= _cyc([2, 1, 1, 3])            # MC 列
FAMILY |= _cyc([14, 11, 13, 9])         # MC^-1 行
FAMILY |= _cyc([14, 9, 13, 11])         # MC^-1 列
for _k in range(2, 13):                 # MC^k 的首列(2,1,1,3 的高次幂)
    _col = [1, 0, 0, 0]
    for _ in range(_k):
        _col = [
            gmul(_col[0], 2) ^ gmul(_col[1], 3) ^ _col[2] ^ _col[3],
            _col[0] ^ gmul(_col[1], 2) ^ gmul(_col[2], 3) ^ _col[3],
            _col[0] ^ _col[1] ^ gmul(_col[2], 2) ^ gmul(_col[3], 3),
            gmul(_col[0], 3) ^ _col[1] ^ _col[2] ^ gmul(_col[3], 2),
        ]
    FAMILY |= _cyc(_col)
FAMILY = sorted(FAMILY)

CHACHA_SIGMA = "expand 32-byte k"

def _match_group(g):
    """4 字节组 g 是否 = α × 某已知族向量(GF 数乘共轭)。"""
    for base in FAMILY:
        if base[0] == 0:
            continue
        alpha = gmul(g[0], INV[base[0]])
        if all(g[j] == gmul(alpha, base[j]) for j in range(4)):
            return alpha, base
    return None

def cmd_triage(args):
    data = bytes.fromhex(args.hex.replace(" ", ""))
    print(f"[*] 输入 {len(data)} 字节: {data.hex()}")
    hits = []
    # 1) 4 字节组扫描(对齐 + 滑窗)
    positions = sorted(set(list(range(0, max(1, len(data) - 3), 4)) +
                           list(range(len(data) - 3)) if len(data) >= 4 else []))
    for i in positions:
        m = _match_group(data[i:i+4])
        if m:
            hits.append((i, m[0], m[1]))
    if hits:
        print(f"[★] AES MixColumns 族命中 {len(hits)} 处(GF 数乘共轭意义):")
        for i, alpha, base in hits[:12]:
            print(f"    [{i:2d}:{i+4}] = 0x{alpha:02x} × {list(base)}")
        print("[!] 结论:强 AES/SPN 指纹 → 自定义 AES 变体。走 cipher-triage.md §L∘F 检验,")
        print("    并用指纹搜索原题(web_search: mixcolumns/shiftrows + 协议特征)。")
        return 0
    # 2) 整表匹配(SBOX 等)
    if len(data) == 256:
        for c in range(256):
            if all(data[x] == AES_SBOX[x] ^ c for x in range(256)):
                print(f"[★] = AES SBOX ⊕ 0x{c:02x}")
                return 0
            if all(data[x ^ c] == AES_SBOX[x] for x in range(256)):
                print(f"[★] = AES SBOX(x ⊕ 0x{c:02x})")
                return 0
    if CHACHA_SIGMA.encode() in data or b"expand 32" in data:
        print("[★] ChaCha/Salsa sigma 常量")
        return 0
    if any(b in RCON for b in data) and len(data) <= 16:
        print("[?] 含 RCON 成员(弱信号)")
    print("[-] 无已知族命中。回到 cipherlab.py analyze 的通用结构电池。")
    return 1

# ---------------- 记录解析 ----------------

def load_records(path):
    recs = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if r.get("kind") != "q" or not r.get("nonce") or not r.get("ct"):
                continue
            recs.append(r)
    return recs

def pt_interpretations(r):
    """输入语义候选:原始行字节 / hex 解码。calib.py 结论优先,这里双保险。"""
    out = [("raw-line", r["pt"].encode())]
    try:
        if len(r["pt"]) % 2 == 0:
            out.append(("hex-decoded", bytes.fromhex(r["pt"])))
    except ValueError:
        pass
    return out

# ---------------- 结构发现 probe ----------------

def blocks_of(ks, B):
    return [ks[i:i+B] for i in range(0, len(ks) - len(ks) % B, B)]

def shared_positions(nonce_len, B, layout):
    if layout == "nonce||ctr":
        return list(range(nonce_len))
    return list(range(B - nonce_len, B))

def block_input(nonce, bi, B, layout):
    ctr = bi.to_bytes(B - len(nonce), "big")
    return nonce + ctr if layout == "nonce||ctr" else ctr + nonce

def consistency_scan(samples, B, layout, max_rounds=12, max_queries=60):
    """返回 {rounds: (match, total)}:同查询各块在共享输入位上逆线性后是否相等。"""
    stats = {r: [0, 0] for r in range(max_rounds + 1)}
    shared = shared_positions(len(samples[0][0]), B, layout)
    for nonce, blocks in samples[:max_queries]:
        if len(blocks) < 2:
            continue
        invs = {r: [lin_inv(b, r) for b in blocks] for r in range(max_rounds + 1)}
        for r in range(max_rounds + 1):
            for i in shared:
                ref = invs[r][0][i]
                for j in range(1, len(blocks)):
                    stats[r][1] += 1
                    if invs[r][j][i] == ref:
                        stats[r][0] += 1
    return {r: (m, t) for r, (m, t) in stats.items()}

def cmd_probe(args):
    recs = load_records(args.records)
    print(f"[*] {len(recs)} 条查询记录")
    nonce_len = len(bytes.fromhex(recs[0]["nonce"]))
    print(f"[*] nonce {nonce_len}B")
    best = None
    for iname in ("raw-line", "hex-decoded"):
        interp = []
        oklen = True
        for r in recs:
            ptb = None
            if iname == "raw-line":
                ptb = r["pt"].encode()
            else:
                try:
                    if len(r["pt"]) % 2 == 0:
                        ptb = bytes.fromhex(r["pt"])
                except ValueError:
                    ptb = None
            if ptb is None:
                oklen = False
                break
            c = bytes.fromhex(r["ct"])
            if len(c) not in (len(ptb), 2 * len(ptb)):
                oklen = False
                break
            interp.append((ptb, c))
        if not oklen:
            print(f"[-] 语义 {iname}: 逐记录长度不符,排除")
            continue
        # 每记录取候选 KS(ct=1×L 直取;ct=2×L 两半都试)
        for B in (16, 8):
            if nonce_len >= B:
                continue
            for half_idx, hname in ((0, "ct[:L]"), (1, "ct[L:")):
                samples = []
                bad = False
                for (ptb, c), r2 in zip(interp, recs):
                    if len(c) == 2 * len(ptb):
                        h = (c[:len(ptb)], c[len(ptb):])[half_idx]
                    elif half_idx:
                        continue  # 该记录无第二半
                    else:
                        h = c
                    ks = bytes(a ^ b for a, b in zip(ptb, h))
                    if len(ks) % B or len(ks) < 2 * B:
                        continue  # 太短/不对齐的记录跳过,不整体放弃
                    samples.append((bytes.fromhex(r2["nonce"]), blocks_of(ks, B)))
                if not samples:
                    continue
                for layout in ("nonce||ctr", "ctr||nonce"):
                    sc = consistency_scan(samples, B, layout)
                    full_rs = [r for r, (m, t) in sc.items() if t and m == t and t >= 8]
                    if full_rs:
                        r = max(full_rs)
                        cand = (iname, hname, B, layout, r, len(samples))
                        if best is None:
                            best = cand
                            print(f"[★★] L∘F 结构发现: 语义={iname} 半={hname} B={B} "
                                  f"输入布局={layout} 线性层=(MC∘SR)^{r} "
                                  f"(一致 r 集={full_rs}, 共享位检验 {sc[r][0]}/{sc[r][1]})")
    if best is None:
        print("[-] 未发现 L∘F 结构。建议:①cipherlab.py analyze 通用电池;"
              "②triage 常量;③采集新查询类型(非均匀 pt/变长 pt)后重跑。")
        return 1
    # (MC∘SR)^8 对角 ⇒ 一致 r 可能不唯一;任一全一致 r 均可建表(forward∘inverse 恒等)
    iname, hname, B, layout, rounds, _ = best
    # 全量碰撞一致性证明
    tables = [dict() for _ in range(B)]
    coll = contra = 0
    for r in recs:
        ptb = r["pt"].encode() if iname == "raw-line" else bytes.fromhex(r["pt"])
        c = bytes.fromhex(r["ct"])
        h = c[:len(ptb)] if (len(c) == 2 * len(ptb) and hname == "ct[:L]") else \
            (c[len(ptb):] if len(c) == 2 * len(ptb) else c)
        ks = bytes(a ^ b for a, b in zip(ptb, h))
        nonce = bytes.fromhex(r["nonce"])
        for bi, blk in enumerate(blocks_of(ks, B)):
            x = block_input(nonce, bi, B, layout)
            y = lin_inv(blk, rounds)
            for i in range(B):
                if x[i] in tables[i]:
                    coll += 1
                    if tables[i][x[i]] != y[i]:
                        contra += 1
                else:
                    tables[i][x[i]] = y[i]
    print(f"[*] 全量建表:碰撞检验 {coll} 次,矛盾 {contra} 次"
          f"{' → L∘F 证毕(逐字节函数无矛盾)' if contra == 0 and coll > 50 else ' → 存疑!'}")
    print(f"[*] 表覆盖: {[len(t) for t in tables]}")
    need = nonce_len
    import math
    print(f"[*] 攻击:flag 块输入=flag_nonce‖ctr;缺的字节继续采样,"
          f"期望 ~256·H({need})≈{int(256 * sum(1/i for i in range(1, need+1)))} 查询")
    print(f"[*] 下一步: spnkit.py attack --host H --port P --rounds {rounds} --layout {layout} --block {B}")
    return 0


def cmd_tables(args):
    recs = load_records(args.records)
    B, rounds, layout = args.block, args.rounds, args.layout
    tables = [dict() for _ in range(B)]
    coll = contra = 0
    for r in recs:
        ptb = dict(pt_interpretations(r)).get(args.semantics, r["pt"].encode())
        c = bytes.fromhex(r["ct"])
        half = c[:len(ptb)] if len(c) > len(ptb) else c
        ks = bytes(a ^ b for a, b in zip(ptb, half))
        nonce = bytes.fromhex(r["nonce"])
        for bi, blk in enumerate(blocks_of(ks, B)):
            x = block_input(nonce, bi, B, layout)
            y = lin_inv(blk, rounds)
            for i in range(B):
                if x[i] in tables[i]:
                    coll += 1
                    if tables[i][x[i]] != y[i]:
                        contra += 1
                else:
                    tables[i][x[i]] = y[i]
    print(f"碰撞 {coll} 矛盾 {contra} 覆盖 {[len(t) for t in tables]}")
    return 0

# ---------------- 在线攻击 ----------------

def recv_until(s, token):
    buf = b""
    while token not in buf:
        d = s.recv(4096)
        if not d:
            break
        buf += d
    return buf

def cmd_attack(args):
    s = socket.create_connection((args.host, args.port), timeout=15)
    banner = recv_until(s, b"pt> ")
    m = re.search(rb"flag: ([0-9a-f]+) ([0-9a-f]+)", banner)
    flag_nonce = bytes.fromhex(m.group(1).decode())
    flag_ct = bytes.fromhex(m.group(2).decode())
    B = args.block
    nblocks = (len(flag_ct) + B - 1) // B
    print(f"flag_nonce={flag_nonce.hex()} ct={len(flag_ct)}B blocks={nblocks}")

    def query(n):
        pt = b"0" * B * n
        s.sendall(pt + b"\n")
        resp = recv_until(s, b"pt> ")
        m = re.search(rb"ct: ([0-9a-f]+) ([0-9a-f]+)", resp)
        nonce = bytes.fromhex(m.group(1).decode())
        ct = bytes.fromhex(m.group(2).decode())
        return nonce, bytes(a ^ b for a, b in zip(pt, ct))

    def auto_rounds():
        nonce, ks = query(nblocks)
        samples = [(nonce, blocks_of(ks, B))]
        sc = consistency_scan(samples, B, args.layout, max_rounds=12)
        for r, (mm, t) in sc.items():
            if t and mm == t:
                return r
        return None

    rounds = args.rounds or auto_rounds()
    assert rounds, "轮数自检失败,手工指定 --rounds"
    print(f"线性层=(MC∘SR)^{rounds}")
    tables = [dict() for _ in range(B)]

    def feed(nonce, ks):
        for bi, blk in enumerate(blocks_of(ks, B)):
            x = block_input(nonce, bi, B, args.layout)
            y = lin_inv(blk, rounds)
            for i in range(B):
                tables[i][x[i]] = y[i]

    def try_decrypt():
        out = b""
        for bi in range(nblocks):
            x = block_input(flag_nonce, bi, B, args.layout)
            try:
                y = bytearray(tables[i][x[i]] for i in range(B))
            except KeyError:
                return None
            out += bytes(c ^ k for c, k in zip(flag_ct[bi*B:(bi+1)*B], lin_fwd(y, rounds)))
        return out

    nonce, ks = query(nblocks)
    feed(nonce, ks)
    t0 = time.time()
    qi = 1
    while True:
        try:
            nonce, ks = query(nblocks)
        except Exception as e:
            print(f"[!] 连接断开: {e}")
            return 1
        feed(nonce, ks)
        qi += 1
        if qi % 25 == 0:
            f = try_decrypt()
            miss = sum(1 for i in range(len(flag_nonce))
                       if flag_nonce[i] not in tables[i])
            print(f"[{qi}] {time.time()-t0:.0f}s 缺 {miss}/{len(flag_nonce)} 个 nonce 字节",
                  flush=True)
            if f is not None:
                print("FLAG:", f.decode("utf-8", "replace"), flush=True)
                return 0
        if qi >= args.max_queries:
            print("[!] 达到查询上限")
            return 1

# ---------------- selftest:本地 mock shuffled-AES ----------------

def selftest():
    rnd = random.Random(42)
    B = 16
    perms = [[rnd.randrange(256) for _ in range(256)] for _ in range(B)]
    for p in perms:
        # 造置换:前 200 个值随机化后重排成双射
        p[:] = rnd.sample(range(256), 256)
    cprime = rnd.randrange(256)
    def E(x):
        y = bytearray(B)
        for i in range(B):
            y[i] = perms[i][x[i]] ^ cprime
        return bytes(lin_fwd(y, 10))
    recs = []
    for qi in range(600):
        nonce = rnd.randbytes(12)
        pt = ("00" * 24).encode()  # 行=48 字符 → 3 块
        ks_blocks = b"".join(E(nonce + bi.to_bytes(4, "big")) for bi in range(3))
        ct = bytes(a ^ b for a, b in zip(pt, ks_blocks))
        recs.append({"kind": "q", "pt": pt.decode(), "nonce": nonce.hex(),
                     "ct": ct.hex()})
    path = "/tmp/spnkit_selftest.jsonl"
    with open(path, "w") as f:
        for r in recs:
            f.write(json.dumps(r) + "\n")
    # triage: MC 指纹
    ok1 = _match_group([2, 1, 1, 3]) is not None and _match_group([1, 0x8d, 0x8d, 0x8c]) is not None
    # probe 逻辑复用:手工调用扫描
    samples = []
    for r in recs:
        ks = bytes(a ^ b for a, b in zip(r["pt"].encode(), bytes.fromhex(r["ct"])))
        samples.append((bytes.fromhex(r["nonce"]), blocks_of(ks, B)))
    sc = consistency_scan(samples, B, "nonce||ctr")
    full = sorted(r for r, (m, t) in sc.items() if t and m == t)
    # 注:(MC∘SR)^8 是对角映射 ⇒ r 与 r+8 可能同时一致(均可用,forward∘inverse 恒等)
    ok2 = 10 in full
    ok3 = len(full) >= 1
    # 建表一致性
    tables = [dict() for _ in range(B)]
    coll = contra = 0
    for nonce, blocks in samples:
        for bi, blk in enumerate(blocks):
            x = nonce + bi.to_bytes(4, "big")
            y = lin_inv(blk, 10)
            for i in range(B):
                if x[i] in tables[i]:
                    coll += 1
                    contra += tables[i][x[i]] != y[i]
                else:
                    tables[i][x[i]] = y[i]
    ok4 = contra == 0 and coll > 100
    # 正向复原:E(x) 可由表重建(取全字节已覆盖的 x)
    ok5 = False
    for _try in range(2000):
        x = rnd.randbytes(12) + bytes([0, 0, 0, rnd.randrange(3)])
        if all(x[i] in tables[i] for i in range(B)):
            y = bytearray(tables[i][x[i]] for i in range(B))
            ok5 = bytes(lin_fwd(y, 10)) == E(x)
            break
    print(f"selftest: triage={ok1} r=10∈一致集{full}={ok2 and ok3} "
          f"一致性({coll}碰/{contra}矛)={ok4} 正向复原={ok5}")
    return ok1 and ok2 and ok3 and ok4 and ok5

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers()
    t = sub.add_parser("triage"); t.add_argument("--hex", required=True); t.set_defaults(fn=cmd_triage)
    p = sub.add_parser("probe"); p.add_argument("--records", required=True); p.set_defaults(fn=cmd_probe)
    tb = sub.add_parser("tables"); tb.add_argument("--records", required=True)
    tb.add_argument("--block", type=int, default=16); tb.add_argument("--rounds", type=int, default=10)
    tb.add_argument("--layout", default="nonce||ctr"); tb.add_argument("--semantics", default="raw-line")
    tb.set_defaults(fn=cmd_tables)
    a = sub.add_parser("attack"); a.add_argument("--host", required=True); a.add_argument("--port", type=int, required=True)
    a.add_argument("--rounds", type=int, default=None); a.add_argument("--block", type=int, default=16)
    a.add_argument("--layout", default="nonce||ctr"); a.add_argument("--max-queries", type=int, default=4000)
    a.set_defaults(fn=cmd_attack)
    args = ap.parse_args()
    if getattr(args, "fn", None) is None or args.selftest:
        sys.exit(0 if selftest() else 1)
    sys.exit(args.fn(args) or 0)

if __name__ == "__main__":
    main()
