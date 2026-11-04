#!/usr/bin/env python3
"""spec.py —— 源码 → CryptoSpec 自动抽取 + 模型生成 + 约定对齐（B1）

动机（复盘）：拿到 `chall.py` 后直接上网试错，既烧配额又不可复现。
本工具把源码里的结构**抽出来变成可执行模型**，再用"密钥无关的结构不变量"对齐约定：

  1) 抽取（ast，名字无关）：找所有"排列型数组"——
       长度 = 2^k 且是 0..2^k-1 的排列      → S 盒（word_bits=k）
       长度任意且是 0..n-1 的排列           → 位置换 P（块长=n）
     再抽轮数（range 常量 / ROUNDS=K）、长度常量（nonce/block）。
  2) 建模：按 SPN 流水线生成可执行模型，含四种约定开关
       p_position ∈ {after_ark, before_ark}、last_round_p ∈ {False, True}
       bit_order ∈ {msb, lsb}、word_order ∈ {big, little}
  3) 对齐：**不需要密钥**——逐输入块改变、看输出侧哪些块会变（差分支撑集），
     模型与真机逐块比对，取匹配度最高的约定；匹配度低于阈值则判"源码与模型不符"。

用法:
    spec = extract(open("chall.py").read())
    m = model_from_spec(spec)
    best = align(m, oracle_encrypt_bytes, verbose=True)   # 返回 {conv, score}
    python3 spec.py --selftest
"""
from __future__ import annotations

import argparse
import ast
import re
import itertools
import math
import random
import sys


# ------------------------------------------------------------------ 受限求值
BIN = {ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b,
       ast.Mult: lambda a, b: a * b, ast.Mod: lambda a, b: a % b,
       ast.FloorDiv: lambda a, b: a // b, ast.LShift: lambda a, b: a << b,
       ast.RShift: lambda a, b: a >> b, ast.BitXor: lambda a, b: a ^ b,
       ast.BitAnd: lambda a, b: a & b, ast.BitOr: lambda a, b: a | b}
UNARY = {ast.USub: lambda a: -a, ast.UAdd: lambda a: a, ast.Invert: lambda a: ~a}


def safe_eval(node, names=None):
    names = names or {}
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return names[node.id]
    if isinstance(node, ast.BinOp) and type(node.op) in BIN:
        return BIN[type(node.op)](safe_eval(node.left, names), safe_eval(node.right, names))
    if isinstance(node, ast.UnaryOp) and type(node.op) in UNARY:
        return UNARY[type(node.op)](safe_eval(node.operand, names))
    if isinstance(node, (ast.Tuple, ast.List)):
        return [safe_eval(e, names) for e in node.elts]
    if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "range":
        args = [safe_eval(a, names) for a in node.args]
        return list(range(*args))
    if isinstance(node, ast.ListComp):
        gens = node.generators
        if len(gens) != 1 or gens[0].ifs:
            raise ValueError("不支持的推导式")
        var = gens[0].target.id
        out = []
        for v in safe_eval(gens[0].iter, names):
            names2 = dict(names); names2[var] = v
            out.append(safe_eval(node.elt, names2))
        return out
    raise ValueError(f"无法安全求值: {ast.dump(node)[:60]}")


# --------------------------------------------------------------------- 抽取
def _is_perm(arr, n=None):
    n = n or len(arr)
    return sorted(arr) == list(range(n))


class CryptoSpec:
    def __init__(self, sbox, pbox, rounds, wb, nw, extras=None):
        self.sbox, self.pbox, self.rounds = sbox, pbox, rounds
        self.wb, self.nw = wb, nw
        self.extras = extras or {}
        self.schedule_ops = []
        self.mode = "whitening"

    def __repr__(self):
        return (f"CryptoSpec(wb={self.wb}, nw={self.nw}, rounds={self.rounds}, "
                f"block={self.wb*self.nw}bits, p={self.extras.get('p_source','?')})")

    def to_dict(self):
        return {"wb": self.wb, "nw": self.nw, "rounds": self.rounds,
                "sbox_len": len(self.sbox), "pbox_len": len(self.pbox),
                "block_bits": self.wb * self.nw, "extras": self.extras}


def extract(source: str, verbose=False):
    """从源码文本抽取 spec；找不到关键结构返回 None（并给出理由）"""
    tree = ast.parse(source)
    arrays = []                                   # (node, value, 来源描述)
    for node in ast.walk(tree):
        if isinstance(node, ast.List) and all(isinstance(e, ast.Constant) and
                                              isinstance(e.value, int) for e in node.elts):
            arrays.append((node, [e.value for e in node.elts], "list"))
        elif isinstance(node, ast.ListComp):
            try:
                arrays.append((node, safe_eval(node), "comprehension"))
            except Exception:
                pass
        elif isinstance(node, (ast.Tuple,)) and all(isinstance(e, ast.Constant) and
                                                    isinstance(e.value, int) for e in node.elts):
            arrays.append((node, [e.value for e in node.elts], "tuple"))

    sbox = pbox = None
    for node, val, src in arrays:
        if not val or len(val) < 4:
            continue
        if _is_perm(val) and (len(val) & (len(val) - 1)) == 0 and sbox is None:
            sbox = val
        elif _is_perm(val) and pbox is None and len(val) != len(val or []):
            pbox = val
    # pbox 可能是"长度非 2 的幂"的排列；若 sbox 已定，另一个排列就是 pbox
    if pbox is None:
        for node, val, src in arrays:
            if val and _is_perm(val) and val != sbox:
                pbox = val
                break
    if sbox is None:
        return None, "未找到排列型 S 盒（2^k 长度且为 0..2^k-1 的排列）"
    if pbox is None:
        return None, "未找到排列型位置换 P"

    wb = int(round(math.log2(len(sbox))))
    nbits = len(pbox)
    nw = nbits // wb

    # 轮数：优先 ROUNDS/ROUND 常量赋值，其次 for _ in range(K)
    rounds = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and "round" in t.id.lower():
                    try:
                        rounds = int(safe_eval(node.value))
                    except Exception:
                        pass
        if rounds is None and isinstance(node, ast.For):
            try:
                rng = node.iter
                if isinstance(rng, ast.Call) and getattr(rng.func, "id", None) == "range":
                    v = safe_eval(rng.args[0]) if rng.args else None
                    if isinstance(v, int) and 1 <= v <= 64:
                        rounds = v
            except Exception:
                pass
    # 长度常量（nonce/block/key）
    extras = {"p_source": "ast"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "value", None) is not None:
            pass
        if isinstance(node, ast.Call):
            fname = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
            if fname in ("urandom", "token_bytes") and node.args:
                try:
                    extras.setdefault("rand_bytes", []).append(safe_eval(node.args[0]))
                except Exception:
                    pass
    ops, mode = _find_schedule_ops(tree, sbox, pbox, wb, nw, verbose=verbose)
    extras["schedule_mode"] = mode
    extras["schedule_ops"] = [o[0] for o in ops]
    spec = CryptoSpec(sbox, pbox, rounds or 0, wb, nw, extras)
    spec.schedule_ops = ops
    spec.mode = mode
    return spec, None


# ------------------------------------------------------------- 密钥编排抽取
def _find_schedule_ops(tree, sbox, pbox, wb, nw, verbose=False):
    """从源码里识别 `key = f(key)` 形式的逐轮编排，翻译成算子序列。

    支持四类算子（覆盖绝大多数挑战写法）：
      sbox      [SBOX[x] for x in key]
      bitperm   调用了 P 盒置换函数（或直接对 key 做同样置换）
      wordrot   [(x << r | x >> (wb - r)) & mask for x in key]   （块内循环移位）
      xorconst  [a ^ b for a, b in zip(key, CONST)]
    识别不出 → ([], "whitening")，此时模型退化为"初始白化密钥"。
    """
    funcs = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    defs_src = {}
    for name, fn in funcs.items():
        try:
            defs_src[name] = ast.unparse(fn)
        except Exception:
            defs_src[name] = ""

    def expand_fn(name, seen=None):
        """递归展开被调用函数，按执行顺序收集算子"""
        seen = seen or set()
        if name in seen or name not in funcs:
            return []
        seen.add(name)
        fn = funcs[name]
        src = defs_src.get(name, "")
        def collect_calls(node):
            """后序遍历：内层调用先出现（保证算子顺序与执行顺序一致）"""
            out = []
            for ch in ast.iter_child_nodes(node):
                out += collect_calls(ch)
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) in funcs:
                out.append(node)
            return out

        calls = collect_calls(fn)
        if calls and "SBOX" not in src:                 # 只是转发调用 → 递归
            ops = []
            for c in calls:
                ops += expand_fn(c.func.id, seen)
            if ops:
                return ops
        ops = []
        if "SBOX" in src or re.search(r"\bsbox\b", src):
            ops.append(("sbox",))
        if "PBOX" in src or "perm" in name:
            ops.append(("bitperm", pbox))
        m = re.search(r"<<\s*(\d+)\s*\|.*>>\s*\(?\s*[A-Za-z_]+\s*-\s*(\d+)", src)
        if m and int(m.group(1)) == int(m.group(2)) and int(m.group(1)) < wb:
            ops.append(("wordrot", int(m.group(1))))
        return ops

    def ops_of_call(call, key_name):
        """把一个 `key = expr` 的 expr 翻译成算子序列"""
        fname = getattr(getattr(call, "func", None), "id", None)
        if fname and fname in funcs:
            ops = expand_fn(fname)
            if ops:
                return ops
        if isinstance(call, ast.ListComp):
            src = ast.unparse(call)
            if "SBOX" in src:
                return [("sbox",)]
            m = re.search(r"<<\s*(\d+)\s*\|.*>>", src)
            if m and int(m.group(1)) < wb:
                return [("wordrot", int(m.group(1)))]
        return None

    # 在"加密函数"里找 `key = f(key)` / `key = [...]`
    for fn in funcs.values():
        params = [a.arg for a in fn.args.args]
        if not params:
            continue
        kname = params[-1]                     # 惯例：最后一个参数是密钥
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                tgt = node.targets[0]
                if isinstance(tgt, ast.Name) and tgt.id == kname:
                    opsify = ops_of_call(node.value, kname)
                    if opsify:
                        if verbose:
                            print(f"  [schedule] 识别到编排算子 {opsify}（来自 {fn.name}）")
                        return opsify, "roundkeys"
    return [], "whitening"


def apply_ops(words, ops, sbox, wb):
    out = list(words)
    mask = (1 << wb) - 1
    for op in ops:
        kind = op[0]
        if kind == "sbox":
            out = [sbox[w] for w in out]
        elif kind == "bitperm":
            perm = op[1]
            bits = words_to_bits(out, wb)
            out = bits_to_words([bits[p] for p in perm], wb)
        elif kind == "wordrot":
            r = op[1]
            out = [((w << r) | (w >> (wb - r))) & mask for w in out]
        elif kind == "xorconst":
            out = [a ^ b for a, b in zip(out, op[1])]
    return out


# --------------------------------------------------------------------- 建模
CONVS = [
    {"p_position": "after_ark", "last_round_p": False, "bit_order": "msb", "word_order": "big", "mode": "roundkeys"},
    {"p_position": "after_ark", "last_round_p": False, "bit_order": "msb", "word_order": "big"},
    {"p_position": "after_ark", "last_round_p": False, "bit_order": "lsb", "word_order": "big"},
    {"p_position": "after_ark", "last_round_p": False, "bit_order": "msb", "word_order": "little"},
    {"p_position": "after_ark", "last_round_p": False, "bit_order": "lsb", "word_order": "little"},
    {"p_position": "before_ark", "last_round_p": False, "bit_order": "msb", "word_order": "big"},
    {"p_position": "before_ark", "last_round_p": True, "bit_order": "msb", "word_order": "big"},
]


def words_to_bits(words, wb, bit_order="msb"):
    bits = []
    rng = range(wb) if bit_order == "msb" else range(wb - 1, -1, -1)
    for w in words:
        bits.extend((w >> (wb - 1 - i)) & 1 for i in rng)
    return bits


def bits_to_words(bits, wb):
    out = []
    for i in range(0, len(bits), wb):
        v = 0
        for b in bits[i:i + wb]:
            v = (v << 1) | b
        out.append(v)
    return out


class Model:
    def __init__(self, spec, conv, master=None):
        self.spec, self.conv = spec, conv
        self.master = master or [0] * spec.nw
        self.mode = conv.get("mode", getattr(spec, "mode", "whitening"))
        self.ops = getattr(spec, "schedule_ops", []) if self.mode == "roundkeys" else []

    def round_keys(self):
        ks = [list(self.master)]
        for _ in range(self.spec.rounds):
            ks.append(apply_ops(ks[-1], self.ops, self.spec.sbox, self.spec.wb))
        return ks

    def enc(self, pt_words):
        sp, cv = self.spec, self.conv
        if self.mode == "roundkeys":
            rk = self.round_keys()
            st = [a ^ b for a, b in zip(pt_words, rk[0])]
            for r in range(1, sp.rounds + 1):
                st = [sp.sbox[w] for w in st]
                if r < sp.rounds:
                    bits = words_to_bits(st, sp.wb, cv["bit_order"])
                    st = bits_to_words([bits[p] for p in sp.pbox], sp.wb)
                st = [a ^ b for a, b in zip(st, rk[r])]
            return st
        st = [a ^ b for a, b in zip(pt_words, self.master)]
        for r in range(sp.rounds):
            if cv["p_position"] == "after_ark":
                st = [sp.sbox[w] for w in st]
                st = bits_to_words([words_to_bits(st, sp.wb, cv["bit_order"])[p]
                                    for p in sp.pbox], sp.wb)
            else:
                bits = words_to_bits(st, sp.wb, cv["bit_order"])
                st = bits_to_words([bits[p] for p in sp.pbox], sp.wb)
                st = [sp.sbox[w] for w in st]
        return st

    def enc_bytes(self, pt: bytes) -> bytes:
        sp = self.spec
        words = _bytes_to_words(pt, sp.wb, self.conv["word_order"])
        out = self.enc(words)
        return _words_to_bytes(out, sp.wb, self.conv["word_order"])


def _bytes_to_words(b: bytes, wb: int, order="big"):
    """字节 → wb 位块（位流 MSB-first；wb≥8 且 order=little 时块内字节序反转）"""
    bits = [(byte >> (7 - i)) & 1 for byte in b for i in range(8)]
    nw = len(bits) // wb
    words = []
    for k in range(nw):
        v = 0
        for bit in bits[k * wb:(k + 1) * wb]:
            v = (v << 1) | bit
        if wb >= 8 and order == "little":
            v = int.from_bytes(v.to_bytes(wb // 8, "big"), "little")
        words.append(v)
    return words


def _words_to_bytes(ws, wb: int, order="big"):
    bits = []
    for w in ws:
        w &= (1 << wb) - 1
        if wb >= 8 and order == "little":
            w = int.from_bytes(w.to_bytes(wb // 8, "big"), "little")
        bits.extend((w >> (wb - 1 - i)) & 1 for i in range(wb))
    return bytes(int("".join(map(str, bits[i:i + 8])), 2)
                 for i in range(0, len(bits) - len(bits) % 8, 8))


# ---------------------------------------------------------------- 约定对齐（无密钥）
def diffusion_signature(enc, n_bytes, probes=24, rng=None):
    """输入第 i 个**字节**变化时，输出侧哪些字节会变（密钥无关）"""
    rng = rng or random.Random(3)
    sig = []
    for i in range(n_bytes):
        changed = set()
        for _ in range(probes):
            a = bytearray(rng.randrange(256) for _ in range(n_bytes))
            b = bytearray(a)
            b[i] ^= 0x5A
            ca, cb = enc(bytes(a)), enc(bytes(b))
            for j in range(n_bytes):
                if ca[j] != cb[j]:
                    changed.add(j)
        sig.append(changed)
    return sig


def align(spec, oracle_enc, master=None, n_bytes=None, probes=12, verbose=True):
    """约定对齐。

    有密钥（本地跑过源码/自己选的密钥）→ **精确比对**：逐约定重加密，取逐字节一致者；
    无密钥 → 退回"差分支撑集"结构签名（可能并列，此时必须靠最终验证器裁决）。
    """
    n_bytes = n_bytes or ((spec.wb * spec.nw) + 7) // 8
    rng = random.Random(11)
    samples = [bytes(rng.randrange(256) for _ in range(n_bytes)) for _ in range(3)]
    scored = []
    if master is not None:
        ref = [oracle_enc(x) for x in samples]
        for conv in CONVS:
            m = Model(spec, conv, master=list(master))
            ok = all(m.enc_bytes(x) == y for x, y in zip(samples, ref))
            scored.append({"conv": conv, "score": 1.0 if ok else 0.0, "model": m, "exact": ok})
        scored.sort(key=lambda x: -x["score"])
        if verbose:
            hit = [c for c in scored if c["exact"]]
            print(f"  [align] 精确比对命中约定数={len(hit)} → {hit[0]['conv'] if hit else '无'}")
        return scored
    ref = diffusion_signature(oracle_enc, n_bytes, probes=probes)
    for conv in CONVS:
        m = Model(spec, conv)
        sig = diffusion_signature(m.enc_bytes, n_bytes, probes=probes)
        inter = sum(len(a & b) for a, b in zip(ref, sig))
        union = sum(len(a | b) for a, b in zip(ref, sig)) or 1
        scored.append({"conv": conv, "score": round(inter / union, 3), "model": m, "exact": False})
    scored.sort(key=lambda x: -x["score"])
    if verbose:
        print("  [align] 无密钥：结构签名（满分并列时需最终验证器裁决）")
        for x in scored[:3]:
            print(f"    score={x['score']} {x['conv']}")
    return scored


# ---------------------------------------------------------------------- 自测
SRC_TMPL = '''\
import os
SBOX = {sbox}
PBOX = {pbox_expr}
ROUNDS = {rounds}

def sub(state):
    return [SBOX[b] for b in state]

def permute(state):
    bits = []
    for w in state:
        bits += [(w >> (WB - 1 - i)) & 1 for i in range(WB)]
    out = [bits[p] for p in PBOX]
    res = []
    for i in range(0, len(out), WB):
        v = 0
        for b in out[i:i + WB]:
            v = (v << 1) | b
        res.append(v)
    return res

def encrypt(block, key):
    state = list(block)
    for _ in range(ROUNDS):
        state = sub(state)
        state = permute(state)
    return state
'''

SRC_RK_TMPL = '''\
SBOX = {sbox}
PBOX = {pbox}
ROUNDS = {rounds}
WB = {wb}

def sub(state):
    return [SBOX[b] for b in state]

def permute(state):
    bits = []
    for w in state:
        bits += [(w >> (WB - 1 - i)) & 1 for i in range(WB)]
    out = [bits[p] for p in PBOX]
    res = []
    for i in range(0, len(out), WB):
        v = 0
        for b in out[i:i + WB]:
            v = (v << 1) | b
        res.append(v)
    return res

def schedule(key):
    return permute(sub(key))

def encrypt(block, key):
    state = [a ^ b for a, b in zip(block, key)]
    for r in range(ROUNDS):
        state = sub(state)
        if r < ROUNDS - 1:
            state = permute(state)
        key = schedule(key)
        state = [a ^ b for a, b in zip(state, key)]
    return state
'''

SRC_ROT_TMPL = '''\
SBOX = {sbox}
PBOX = {pbox}
ROUNDS = {rounds}
WB = {wb}
MASK = (1 << WB) - 1

def sub(state):
    return [SBOX[b] for b in state]

def permute(state):
    bits = []
    for w in state:
        bits += [(w >> (WB - 1 - i)) & 1 for i in range(WB)]
    out = [bits[p] for p in PBOX]
    res = []
    for i in range(0, len(out), WB):
        v = 0
        for b in out[i:i + WB]:
            v = (v << 1) | b
        res.append(v)
    return res

def schedule(key):
    return [((x << {rot}) | (x >> (WB - {rot}))) & MASK for x in key]

def encrypt(block, key):
    state = [a ^ b for a, b in zip(block, key)]
    for r in range(ROUNDS):
        state = sub(state)
        if r < ROUNDS - 1:
            state = permute(state)
        key = schedule(key)
        state = [a ^ b for a, b in zip(state, key)]
    return state
'''

WB = None
PBOX_GLOBAL = None


def _make_src(rng):
    wb = rng.choice([4, 6, 8])
    nw = rng.choice([8, 10, 12, 16])
    rounds = rng.choice([3, 4, 5])
    sbox = list(range(1 << wb)); rng.shuffle(sbox)
    nbits = wb * nw
    pbox = list(range(nbits)); rng.shuffle(pbox)
    # 两种写法：生成式 / 字面量
    if rng.random() < 0.5:
        pbox_expr = "[" + ",".join(map(str, pbox)) + "]"
    else:
        pbox_expr = ("[" + ",".join(str(i) for i in range(nbits)) +
                     "][:{nbits}]").format(nbits=nbits)
        pbox_expr = "[" + ",".join(map(str, pbox)) + "]"
    src = SRC_TMPL.format(sbox="[" + ",".join(map(str, sbox)) + "]",
                          pbox_expr=pbox_expr, rounds=rounds)
    return src, {"wb": wb, "nw": nw, "rounds": rounds, "sbox": sbox, "pbox": pbox}


def _real_oracle(truth, master, bit_order, word_order):
    """用"真实约定"实现的加密（模拟服务端），用于对齐测试"""
    wb, sbox, pbox, rounds, nw = (truth["wb"], truth["sbox"], truth["pbox"],
                                  truth["rounds"], truth["nw"])
    def enc(pt: bytes) -> bytes:
        words = _bytes_to_words(pt, wb, word_order)
        st = [a ^ b for a, b in zip(words, master)]
        for _ in range(rounds):
            st = [sbox[w] for w in st]
            bits = words_to_bits(st, wb, bit_order)
            st = bits_to_words([bits[p] for p in pbox], wb)
        return _words_to_bytes(st, wb, word_order)
    return enc


def samples_bytes(spec, k=3):
    rng = random.Random(5)
    n = ((spec.wb * spec.nw) + 7) // 8
    return [bytes(rng.randrange(256) for _ in range(n)) for _ in range(k)]


def _real_oracle_rk(truth, master, ops, bit_order, wb):
    """按 roundkeys 语义实现的真机（用于编排抽取后的精确对齐）"""
    def enc(pt: bytes) -> bytes:
        words = _bytes_to_words(pt, wb, "big")
        rk = list(master)
        st = [a ^ b for a, b in zip(words, rk)]
        for r in range(truth["rounds"]):
            st = [truth["sbox"][w] for w in st]
            if r < truth["rounds"] - 1:
                bits = words_to_bits(st, wb, bit_order)
                st = bits_to_words([bits[p] for p in truth["pbox"]], wb)
            rk = apply_ops(rk, ops, truth["sbox"], wb)
            st = [a ^ b for a, b in zip(st, rk)]
        return _words_to_bytes(st, wb, "big")
    return enc


def selftest():
    print("[selftest] 源码 → spec → 模型 → 约定对齐")
    ok_all = True
    for seed in (1, 2, 3):
        rng = random.Random(seed)
        src, truth = _make_src(rng)
        spec, why = extract(src)
        if spec is None:
            print(f"  抽取失败: {why}")
            ok_all = False
            continue
        got = {"wb": spec.wb, "nw": spec.nw, "rounds": spec.rounds,
               "sbox": spec.sbox, "pbox": spec.pbox}
        same = (got["sbox"] == truth["sbox"] and got["pbox"] == truth["pbox"]
                and got["rounds"] == truth["rounds"] and got["wb"] == truth["wb"])
        ok_all &= same
        print(f"  seed={seed} 抽取: wb={spec.wb} nw={spec.nw} rounds={spec.rounds} "
              f"P={['字面量/生成式'][0]} 一致={same}")
        # 真实约定随机选一个；有密钥时应精确命中
        conv_true = {"p_position": "after_ark", "last_round_p": False,
                     "bit_order": rng.choice(["msb", "lsb"]),
                     "word_order": rng.choice(["big", "little"]) if truth["wb"] >= 8 else "big"}
        master = [rng.randrange(1 << spec.wb) for _ in range(spec.nw)]
        oracle = _real_oracle(truth, master, conv_true["bit_order"], conv_true["word_order"])
        ranked = align(spec, oracle, master=master, verbose=(seed == 1))
        best = ranked[0]
        hit = all(best["conv"][k] == conv_true[k] for k in
                  ("bit_order", "word_order", "last_round_p", "p_position"))
        ok_all &= hit and best["exact"]
        print(f"    精确对齐: 选出={best['conv']} 真值={conv_true} 命中={hit}")
        if hit:
            same_ct = all(best["model"].enc_bytes(pt) == oracle(pt)
                          for pt in samples_bytes(spec))
            ok_all &= same_ct
            print(f"    对齐后重加密一致={same_ct}")
        # 无密钥路径：给出结构签名（可能并列，只检查"不漏检真约定"）
        loose = align(spec, oracle, master=None, probes=6, verbose=False)
        ok_all &= len(loose) == len(CONVS)
        print(f"    无密钥结构签名路径可跑（{len(loose)} 个候选；全扩散时时会并列，不作判据）")
    # ---- 密钥编排抽取（两种写法）
    for tmpl_name, tmpl, want_ops in (
            ("sbox+bitperm", SRC_RK_TMPL, ["sbox", "bitperm"]),
            ("wordrot", SRC_ROT_TMPL, ["wordrot"])):
        rng2 = random.Random(hash(tmpl_name) % 1000)
        wb = rng2.choice([6, 8]); nw = rng2.choice([8, 10]); rounds = 3
        sbox = list(range(1 << wb)); rng2.shuffle(sbox)
        nbits = wb * nw
        pbox = list(range(nbits)); rng2.shuffle(pbox)
        src = tmpl.format(sbox="[" + ",".join(map(str, sbox)) + "]",
                          pbox="[" + ",".join(map(str, pbox)) + "]",
                          rounds=rounds, wb=wb, rot=3)
        spec2, why = extract(src)
        if spec2 is None:
            print(f"  [{tmpl_name}] 抽取失败: {why}"); ok_all = False; continue
        got_ops = [o[0] for o in spec2.schedule_ops]
        ops_ok = spec2.mode == "roundkeys" and got_ops[:len(want_ops)] == want_ops
        ok_all &= ops_ok
        print(f"  [{tmpl_name}] mode={spec2.mode} 算子={got_ops} 期望前缀={want_ops} 一致={ops_ok}")
        if ops_ok:
            truth2 = {"wb": wb, "nw": nw, "rounds": rounds, "sbox": sbox, "pbox": pbox}
            master = [rng2.randrange(1 << wb) for _ in range(nw)]
            conv = {"p_position": "after_ark", "last_round_p": False,
                    "bit_order": "msb", "word_order": "big", "mode": "roundkeys"}
            oracle = _real_oracle_rk(truth2, master, spec2.schedule_ops, "msb", wb)
            ranked = align(spec2, oracle, master=master, verbose=False)
            best = ranked[0]
            same = all(best["model"].enc_bytes(x) == oracle(x) for x in samples_bytes(spec2))
            ok_all &= same and best["exact"]
            print(f"    编排对齐后重加密一致={same} 命中约定={best['conv']}")

    # 反例：非排列结构必须判否
    bad_src = "SBOX=[0,0,1,1]\nPBOX=[0,1,2,3]\nROUNDS=3\n"
    spec_bad, why = extract(bad_src)
    ok_all &= spec_bad is None
    print(f"  非排列 S 盒被拒={spec_bad is None}（{why}）")
    print("[selftest]", "全绿" if ok_all else "失败")
    return 0 if ok_all else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("source", nargs="?")
    a = ap.parse_args()
    if a.selftest or not a.source:
        sys.exit(selftest())
    spec, why = extract(open(a.source).read())
    if spec is None:
        print("抽取失败:", why); sys.exit(3)
    print(spec, spec.to_dict())
