#!/usr/bin/env python3
"""macwin.py —— 位窗口截断 CBC-MAC：隐藏位判定 + 链值消去伪造构造器

动机（复盘）：一类"安全 MAC"实现把末块密文按 **位串切片** 截断输出（例如只输出
前 63 位或后 63 位）。这类实现常同时具备两个可组合的性质：
  (1) 填充只作用于**最后一块**且"整块不再补"，于是同一末块有两条**孪生消息**
      （对齐形 / 少一字节的补形）—— 二者末块相同 ⇒ 末块密文 C 相同，
      但走不同分支 ⇒ 输出的**位窗口不同**。两条查询即可拼回 C 的大部分。
  (2) CBC 链可**消去**：消息 A || (A xor E(A)) 的末块输入恰为 A，故末块密文 = E(A)。
所以：先用孪生两条恢复 C，再用"猜隐藏位 + 消去"造出未查询过的新消息，
其 tag 就等于一开始那条 1 块消息的 tag。

本工具把上面判据参数化（**结构化属性键，不含任何题目信息**）：
  --block N            块字节数
  --pad last-only|always|none
  --win-a S:E          对齐形（末块恰满）输出的位段，MSB 优先切片 [S:E)
  --win-p S:E          补形输出的位段
  --twin-byte 0x01     补形末块要求"整块末字节"取的值（PKCS#7 的 1 字节补）

用法:
  macwin.py analyze --block 16 --pad last-only --win-a 0:63 --win-p 65:128
  macwin.py forge --block 16 --pad last-only --win-a 0:63 --win-p 65:128 \
      --a 53656b6169... --t-a <hex> --t-p <hex> --guess 0,1
  macwin.py selftest          # 用玩具 PRP 自模拟, 端到端验证伪造成立
退出码: 0 成功 / 1 失败(含 selftest 失败)
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import random
import sys

# ---------------------------------------------------------------- 位窗口模型

class Scheme:
    """bs 字节块 + 位段窗口 + 只补末块的 PKCS#7 变体。"""

    def __init__(self, block=16, pad="last-only", win_a=(0, 63), win_p=(65, 128)):
        self.block = block
        self.pad = pad
        self.win_a = tuple(win_a)
        self.win_p = tuple(win_p)
        self.nbits = block * 8

    # ---- 结构化分析 -------------------------------------------------
    def windows(self):
        """返回 (对齐窗口集合, 补形窗口集合), 均为 MSB 索引集合。"""
        a = set(range(*self.win_a))
        p = set(range(*self.win_p))
        return a, p

    def hidden_bits(self):
        a, p = self.windows()
        return sorted(set(range(self.nbits)) - (a | p))

    def candidates(self):
        return 1 << len(self.hidden_bits())

    def twin_feasible(self):
        """孪生对是否存在：填充只补末块, 且补形窗口与对齐窗口不同。"""
        if self.pad != "last-only":
            return False, "pad=always 时对齐形会多出一个整块, 末块序列不再相同"
        if self.win_a == self.win_p:
            return False, "两形窗口相同 -> 孪生两条冗余, 无法恢复 C"
        return True, "ok"

    def explain(self):
        a, p = self.windows()
        hb = self.hidden_bits()
        ok, why = self.twin_feasible()
        out = [
            f"block={self.block} pad={self.pad} nbits={self.nbits}",
            f"aligned window : MSB {self.win_a[0]}..{self.win_a[1]-1}  ({len(a)} bit)",
            f"padded  window : MSB {self.win_p[0]}..{self.win_p[1]-1}  ({len(p)} bit)",
            f"hidden bits    : {hb}  -> 候选数 2^{len(hb)} = {self.candidates()}",
            f"twin (孪生对)  : {'可用' if ok else '不可用'} ({why})",
            f"攻击代价       : 每条连接 2 次 MAC 查询 + 1 次验证, 命中率 1/{self.candidates()}（可重连续刷）",
        ]
        return "\n".join(out)

    # ---- 构造 -------------------------------------------------------
    def build_plain(self, a: bytes) -> bytes:
        """选一个末块末字节满足补形条件的 A。"""
        if self.pad == "last-only":
            return a[:-1] + b"\x01"
        return a

    def reconstruct(self, t_a: str, t_p: str, guess: tuple[int, ...]) -> int:
        """按两个窗口 + 隐藏位猜测拼回整块密文（返回整数）。"""
        va, vp = int(t_a, 16), int(t_p, 16)
        a, p = self.windows()
        v = 0
        # 逐位摆放：窗口值按 MSB 优先填入各自位段（右对齐语义）
        for idx in sorted(a):
            shift = len(a) - 1 - (idx - min(a))
            v |= ((va >> shift) & 1) << (self.nbits - 1 - idx)
        for idx in sorted(p):
            shift = len(p) - 1 - (idx - min(p))
            v |= ((vp >> shift) & 1) << (self.nbits - 1 - idx)
        for bit, idx in zip(guess, self.hidden_bits()):
            v |= (bit & 1) << (self.nbits - 1 - idx)
        return v


# ---------------------------------------------------------------- 玩具 PRP
# selftest 用：bs 字节 Feistel + sha256 派生轮函数（保证可当 PRP 用，且无外部依赖）
def _prp(block: int):
    rnd = block // 2

    def enc(key: bytes, x: bytes) -> bytes:
        l, r = x[:rnd], x[rnd:]
        for i in range(6):
            f = hashlib.sha256(key + bytes([i]) + r).digest()[:rnd]
            l, r = r, bytes(a ^ b for a, b in zip(l, f))
        return l + r
    return enc


def simulate(scheme: Scheme, key: bytes, msg: bytes, enc):
    """按结构化属性模拟一次 MAC，返回 (tag_int, tag_len_bytes)。"""
    bs = scheme.block
    blocks = [msg[i:i+bs] for i in range(0, len(msg), bs)] or [b""]
    padded = False
    last = blocks[-1]
    if len(last) != bs and scheme.pad in ("last-only", "always"):
        n = bs - len(last)
        blocks[-1] = last + bytes([n]) * n
        padded = True
    elif len(last) == bs and scheme.pad == "always":
        blocks.append(bytes([bs]) * bs)   # 标准 PKCS#7：整块也补
        padded = True
    prev = bytes(bs)
    for b in blocks:
        prev = enc(key, bytes(x ^ y for x, y in zip(b, prev)))
    C = int.from_bytes(prev, "big")
    s, e = (scheme.win_p if padded else scheme.win_a)
    width = e - s
    return (C >> (scheme.nbits - e)) & ((1 << width) - 1)


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


# ---------------------------------------------------------------- 攻击
def attack_once(scheme: Scheme, key: bytes, enc, guess: tuple[int, ...], a_block: bytes):
    """返回 (成功?, 伪造消息, 应提交 tag_hex)"""
    A = scheme.build_plain(a_block)
    t_a = simulate(scheme, key, A, enc)
    t_p = simulate(scheme, key, A[:-1], enc)
    C = scheme.reconstruct(f"{t_a:x}", f"{t_p:x}", guess)
    D = xor(A, C.to_bytes(scheme.block, "big"))
    forged = A + D
    tag = simulate(scheme, key, forged, enc)
    ok = tag == t_a
    return ok, forged, f"{t_a:x}", t_a, tag


def cmd_analyze(args):
    print(Scheme(args.block, args.pad, _range(args.win_a), _range(args.win_p)).explain())
    return 0


def _range(s):
    a, b = s.split(":")
    return (int(a), int(b))


def cmd_forge(args):
    sc = Scheme(args.block, args.pad, _range(args.win_a), _range(args.win_p))
    hb = sc.hidden_bits()
    if len(args.guess) != len(hb):
        print(f"隐藏位有 {len(hb)} 个, --guess 需要 {len(hb)} 位", file=sys.stderr)
        return 1
    A = bytes.fromhex(args.a)
    if len(A) != sc.block:
        print("--a 必须是整块", file=sys.stderr); return 1
    C = sc.reconstruct(args.t_a, args.t_p, args.guess)
    D = xor(A, C.to_bytes(sc.block, "big"))
    print("recovered C  =", C.to_bytes(sc.block, "big").hex())
    print("forged msg   =", (A + D).hex())
    print("submit tag   =", args.t_a)
    return 0


def cmd_selftest(args):
    """端到端：随机 key 下反复攻击，直到命中（命中率 1/候选数）。"""
    random.seed(0)
    fails = 0
    for name, sc in [
        ("dual-window 63/63", Scheme(16, "last-only", (0, 63), (65, 128))),
        ("full windows",      Scheme(16, "last-only", (0, 64), (64, 128))),
    ]:
        hb = sc.hidden_bits()
        enc = _prp(sc.block)
        if not sc.hidden_bits() and sc.win_a != sc.win_p:
            pass
        ok_any, tries = False, 0
        for _ in range(min(64, 4 * sc.candidates())):
            key = bytes(random.getrandbits(8) for _ in range(16))
            guess = tuple(random.getrandbits(1) for _ in hb)
            ok, forged, tag, t_a, got = attack_once(sc, key, enc, guess, b"Sekai" + bytes(10) + b"\x01")
            tries += 1
            if ok:
                ok_any = True
                break
        print(f"[{'PASS' if ok_any else 'FAIL'}] {name}: 隐藏位={hb} 候选={sc.candidates()} 命中于第 {tries} 次")
        if not ok_any:
            fails += 1
    # 结构判定：pad=always 时孪生不可用
    bad = Scheme(16, "always", (0, 63), (65, 128))
    feas, why = bad.twin_feasible()
    print(f"[{'PASS' if not feas else 'FAIL'}] pad=always 判为不可孪生: {why}")
    if feas:
        fails += 1
    print("SELFTEST", "OK" if fails == 0 else f"{fails} FAIL")
    return 0 if fails == 0 else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("--selftest", "selftest") and len(argv) == 1:
        return cmd_selftest(argparse.Namespace())
    ap = argparse.ArgumentParser(description="位窗口截断 CBC-MAC 攻击工具")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("analyze", "forge", "selftest"):
        p = sub.add_parser(name)
        p.add_argument("--block", type=int, default=16)
        p.add_argument("--pad", default="last-only", choices=["last-only", "always", "none"])
        p.add_argument("--win-a", default="0:63")
        p.add_argument("--win-p", default="65:128")
        if name == "forge":
            p.add_argument("--a", required=True, help="整块 hex（末字节会被改成 0x01）")
            p.add_argument("--t-a", required=True, help="对齐形 tag")
            p.add_argument("--t-p", required=True, help="补形 tag")
            p.add_argument("--guess", required=True, help="隐藏位猜测，逗号分隔，如 0,1")
    args = ap.parse_args(argv)  # noqa
    if args.cmd == "forge":
        args.guess = [int(x) for x in args.guess.replace(" ", "").split(",") if x != ""]
        return cmd_forge(args)
    if args.cmd == "analyze":
        return cmd_analyze(args)
    return cmd_selftest(args)


if __name__ == "__main__":
    sys.exit(main())
