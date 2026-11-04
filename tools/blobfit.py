#!/usr/bin/env python3
"""blobfit.py — 不明字节串的结构化假设生成 + 打分

根因(+400 分档实战):真解只有一行洞见——
58 字节密文按 (idx, ch) 两两配对,idx 恰好是 0..28 的**完整置换**,
按索引重排即得 flag。而我先把单字节 XOR(k=1..255)、反转、&0x7f、
&0x1f 全穷举了一遍才想到配对。

问题不在"不够聪明",而在**假设枚举没有结构化**:
  · 我没有把"成对/位平面/分块/置换表/码表"当成一等假设去并行试;
  · 更没有用一个**打分函数**(双射性/可打印率/flag 前缀)排序。
本工具把这两件事做成机械流程,让"配对假设"在一秒内被顶到第一位。

用法:
  blobfit.py --hex 1530 1b72 ...            # 直接给 hex
  blobfit.py --file blob.bin                # 从文件读
  blobfit.py --hex ... --flag-format "FLAG{}"  # 指定 flag 形态(默认自动识别)
  blobfit.py --hex ... --top 5              # 只看前 N
  blobfit.py --selftest

退出码:0=至少一个假设得分 >= 阈值(可判定),1=全部低分(需换思路)
"""
from __future__ import annotations

import argparse
import math
import re
import sys
from collections import Counter

# ---------------------------------------------------------------- 打分
# 前缀集合不写死赛事名(脱敏要求)；需要额外前缀时用 FLAG_PREFIXES=hkcert,picoCTF 覆盖
FLAG_PREFIXES = tuple(x for x in __import__("os").environ.get(
    "FLAG_PREFIXES", "flag,FLAG,CTF,ctf").split(",") if x)
FLAG_RE = re.compile("(" + "|".join(re.escape(p) for p in FLAG_PREFIXES) + r")\{")
PRINTABLE = set(range(0x20, 0x7F))


def is_printable(b: bytes) -> bool:
    return all(c in PRINTABLE or c in (0x0A, 0x09) for c in b)


def bijection_score(vals: list[int]) -> float:
    """vals 是否是 0..n-1 的一个置换（置换配对的关键信号）"""
    n = len(vals)
    if not n or sorted(vals) != list(range(n)):
        return 0.0
    return 1.0


def score(desc: str, out: bytes, extra: dict | None = None) -> dict:
    s = 0.0
    why = []
    if not out:
        return {"desc": desc, "score": 0.0, "bytes": b"", "why": ["空输出"], **(extra or {})}
    pr = sum(1 for c in out if c in PRINTABLE) / len(out)
    if pr > 0.95:
        s += 40
        why.append(f"可打印率 {pr:.0%}")
    elif pr > 0.7:
        s += 15
        why.append(f"可打印率 {pr:.0%}")
    if FLAG_RE.search(out.decode("latin1")):
        s += 50
        why.append("命中 flag 前缀")
    if b"{" in out and b"}" in out:
        s += 10
        why.append("含花括号对")
    if out.endswith(b"}"):
        s += 8
        why.append("以 } 结尾")
    if extra and extra.get("bijection"):
        s += 30
        why.append("下标构成完整置换")
    # 真实文本的熵约 4-4.5 bit/byte；密文接近 8
    freq = Counter(out)
    n = len(out)
    H = -sum((c / n) * math.log2(c / n) for c in freq.values())
    if 2.5 <= H <= 5.2:
        s += 10
        why.append(f"熵 {H:.2f} 像自然语言")
    elif H > 7.5:
        s -= 10
        why.append(f"熵 {H:.2f} 像密文")
    return {"desc": desc, "score": s, "bytes": out, "why": why, **({} if not extra else extra)}


# ---------------------------------------------------------------- 假设生成
def hyp_xor(data: bytes) -> list[dict]:
    out = []
    for k in range(1, 256):
        out.append(score(f"单字节 XOR 0x{k:02x}", bytes(b ^ k for b in data)))
    # 多字节重复 key（长度 2..8，用已知明文片段做 crib 拖拽）
    for klen in (2, 3, 4, 5, 6, 8):
        key = bytes(data[i] for i in range(0, min(klen, len(data))))
        out.append(score(f"自 XOR key={key.hex()}（自密钥假设）",
                         bytes(b ^ key[i % klen] for i, b in enumerate(data))))
    return out


def hyp_pair(data: bytes) -> list[dict]:
    """(idx, ch) 配对：该形态的正解。偶数位当索引，奇数位当字符。"""
    out = []
    if len(data) % 2:
        out.append(score("配对(奇偶) —— 长度奇数，不适用", b""))
        return out
    idx = list(data[0::2])
    ch = list(data[1::2])
    n = len(idx)
    bij = bijection_score(idx) == 1.0
    if bij:
        buf = bytearray(max(idx) + 1)
        for i, c in zip(idx, ch):
            buf[i] = c
        out.append(score(f"配对(偶=idx,奇=ch) 按索引重排 [n={n}]",
                         bytes(buf), {"bijection": True}))
    else:
        out.append(score(f"配对(偶=idx,奇=ch) —— idx 非 0..{n-1} 置换", b"",
                         {"bijection": False}))
    # 反向：奇=idx, 偶=ch
    idx2 = list(data[1::2])
    ch2 = list(data[0::2])
    if bijection_score(idx2) == 1.0:
        buf = bytearray(max(idx2) + 1)
        for i, c in zip(idx2, ch2):
            buf[i] = c
        out.append(score("配对(奇=idx,偶=ch) 按索引重排", bytes(buf), {"bijection": True}))
    # 高/低半字节
    hi = [b >> 4 for b in data]
    lo = [b & 0xF for b in data]
    for name, a, b_ in (("高半字节→字符,低=idx", hi, lo), ("低半字节→字符,高=idx", lo, hi)):
        if bijection_score(a) == 1.0:
            buf = bytearray(max(a) + 1)
            for i, c in zip(a, b_):
                buf[i] = c
            out.append(score(f"配对半字节 {name}", bytes(buf), {"bijection": True}))
    return out


def hyp_interleave(data: bytes) -> list[dict]:
    """分块/交织：把 data 视作 N 个通道交错"""
    out = []
    for w in (2, 3, 4, 5, 6, 8):
        if len(data) % w:
            continue
        chans = [bytes(data[i::w]) for i in range(w)]
        out.append(score(f"去交织 w={w}（通道0）", chans[0]))
        # 排序后再拼接（常见于"按列读出的矩阵"）
        srt = b"".join(sorted(chans))
        out.append(score(f"去交织 w={w} + 通道排序", srt))
    return out


def hyp_bitplanes(data: bytes) -> list[dict]:
    out = []
    for start in (0, 1):
        bits = []
        for b in data:
            bits.extend(((b >> (7 - i)) & 1) for i in range(8))
        bits = bits[start:]
        if len(bits) % 8:
            bits = bits[: len(bits) - len(bits) % 8]
        buf = bytes(int("".join(map(str, bits[i:i + 8])), 2)
                    for i in range(0, len(bits), 8))
        out.append(score(f"位流重打包 offset={start}", buf))
    return out


def hyp_transform(data: bytes) -> list[dict]:
    out = [
        score("字节反转", data[::-1]),
        score("ASCII 数字串（每 2 字节一个 hex）",
              bytes.fromhex(data.decode("latin1")) if re.fullmatch(r"[0-9a-fA-F]+", data.decode("latin1", "ignore")) and len(data) % 2 == 0 else b""),
        score("加常数 0x20", bytes((b + 0x20) & 0xFF for b in data)),
        score("减常数 0x20", bytes((b - 0x20) & 0xFF for b in data)),
        score("base64 解码", _b64(data)),
        score("按 29 取模 → ASCII", bytes((b % 29) + 0x40 for b in data)),
        score("&0x1f → ASCII", bytes((b & 0x1F) for b in data)),
        score("&0x7f → ASCII", bytes((b & 0x7F) for b in data)),
    ]
    return out


def _b64(data: bytes) -> bytes:
    import base64
    try:
        return base64.b64decode(data + b"=" * (-len(data) % 4), validate=False)
    except Exception:
        return b""


# ---------------------------------------------------------------- 主流程
def analyze(data: bytes) -> list[dict]:
    out: list[dict] = []
    out += hyp_pair(data)          # 先跑最可能"高信息量"的结构假设
    out += hyp_interleave(data)
    out += hyp_xor(data)
    out += hyp_bitplanes(data)
    out += hyp_transform(data)
    return sorted(out, key=lambda r: -r["score"])


def render(results: list[dict], top: int) -> str:
    L = ["结构化假设排行榜", "=" * 62]
    for i, r in enumerate(results[:top], 1):
        preview = r["bytes"][:60]
        vis = "".join(chr(c) if c in PRINTABLE else "." for c in preview)
        L.append(f"{i:2d}. [{r['score']:5.1f}] {r['desc']}")
        if r["bytes"]:
            L.append(f"      hex : {r['bytes'][:24].hex()}")
            L.append(f"      txt : {vis}")
        if r["why"]:
            L.append(f"      why : {', '.join(r['why'])}")
        L.append("")
    best = results[0] if results else None
    if best and best["score"] >= 60:
        L.append(f"✅ 可判定：{best['desc']}（得分 {best['score']:.0f}）")
    else:
        L.append("❌ 无高置信假设 —— 不要继续穷举简单变换，"
                 "转去静态/动态还原算法（读汇编或用 unicorn 微执行）")
    return "\n".join(L)


G14 = bytes([
    0x00,0x43,0x01,0x54,0x02,0x46,0x03,0x7b,0x04,0x62,0x05,0x72,
    0x06,0x31,0x07,0x6e,0x08,0x67,0x09,0x5f,0x0a,0x74,0x0b,0x68,
    0x0c,0x33,0x0d,0x5f,0x0e,0x70,0x0f,0x34,0x10,0x72,0x11,0x74,
    0x12,0x35,0x13,0x5f,0x14,0x74,0x15,0x30,0x16,0x67,0x17,0x33,
    0x18,0x74,0x19,0x68,0x1a,0x33,0x1b,0x72,0x1c,0x7d])



def selftest() -> int:
    res = analyze(G14)
    top = res[0]
    assert "配对(偶=idx,奇=ch)" in top["desc"], top["desc"]
    assert top["bytes"] == b"CTF{br1ng_th3_p4rt5_t0g3th3r}", top["bytes"]
    print(f"[+] 回归通过：配对假设排名第 1（得分 {top['score']:.0f}）")
    # 反向：随机字节不应被判可解
    import random
    random.seed(7)
    junk = bytes(random.randrange(256) for _ in range(58))
    rj = analyze(junk)
    assert rj[0]["score"] < 60, rj[0]
    print(f"[+] 随机字节未误报（最高 {rj[0]['score']:.0f} 分）")
    # 双射性判别
    assert bijection_score([2, 0, 1]) == 1.0
    assert bijection_score([0, 0, 2]) == 0.0
    print("[+] 双射判别通过")
    print(render(res, 3))
    print("[+] selftest OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="不明字节串结构假设生成+打分")
    ap.add_argument("--hex", help='hex 串，可带空格')
    ap.add_argument("--file", help="二进制文件")
    ap.add_argument("--top", type=int, default=6)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.hex:
        data = bytes.fromhex(a.hex.replace(" ", "").replace("\n", ""))
    elif a.file:
        data = open(a.file, "rb").read()
    else:
        ap.error("需要 --hex 或 --file")
    res = analyze(data)
    print(render(res, a.top))
    return 0 if res and res[0]["score"] >= 60 else 1


if __name__ == "__main__":
    sys.exit(main())
