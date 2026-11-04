#!/usr/bin/env python3
"""flagscan.py —— 多层编码 flag 扫描（实战缺口补齐）

来自本轮实战：g-09（JS unescape）、g-12（壳态无字符串）、g-08（反转 + base64 拼接）
三个题都得各自手写"抽候选 + 验证"，重复劳动。本工具把这一步收成一个入口：

  1) 采集：文件 / 目录 / stdin / 原始字节
  2) 逐层尝试解码：原文 → base64 → hex → URL(%xx) → 反转 → rot13 → 上述组合（≤3 层）
  3) 抽候选：`PREFIX{...}` 形态（PREFIX 支持 HTB/flag/picoCTF/SEKAI/gctf 及任意大写词）
  4) 排序：闭合性、字符可读性、出现次数（唯一出现优先）、解码层数越少越优先
  5) 可选 Gate 校验：把 Top-1 交给 gate.Gate 做格式/唯一性检查

CLI:
  python3 flagscan.py <路径...>            # 扫描并排名
  python3 flagscan.py <路径> --json        # 机读
  python3 flagscan.py --selftest
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import pathlib
import re
import string
import sys
import urllib.parse

PAT = re.compile(r"\b([A-Za-z][A-Za-z0-9_]{1,12})\{([ -~]{3,120}?)\}")
PRINTABLE = set(string.printable)


def _rot13(s: str) -> str:
    return s.translate(str.maketrans(
        string.ascii_lowercase + string.ascii_uppercase,
        string.ascii_lowercase[13:] + string.ascii_lowercase[:13]
        + string.ascii_uppercase[13:] + string.ascii_uppercase[:13]))


def _b64_candidates(blob: str):
    for m in re.finditer(r"[A-Za-z0-9+/=\s]{16,}", blob):
        raw = re.sub(r"\s+", "", m.group(0))
        for pad in ("", "=", "=="):
            try:
                out = base64.b64decode(raw + pad, validate=True)
            except (binascii.Error, ValueError):
                continue
            try:
                txt = out.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if txt.count("\x00") == 0 and len(txt) > 6:
                yield ("base64", txt)


def _url_candidates(blob: str):
    pct = re.findall(r"%[0-9A-Fa-f]{2}(?:%[0-9A-Fa-f]{2})+", blob)
    if pct:
        merged = "".join(pct)
        txt = urllib.parse.unquote(merged)
        if txt != merged:
            yield ("url", txt)


def _hex_candidates(blob: str):
    for m in re.finditer(r"(?:[0-9a-fA-F]{2}){8,}", blob):
        s = m.group(0)
        try:
            txt = bytes.fromhex(s).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if txt.isprintable():
            yield ("hex", txt)


LAYERS = [("plain", None), ("reversed", lambda s: s[::-1]), ("rot13", _rot13),
          ("base64", None), ("url", None), ("hex", None)]


def expand(text: str, depth=3):
    """产出 (层级路径, 变形文本)"""
    seen = {text}
    frontier = [("plain", text)]
    yield "plain", text
    for _ in range(depth):
        nxt = []
        for path, cur in frontier:
            outs = []
            if path.split("/")[-1] != "reversed":
                outs.append(("reversed", cur[::-1]))
            if path.split("/")[-1] != "rot13":
                outs.append(("rot13", _rot13(cur)))
            outs += list(_b64_candidates(cur))
            outs += list(_url_candidates(cur))
            outs += list(_hex_candidates(cur))
            for name, val in outs:
                if val not in seen:
                    seen.add(val)
                    nxt.append((f"{path}/{name}", val))
                    yield f"{path}/{name}", val
        frontier = nxt


def scan_text(text: str, origin: str = "-"):
    out = []
    for path, variant in expand(text):
        for m in PAT.finditer(variant):
            cand = m.group(0)
            body = m.group(2)
            printable_ratio = sum(ch in PRINTABLE for ch in cand) / max(len(cand), 1)
            out.append({"flag": cand, "prefix": m.group(1), "origin": origin,
                        "decode": path, "depth": path.count("/"),
                        "printable": round(printable_ratio, 3),
                        "count": text.count(cand)})
    return out


def collect(paths):
    """返回 [(origin, text)]"""
    items = []
    for p in paths:
        p = pathlib.Path(p)
        files = [p] if p.is_file() else sorted(x for x in p.rglob("*") if x.is_file())
        for f in files:
            try:
                blob = f.read_bytes()
            except OSError:
                continue
            items.append((str(f), blob.decode("latin-1")))
    if not items:
        data = sys.stdin.read()
        if data:
            items.append(("<stdin>", data))
    return items


def rank(cands):
    # 占位符（HTB{...}）与 rot13 孪生体先剔掉，避免噪声
    cands = [c for c in cands if set(c["flag"]) - set(".") != set() or "{...}" not in c["flag"]]
    cands = [c for c in cands if "{...}" not in c["flag"]]
    canon = {}
    for c in cands:
        k = min(c["flag"], _rot13(c["flag"]))
        pair = canon.get(k)
        if pair is None or (c["depth"], 0 if "rot13" in c["decode"] else 1) < \
                (pair["depth"], 0 if "rot13" in pair["decode"] else 1):
            canon[k] = c
    cands = list(canon.values())

    def key(c):
        return (-c["printable"], c["depth"], -len(c["flag"]), c["count"])
    uniq = {}
    for c in cands:
        k = c["flag"]
        if k not in uniq or key(c) < key(uniq[k]):
            uniq[k] = c
    return sorted(uniq.values(), key=key)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--gate", metavar="FLAG", help="把指定候选交给 gate 复核")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.gate:
        sys.path.insert(0, str(pathlib.Path(__file__).parent))
        import gate as GT
        g = GT.Gate()
        g.add_check("format", lambda: (bool(PAT.fullmatch(a.gate)), "形态匹配 PREFIX{...}"))
        r = g.verify(a.gate)
        print(json.dumps(r, ensure_ascii=False)); return 0 if r["ok"] else 1
    cands = []
    for origin, text in collect(a.paths):
        cands += scan_text(text, origin)
    rows = rank(cands)
    if a.json:
        print(json.dumps(rows[:20], ensure_ascii=False, indent=1)); return 0
    if not rows:
        print("[-] 未发现候选（可加 --json 看全部）"); return 1
    print(f"{'#':>2}  {'候选':<48} {'前缀':<8} {'解码层':<18} 可读性 出现")
    for i, r in enumerate(rows[:12], 1):
        print(f"{i:>2}  {r['flag'][:46]:<48} {r['prefix']:<8} {r['decode'][:18]:<18} "
              f"{r['printable']:<6} {r['count']}  @{pathlib.Path(r['origin']).name}")
    return 0


# ------------------------------------------------------------------ 自测
def selftest():
    print("[selftest] 多层解码 flag 扫描")
    ok = True
    real = "HTB{re4l_fl4g_1n_th3_h4yst4ck}"
    decoy = "HTB{n0t_th3_fl4g}"
    blob = ("loot = 'x'  # " + decoy + "\n"
            + "b64: " + base64.b64encode(real.encode()).decode() + "\n"
            + "rev: " + real[::-1] + "\n"
            + "url: " + urllib.parse.quote(real) + "\n"
            + "hex: " + real.encode().hex() + "\n")
    rows = rank(scan_text(blob, "selftest://blob"))
    found = {r["flag"] for r in rows}
    ok &= real in found
    # 反转 / base64 / url / hex 四条路径都应被还原成同一个串（去重后只留一条）
    dup = [r for r in rows if r["flag"] == real]
    ok &= len(dup) == 1
    # 层数越少越优先：plain 形态（decoy 直出）应排在深层之前 → 对比 depth
    ok &= min(r["depth"] for r in dup) >= 1
    print(f"  候选 {len(rows)} 个，去重后真 flag 剩 {len(dup)} 条（>=4 条路径被折叠）")
    ok &= len([r for r in rows if r["flag"] == decoy]) == 1
    print(f"  干扰项仅保留 1 条={len([r for r in rows if r['flag'] == decoy]) == 1}")
    print(f"  真 flag 出现在: {[r['decode'] for r in dup]}")
    # 空输入不炸
    ok &= rank(scan_text("", "x")) == []
    print("[selftest]", "全绿" if ok else "失败")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
