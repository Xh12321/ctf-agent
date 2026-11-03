#!/usr/bin/env python3
"""checkdiff.py — 校验逻辑 vs 使用逻辑 差异扫描

根因(实战 g-17 WalkingToTheSeaSide +600):漏洞是
    security_level *= (2*MAX_STEPS+1)      # 按 **list 长度** 累乘
    self.primes = set(primes)              # 实际使用时 **去重**
把 "3,5,7" 重复 74 次即通过强度检查,p 实际只有 419 → 共享秘密可穷举。
同类(本战役):
  · g-23 冰川交易所: float 的 -inf/NaN 绕过余额校验
  · g-40/g-06 类: 校验用 len(),实际按字节/位处理

这类漏洞**不靠灵感,靠清单**。本工具把清单做成静态扫描:
对给定源码目录,逐条检查"同一个值的两种视图不一致"。

用法:
  checkdiff.py <目录或文件> [...]        # 扫并给可疑点
  checkdiff.py --json <dir>
  checkdiff.py --checklist               # 打印清单本身（可当复审表用）
  checkdiff.py --selftest

退出码:0=发现可疑点,1=未发现
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

TEXT_EXT = {".py", ".go", ".java", ".js", ".ts", ".rb", ".php", ".sage",
            ".c", ".cpp", ".rs", ".yml", ".yaml", ".cfg", ".conf"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "dist", "build"}

# 每条 = (id, 名称, 严重度, 判据说明, [正则...] 全部需命中, 建议)
CHECKLIST = [
    ("CD-01", "list 长度校验 vs set 去重", "高",
     "同一个容器既用于 len() 计长度，又被 set()/去重后使用",
     [r"\blen\(", r"\bset\("],
     "重复元素 N 次即可让 len 膨胀而实际状态不变 → 尝试重复填充绕过配额/强度检查"),

    ("CD-02", "浮点特殊值绕过", "高",
     "校验涉及 float 且允许字符串/大数转换（可产生 -inf/NaN）",
     [r"\bfloat\(", r"(balance|amount|price|total|limit)"],
     "试 '-inf' / 'NaN' / '1e309'；注意 NaN 的所有比较都为 false → 常绕过 >= 校验"),

    ("CD-03", "re.match 只校验前缀", "中",
     "用 re.match / startswith 做'整串'校验",
     [r"re\.match\(", r"(validate|check|verify|is_valid)"],
     "re.match 只锚定开头；补 '.*\\\\Z' 或用 fullmatch 才是整串。检查是否可尾部夹带"),

    ("CD-04", "int 截断/位宽收缩", "中",
     "校验用大整数，运算时 & mask / to_bytes 截断",
     [r"& *\(?\(?1 *<<", r"(>>|to_bytes|pack)"],
     "高位被截掉后校验属性可能改变 → 找 mask 常量与块大小"),

    ("CD-05", "校验与使用用了不同变量", "高",
     "校验的是 raw/原始串，实际用的是解析/规范化后的值（或反之）",
     [r"(raw|original|input)", r"(parsed|normalized|decoded|int\()"],
     "典型的 'TOCTOU 同源不同视图'；把差异点做成 payload（大小写/编码/unicode 归一化）"),

    ("CD-06", "长度/块边界 off-by-one", "中",
     "分块与 padding 分支（len % bs != 0 才 padding）",
     [r"(len\(.*\) *% *\d+)", r"(pad|block)"],
     "整块消息不加 padding 时，'m' 与 'm+pad' 落到同一中间态 → MAC/哈希碰撞点"),

    ("CD-07", "随机源可预测", "高",
     "用 random 而非 secrets/os.urandom 生成安全量",
     [r"\brandom\.(randint|randrange|choice|shuffle|seed)\b"],
     "MT19937 可预测：收集 624 个输出即可复原状态；注意 random.seed(时间/pid)"),

    ("CD-08", "默认参数/可变默认值", "低",
     "函数默认参数是可变对象（跨调用共享状态）",
     [r"def .*=\s*(\[\]|\{\})"],
     "跨请求状态泄漏；在 web 里常导致'别人加的 key 我也能看到'"),

    ("CD-09", "比较不恒定时间/非常字面量", "低",
     "秘密比较用 == 而非 compare_digest；或 flag 与用户输入直接比较",
     [r"(== *flag|flag *==|token *==|== *token)"],
     "可从比较路径做时序/短路侧信道；也提示 flag 就在进程内（可直接读内存）"),

    ("CD-10", "异常吞掉导致校验跳过", "高",
     "try/except 包住校验且 continue/pass",
     [r"except[^\n]*:", r"(pass|continue)"],
     "让校验抛异常（类型错误/超长/None）即跳过；优先构造能触发异常的参数"),
]


def iter_text(root: Path):
    if root.is_file():
        yield root
        return
    for p in root.rglob("*"):
        if p.is_file() and not any(x in p.parts for x in SKIP_DIRS):
            if p.suffix.lower() in TEXT_EXT:
                yield p


def scan_file(p: Path) -> list[dict]:
    try:
        src = p.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return []
    hits = []
    for cid, name, sev, why, pats, advice in CHECKLIST:
        if not all(re.search(x, src, re.I) for x in pats):
            continue
        # 把命中行抓出来做证据
        ev = []
        for x in pats:
            for m in re.finditer(x, src, re.I):
                line_no = src[:m.start()].count("\n") + 1
                line = src.splitlines()[line_no - 1].strip()[:110]
                ev.append({"line": line_no, "text": line})
                break
        hits.append({"id": cid, "name": name, "severity": sev,
                     "why": why, "advice": advice,
                     "file": str(p), "evidence": ev})
    return hits


def render(hits: list[dict]) -> str:
    if not hits:
        return "[-] 未命中清单项 —— 手工复审仍建议按 --checklist 逐条过一遍"
    order = {"高": 0, "中": 1, "低": 2}
    hits = sorted(hits, key=lambda h: (order.get(h["severity"], 9), h["id"]))
    L = ["校验/实现差异 可疑点", "=" * 62]
    for h in hits:
        L.append(f"[{h['severity']}] {h['id']} {h['name']}   @ {Path(h['file']).name}")
        L.append(f"   判据: {h['why']}")
        for e in h["evidence"]:
            L.append(f"   L{e['line']}: {e['text']}")
        L.append(f"   → {h['advice']}")
        L.append("")
    L.append("纪律：高严重度项必须**先写一个能证伪的最小实验**再动手，"
             "不要凭感觉改 payload。")
    return "\n".join(L)


def print_checklist() -> None:
    print("校验/实现差异 复审清单")
    print("=" * 62)
    for cid, name, sev, why, _pats, advice in CHECKLIST:
        print(f"[{sev}] {cid} {name}")
        print(f"   判据: {why}")
        print(f"   处置: {advice}")


SAMPLE = '''
import random
def read_bobs_primes():
    primes = []
    security_level = 1
    for s in data.split(","):
        security_level *= 11
        primes.append(int(s))
    n = len(primes)          # 校验侧：按 list 长度
    if security_level < THRESH: exit(-3)
    return primes

class CSIDH:
    def __init__(self, primes):
        self.primes = set(primes)
'''

SAMPLE_FLOAT = '''
def check(balance):
    if float(balance) >= 0:
        return True
    return False
'''


def selftest() -> int:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "chal.sage").write_text(SAMPLE, encoding="utf-8")
        (root / "exchange.py").write_text(SAMPLE_FLOAT, encoding="utf-8")
        hits = scan_file(root / "chal.sage")
        ids = {h["id"] for h in hits}
        assert "CD-01" in ids, f"漏检 list-vs-set: {ids}"
        print("[+] CD-01（list 长度 vs set 去重）命中 —— 即 g-17 的真实漏洞")
        fh = scan_file(root / "exchange.py")
        fids = {h["id"] for h in fh}
        assert "CD-02" in fids, f"漏检浮点: {fids}"
        print("[+] CD-02（浮点特殊值）命中 —— 即 g-23 的真实漏洞")
        # 干净代码不应误报高严重度
        (root / "clean.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
        ch = scan_file(root / "clean.py")
        assert not [h for h in ch if h["severity"] == "高"], ch
        print("[+] 干净代码无高严重度误报")
        txt = render(hits)
        assert "重复填充" in txt or "重复元素" in txt
        print("[+] 渲染通过")
        print(render(hits)[:600])
    print("[+] selftest OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="校验/实现差异清单扫描")
    ap.add_argument("targets", nargs="*")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--checklist", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.checklist:
        print_checklist()
        return 0
    if not a.targets:
        ap.error("需要扫描目标（或 --checklist / --selftest）")
    hits: list[dict] = []
    for t in a.targets:
        p = Path(t)
        if not p.exists():
            print(f"[!] 不存在: {p}", file=sys.stderr)
            continue
        for f in iter_text(p):
            hits += scan_file(f)
    print(json.dumps(hits, ensure_ascii=False, indent=2) if a.json else render(hits))
    return 0 if hits else 1


if __name__ == "__main__":
    sys.exit(main())
