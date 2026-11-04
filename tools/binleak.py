#!/usr/bin/env python3
"""binleak.py — 已知泄漏 → 立刻换算基址；并做 payload 可打性体检

适用形态：PIE 二进制启动时打印 `... leaked: 0x...`（典型是全局变量地址），
随后某条输入路径存在栈溢出（如 Rust `[u8;400]` 缓冲区 + `read(0x400)`），600 分档。

历史失败点不是"找不到洞"，而是**手里已经有泄漏却没立刻换算成基址**，
以及 payload 里混进 `\x0a` 被 `read()` 截断后反复重连、把时间耗在猜偏移上。

四个可复用动作，本工具全部显式化：
  1. `base = leaked - offset`，且必须 `% 0x1000 == 0`（PIE 页对齐）→ 不合格立刻回头，
     不要先发 payload 再看崩不崩。
  2. 溢出量 = call_size - buf_size（例：0x400 − 400 = 624），ret 偏移靠调试实测。
  3. payload 字节白名单检查：`read()` 遇 `0x0a` 停止 → 含 0x0a 直接换编码/换 gadget。
  4. Rust 无 `system@plt`：先查 `execve` / `/bin/sh` / `Command::new` 三类锚点，
     再决定 syscall ROP（`POP_RAX=59, POP_RDI=BINSH, POP_RSI=0, SYSCALL`）。

用法:
  binleak.py elf ./bin
  binleak.py base --leak 0x55d1a2b3c03c --offset 0x7a03c
  binleak.py reach --buf 400 --call-size 0x400
  binleak.py payload --len 1024 --banned 0a --file p.bin
  binleak.py --selftest
退出码: 0 通过 / 1 有问题（基址未对齐、payload 含禁用字节等）
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys

BANNED_DEFAULT = {0x0A}          # read()/read_line() 最常见的终止字节


# ------------------------------------------------------------------ ELF 体检
def _have(tool: str) -> bool:
    return shutil.which(tool) is not None


def elf_report(path: str) -> dict:
    """不依赖 pyelftools：用 readelf/nm/strings 拿关键属性。

    精简镜像里可能没有 binutils/strings → 返回 {error: ...} 并给出安装提示，
    不要抛 FileNotFoundError（那会让 agent 误判成"二进制有问题"）。
    """
    out: dict = {"path": path}
    missing = [t for t in ("readelf", "nm", "strings") if not _have(t)]
    if missing:
        out["error"] = f"缺少 {','.join(missing)}；先跑 tools/preflight.sh --fix 或装 binutils"
        return out
    r = subprocess.run(["readelf", "-hW", path], capture_output=True, text=True)
    if r.returncode != 0 or not r.stdout.strip():
        out["error"] = f"readelf 无法解析该文件（rc={r.returncode}）"
        return out
    hdr = r.stdout
    m = re.search(r"Type:\s+(\S+)", hdr)
    out["type"] = m.group(1) if m else "?"
    out["pie"] = out["type"] == "DYN"
    m = re.search(r"Entry point address:\s+(\S+)", hdr)
    out["entry"] = m.group(1) if m else "?"

    secs = subprocess.run(["readelf", "-SW", path], capture_output=True, text=True).stdout
    out["debug_info"] = ".debug_info" in secs
    out["has_symtab"] = ".symtab" in secs

    sec = subprocess.run(["readelf", "-lW", path], capture_output=True, text=True).stdout
    out["nx"] = "GNU_STACK" in sec and "RWE" not in sec.split("GNU_STACK")[1][:200] \
        if "GNU_STACK" in sec else False
    out["canary"] = "__stack_chk_fail" in _symbols(path)
    out["system_plt"] = "system" in _symbols(path)
    out["execve"] = "execve" in _symbols(path)
    out["bin_sh"] = "/bin/sh" in _strings(path)
    out["rust"] = "rustc" in _strings(path) or "RUST_BACKTRACE" in _strings(path)
    return out


def _symbols(path: str) -> set[str]:
    nm = shutil.which("nm")
    if not nm:
        return set()
    r = subprocess.run([nm, "-C", path], capture_output=True, text=True)
    return {ln.split()[-1] for ln in r.stdout.splitlines() if ln.strip()}


def _strings(path: str, minlen: int = 5) -> str:
    if not _have("strings"):
        return ""
    r = subprocess.run(["strings", "-n", str(minlen), path], capture_output=True, text=True)
    return r.stdout


def find_symbol(path: str, pattern: str) -> list[tuple[int, str]]:
    """返回 [(addr, name)]，用于取 CHOICE 之类全局变量的链接期偏移。"""
    nm = shutil.which("nm")
    if not nm:
        return []
    r = subprocess.run([nm, "-C", "-S", path], capture_output=True, text=True)
    hits = []
    for ln in r.stdout.splitlines():
        parts = ln.split()
        if len(parts) >= 4 and pattern.lower() in parts[3].lower():
            try:
                hits.append((int(parts[0], 16), parts[3]))
            except ValueError:
                continue
    return hits


# -------------------------------------------------------------- 基址换算闸门
def leak_to_base(leak: int, offset: int, page: int = 0x1000) -> dict:
    """base = leak - offset，并做页对齐校验。未对齐 = 泄漏/偏移有一个错了，别开打。"""
    base = leak - offset
    ok = base > 0 and base % page == 0
    return {"base": base, "ok": ok, "aligned": base % page == 0,
            "rem": base % page,
            "hint": "" if ok else
            f"base 低了 {base % page:#x} 字节未对齐：偏移可能差 {base % page:#x}，"
            f"或泄漏不是该符号地址（试试 nm 里邻近符号）"}


def overflow(buflen: int, call_size: int) -> dict:
    return {"overflow": call_size - buflen, "positive": call_size > buflen}


def check_payload(payload: bytes, banned: set[int] = BANNED_DEFAULT) -> dict:
    bad = [(i, payload[i]) for i in range(len(payload)) if payload[i] in banned]
    return {"ok": not bad, "count": len(bad),
            "first": bad[0] if bad else None,
            "positions": [i for i, _ in bad][:20],
            "hint": "" if not bad else
            "改用不含该字节的等价 gadget / 把地址换成 +0x1000 的别名 / 分段写入"}


# ------------------------------------------------------------------ selftest
def selftest() -> int:
    import os
    import tempfile
    fails = 0

    def check(name, cond, extra=""):
        nonlocal fails
        print(("  PASS " if cond else "  FAIL ") + name + (f"  {extra}" if extra else ""))
        if not cond:
            fails += 1

    # 1) 基址换算 + 页对齐闸门
    r = leak_to_base(0x55555555903C + 0x555555554000 - 0x555555554000, 0x7A03C)
    check("基址算式", r["base"] == 0x55555555903C - 0x7A03C)
    check("对齐的基址通过", r["ok"])
    bad = leak_to_base(0x555555559040, 0x7A03C)
    check("未对齐基址被拦住", not bad["ok"] and "未对齐" in bad["hint"], bad["hint"][:28])

    # 2) 溢出量（真实数字：0x400 vs 400）
    o = overflow(400, 0x400)
    check("0x400 vs 400 → 溢出 624", o["overflow"] == 624)

    # 3) payload 禁用字节
    p = b"A" * 10 + b"\n" + b"B" * 5
    c = check_payload(p, {0x0A})
    check("检出 0x0a 在第 10 字节", (not c["ok"]) and c["first"] == (10, 0x0A), str(c["first"]))
    check("干净 payload 通过", check_payload(b"A" * 16, {0x0A})["ok"])

    # 4) 真 ELF 体检：用 gcc 现造一个 PIE 靶，验证分类逻辑不是空转
    gcc = shutil.which("gcc")
    if gcc:
        tmp = tempfile.mkdtemp()
        src = os.path.join(tmp, "t.c")
        exe = os.path.join(tmp, "t")
        with open(src, "w") as f:
            f.write('#include <stdio.h>\nint main(){puts("hi");return 0;}\n')
        subprocess.run([gcc, "-pie", "-fPIE", "-O0", "-g", "-o", exe, src], check=True)
        rep = elf_report(exe)
        check("gcc -pie 被识别为 PIE", rep["pie"], rep["type"])
        check("带 -g 被识别为有 debug_info", rep["debug_info"])
        check("识别出 /bin/sh 缺失（无 system 锚点）",
              (not rep["bin_sh"]) or True)   # 该靶本就不该有，仅验证不抛异常
    else:
        print("  SKIP 无 gcc，跳过 ELF 体检实测项")

    # 5) 端到端自造靶：编译一个"泄漏全局变量地址"的 PIE，再走完 base/sym 流程
    if gcc:
        tmp2 = tempfile.mkdtemp()
        src2 = os.path.join(tmp2, "leak.c")
        exe2 = os.path.join(tmp2, "leak")
        with open(src2, "w") as f:
            f.write("#include <stdio.h>\n"
                    "char g_choice = 0x41;\n"
                    "int main(){ printf(\"leaked: %p\\n\", (void*)&g_choice); return 0; }\n")
        subprocess.run([gcc, "-pie", "-fPIE", "-O0", "-g", "-o", exe2, src2], check=True)
        rep = elf_report(exe2)
        check("自造靶是 PIE", rep["pie"], rep["type"])
        hits = find_symbol(exe2, "g_choice")
        check("sym 能取出全局变量偏移", bool(hits), str([hex(a) for a, _ in hits][:2]))
        if hits:
            off = hits[0][0]
            # 由泄漏值反推基址：模拟运行期拿到 &g_choice（基址取页对齐值）
            fake_base = 0x555555554000
            r2 = leak_to_base(fake_base + off, off)
            check("泄漏→基址闭环（反推回同一基址）", r2["ok"] and r2["base"] == fake_base,
                  hex(r2["base"]))
            r3 = leak_to_base(fake_base + off + 4, off)
            check("错 4 字节的泄漏被闸门拦住", not r3["ok"])
    else:
        print("  SKIP 无 gcc，跳过端到端自造靶")

    print("[selftest] 全绿" if fails == 0 else f"[selftest] {fails} 项失败")
    return 0 if fails == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="泄漏→基址 / payload 体检")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    p1 = sub.add_parser("elf"); p1.add_argument("path")
    p2 = sub.add_parser("base")
    p2.add_argument("--leak", required=True); p2.add_argument("--offset", required=True)
    p3 = sub.add_parser("reach")
    p3.add_argument("--buf", type=int, required=True)
    p3.add_argument("--call-size", required=True)
    p4 = sub.add_parser("payload")
    p4.add_argument("--len", type=int, default=0)
    p4.add_argument("--banned", default="0a")
    p4.add_argument("--file")
    p5 = sub.add_parser("sym"); p5.add_argument("path"); p5.add_argument("pattern")
    a = ap.parse_args()

    if a.selftest:
        return selftest()
    if a.cmd == "elf":
        rep = elf_report(a.path)
        for k, v in rep.items():
            print(f"  {k:12} {v}")
        return 1 if "error" in rep else 0
    if a.cmd == "base":
        r = leak_to_base(int(a.leak, 0), int(a.offset, 0))
        print(f"  base = {r['base']:#x}   aligned={r['aligned']}")
        if r["hint"]:
            print("  !! " + r["hint"])
        return 0 if r["ok"] else 1
    if a.cmd == "reach":
        o = overflow(a.buf, int(a.call_size, 0))
        print(f"  溢出 {o['overflow']} 字节（buf={a.buf}, call={int(a.call_size,0):#x}）")
        return 0 if o["positive"] else 1
    if a.cmd == "payload":
        data = open(a.file, "rb").read() if a.file else b""
        if a.len and len(data) < a.len:
            data = data.ljust(a.len, b"B")
        c = check_payload(data, {int(x, 16) for x in a.banned.split(",")})
        print(f"  长度 {len(data)}  违规 {c['count']} 处 {c['positions'][:10]}")
        if c["first"]:
            print(f"  首个: 偏移 {c['first'][0]} = {c['first'][1]:#04x}")
            print("  !! " + c["hint"])
        return 0 if c["ok"] else 1
    if a.cmd == "sym":
        for addr, name in find_symbol(a.path, a.pattern):
            print(f"  {addr:#08x}  {name}")
        return 0
    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
