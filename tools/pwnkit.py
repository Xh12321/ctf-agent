#!/usr/bin/env python3
"""pwnkit —— 二进制/逆向的"决策链"命令行（2026-12-12）。

## 为什么有这个文件

审计核验（`AUDIT-VERIFY-2026-12-12.md` §2）：容器里 pwntools / ropper / z3 / capstone /
pyelftools 全都有，但 `tools/CAPABILITIES.md` 的 243 条路由里**逆向方向几乎为零**
（`逆向` 0、`checksec` 0、`angr` 0、`ROPgadget` 0、`pwn` 2）。
"模型手上什么都有，就是没人告诉它什么时候用哪个" —— 所以先补一个"一条命令给出判据"的入口，
再把它接进路由表。

## 子命令（每条对应一种"看到的形状"）

    pwnkit info <file>                 → 架构/位数/NX/PIE/RELRO/Canary/静态链接/seccomp 线索
    pwnkit rop <file> [--grep rdi]     → 可用 gadget 摘要（优先 ROPgadget，回退 pwntools ROP）
    pwnkit fmt <file> [--count 30]     → 格式化字符串偏移扫描（本地跑，喂 %p 序列）
    pwnkit libc <libc.so.6>            → 版本串 + 常用符号偏移（system/str_bin_sh/puts）
    pwnkit shell <--type orw|execve> [--arch amd64] → shellcode 字节
    pwnkit seccomp <file>              → 从 strings/elf 里找 seccomp 规则线索
    pwnkit menu <file>                 → 打印入口/菜单相关字符串（交互式题第 0 步）

全部只读本地文件；`fmt` 会**本地执行**目标，只在明确要跑时用。
缺 pwntools 时自动降级到 pyelftools/capstone，不直接报错。
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys


def _pwntools():
    try:
        from pwn import ELF, ROP, context  # noqa
        return True
    except Exception:
        return False


def _run_readelf_fallback(path: str) -> str:
    """没有 pwntools / pyelftools 时，用 readelf/objdump 读保护位。

    checksec 的四项都能从 readelf 的输出里读出来：
    - NX       → `GNU_STACK` 段的 `RWE`（可执行栈 = NX 关）
    - PIE      → ELF 类型是 `DYN` 或 `EXEC`
    - Canary   → 符号表里有 `__stack_chk_fail`
    - RELRO    → dynamic 段里有 `BIND_NOW`（Full RELRO）
    """
    lines: list[str] = []
    try:
        hdr = subprocess.run(["readelf", "-h", path], capture_output=True,
                             text=True, timeout=20).stdout
        lines.append("（binutils 兜底模式）")
        for ln in hdr.splitlines():
            if "Type:" in ln or "Entry point" in ln or "Machine:" in ln:
                lines.append("  " + ln.strip())
        typ = ""
        for ln in hdr.splitlines():
            if "Type:" in ln:
                typ = ln.split("Type:")[1].strip().split()[0]
        lines.append(f"  PIE       : {'开启（DYN）' if typ == 'DYN' else '关闭（EXEC）'}")
    except Exception:
        return ""
    try:
        segs = subprocess.run(["readelf", "-l", path], capture_output=True,
                              text=True, timeout=20).stdout
        nx = "开启"
        for ln in segs.splitlines():
            if "GNU_STACK" in ln:
                nx = "关闭（可执行栈）" if "RWE" in ln else "开启"
        lines.append(f"  NX        : {nx}")
    except Exception:
        pass
    try:
        syms = subprocess.run(["readelf", "-s", path], capture_output=True,
                              text=True, timeout=20).stdout
        lines.append(f"  Canary    : {'有' if '__stack_chk_fail' in syms else '无'}")
    except Exception:
        pass
    try:
        dyn = subprocess.run(["readelf", "-d", path], capture_output=True,
                             text=True, timeout=20).stdout
        lines.append(f"  RELRO     : {'Full（BIND_NOW）' if 'BIND_NOW' in dyn else 'Partial'}")
    except Exception:
        pass
    return "\n".join(lines) if len(lines) > 1 else ""


def cmd_info(args) -> int:
    path = args.file
    if not os.path.isfile(path):
        print(f"文件不存在：{path}", file=sys.stderr)
        return 2
    try:
        from pwn import ELF
        e = ELF(path, checksec=False)
        print(f"文件      : {path}")
        print(f"架构/位数 : {e.arch} / {e.bits}")
        print(f"类型      : {e.elftype}")
        print(f"NX        : {'关闭（可执行栈）' if not e.nx else '开启'}")
        print(f"PIE       : {'开启' if e.pie else '关闭（基址固定，可直接 ROP）'}")
        print(f"Canary    : {'有' if e.canary else '无'}")
        print(f"RELRO     : {e.relro}")
        print(f"静态链接  : {'是' if 'STATIC' in str(e.elftype) else getattr(e, 'dynamically_linked', '?')}")
        print(f"入口地址  : {hex(e.entry)}")
        try:
            print(f"main      : {hex(e.symbols.get('main', 0))}")
        except Exception:
            pass
    except Exception as exc:
        # 降级：pyelftools 只给结构信息
        try:
            from elftools.elf.elffile import ELFFile
            with open(path, "rb") as fh:
                elf = ELFFile(fh)
                print(f"文件    : {path}")
                print(f"架构    : {elf.get_machine_arch()} / {elf.elfclass} 位")
                print(f"类型    : {elf.header['e_type']}")
                dyn = elf.get_section_by_name(".dynamic")
                flags = [t.entry.d_tag for t in dyn.iter_tags()] if dyn else []
                print(f"BIND_NOW: {'有（Full RELRO）' if 'DT_BIND_NOW' in flags else '无'}")
                print(f"入口    : {hex(elf.header['e_entry'])}")
        except Exception:
            # 2026-12-15 审计 §5.2：连 pyelftools 都没有时，**再降一级**用
            # readelf/objdump（binutils 基本都在）。`info` 是二进制题的第一步，
            # 它一失败，后面 13 条路由全无从谈起 —— 不能让它只在有 pwntools 时可用。
            out = _run_readelf_fallback(path)
            if out:
                print(out)
            else:
                print(f"解析失败：{exc}", file=sys.stderr)
                print("提示：本机至少有 readelf/objdump 时 info 仍可用；"
                      "都没有就装 pwntools 或 binutils。", file=sys.stderr)
                return 1
    # seccomp 线索（静态字符串）
    try:
        out = subprocess.run(["strings", "-a", path], capture_output=True, text=True, timeout=20).stdout
        hits = [ln for ln in out.splitlines()
                if re.search(r"seccomp|prctl|SECCOMP|sandbox|libseccomp", ln, re.I)][:5]
        print(f"seccomp   : {'、'.join(hits) if hits else '未见线索（可能是无沙箱或动态下发）'}")
    except Exception:
        pass
    return 0


def cmd_rop(args) -> int:
    path = args.file
    grep = args.grep or ""
    try:
        proc = subprocess.run(["ROPgadget", "--binary", path], capture_output=True, text=True, timeout=120)
        lines = [ln.strip() for ln in proc.stdout.splitlines() if " : " in ln]
        if grep:
            need = [x.strip() for x in grep.split(",") if x.strip()]
            lines = [ln for ln in lines if all(n in ln for n in need)]
        print(f"gadget 命中 {len(lines)} 条" + (f"（过滤 {grep}）" if grep else ""))
        for ln in lines[: args.limit]:
            print("  " + ln)
        if not lines:
            print("  没命中：试 `--grep pop,rdi` 或换 ropper --search 'pop rdi'")
        return 0
    except FileNotFoundError:
        pass
    except Exception:
        pass
    try:
        from pwn import ELF, ROP
        e = ELF(path, checksec=False)
        rop = ROP(e)
        pats = [grep] if grep else ["pop rdi", "pop rsi", "pop rdx", "syscall", "leave"]
        for p in pats:
            try:
                g = rop.find_gadget(p.split()) if " " in p else None
            except Exception:
                g = None
            print(f"  {p:12s} -> {g}")
        return 0
    except Exception as exc:
        print(f"没有 ROPgadget 也装不了 pwntools：{exc}", file=sys.stderr)
        return 1


def cmd_fmt(args) -> int:
    """格式化字符串偏移扫描：本地跑目标，喂一串 %N$p。"""
    path = args.file
    if not os.path.isfile(path):
        print(f"文件不存在：{path}", file=sys.stderr)
        return 2
    try:
        from pwn import process
    except Exception:
        print("需要 pwntools 才能本地跑；离线可改用 `strings`/`objdump` 定位", file=sys.stderr)
        return 1
    n = args.count
    payload = ",".join(f"%{i}$p" for i in range(1, n + 1)).encode() + b"\n"
    try:
        p = process([path], level="error")
        p.send(payload)
        out = p.recvall(timeout=args.timeout)
        p.close()
    except Exception as exc:
        print(f"本地执行失败：{exc}", file=sys.stderr)
        return 1
    text = out.decode("utf-8", "replace")
    print("输出前 2000 字节：")
    print(text[:2000])
    vals = re.findall(r"0x[0-9a-f]+", text)
    print(f"\n共 {len(vals)} 个十六进制回显；判断偏移：找与你输入字节（0x25=%，0x24=$）"
          f"有关的那个位置，或找重复出现的同一值（栈对齐点）")
    return 0


def cmd_libc(args) -> int:
    path = args.file
    if not os.path.isfile(path):
        print(f"文件不存在：{path}", file=sys.stderr)
        return 2
    try:
        out = subprocess.run(["strings", "-a", path], capture_output=True, text=True, timeout=20).stdout
        vers = sorted({ln for ln in out.splitlines()
                       if re.search(r"GNU C Library|glibc 2\.|release version", ln)})[:3]
        print("版本串:", "；".join(vers) if vers else "没找到（可能被 strip）")
    except Exception:
        print("版本串: 读取失败")
    try:
        from pwn import ELF
        e = ELF(path, checksec=False)
        for sym in ("system", "puts", "read", "write", "execve", "/bin/sh"):
            try:
                addr = e.symbols.get(sym) or next(iter(e.search(sym.encode()) or []), None)
                if addr:
                    print(f"  {sym:10s} {hex(addr)}  （低 3 位 {hex(addr & 0xfff)} 可用于 libc-database 反查）")
            except Exception:
                pass
    except Exception:
        pass
    return 0


def cmd_shell(args) -> int:
    try:
        from pwn import asm, context
    except Exception:
        print("需要 pwntools 才能汇编；也可手写：execve /bin/sh = "
              "48 31 f6 56 48 bf 2f 62 69 6e 2f 2f 73 68 57 54 5f 6a 3b 58 99 0f 05", file=sys.stderr)
        return 1
    arch = args.arch
    try:
        context.clear(arch=arch)
        if args.type == "execve":
            sc = asm("xor rsi,rsi; push rsi; mov rdi,0x68732f2f6e69622f; push rdi; "
                     "push rsp; pop rdi; xor rdx,rdx; push 59; pop rax; syscall")
        else:  # orw：seccomp 常见只放行 open/read/write
            sc = asm(
                "xor rsi,rsi; push rsi; mov rdi,0x67616c662f; push rdi; push rsp; pop rdi; "
                "xor esi,esi; push 2; pop rax; syscall; "
                "push rax; pop rdi; mov rsi,rsp; mov rdx,0x100; xor eax,eax; syscall; "
                "push 1; pop rax; push 1; pop rdi; mov rsi,rsp; mov rdx,0x100; syscall"
            )
    except Exception as exc:
        print(f"汇编失败：{exc}", file=sys.stderr)
        return 1
    print(f"{args.type} / {arch}，{len(sc)} 字节：")
    print("  " + sc.hex())
    print("  " + repr(sc))
    return 0


def cmd_seccomp(args) -> int:
    rc = cmd_info(argparse.Namespace(file=args.file))
    return rc


def cmd_menu(args) -> int:
    try:
        out = subprocess.run(["strings", "-a", "-n", "6", args.file],
                             capture_output=True, text=True, timeout=30).stdout
    except Exception as exc:
        print(f"strings 失败：{exc}", file=sys.stderr)
        return 1
    pat = re.compile(r"(menu|choice|option|input|password|flag|\d+\.)", re.I)
    hits = [ln.strip() for ln in out.splitlines() if pat.search(ln)][: args.limit]
    print(f"候选交互线索 {len(hits)} 条：")
    for ln in hits:
        print("  " + ln[:120])
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="二进制/逆向决策链")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("info", help="保护/架构/链接方式一览")
    p1.add_argument("file")
    p1.set_defaults(func=cmd_info)

    p2 = sub.add_parser("rop", help="gadget 搜索")
    p2.add_argument("file")
    p2.add_argument("--grep", default="", help="逗号分隔，如 pop,rdi")
    p2.add_argument("--limit", type=int, default=20)
    p2.set_defaults(func=cmd_rop)

    p3 = sub.add_parser("fmt", help="格式化字符串偏移扫描（会本地执行）")
    p3.add_argument("file")
    p3.add_argument("--count", type=int, default=30)
    p3.add_argument("--timeout", type=float, default=3.0)
    p3.set_defaults(func=cmd_fmt)

    p4 = sub.add_parser("libc", help="libc 版本与符号偏移")
    p4.add_argument("file")
    p4.set_defaults(func=cmd_libc)

    p5 = sub.add_parser("shell", help="shellcode 字节")
    p5.add_argument("--type", choices=("orw", "execve"), default="execve")
    p5.add_argument("--arch", default="amd64")
    p5.set_defaults(func=cmd_shell)

    p6 = sub.add_parser("seccomp", help="seccomp 线索")
    p6.add_argument("file")
    p6.set_defaults(func=cmd_seccomp)

    p7 = sub.add_parser("menu", help="交互式题的字符串线索")
    p7.add_argument("file")
    p7.add_argument("--limit", type=int, default=25)
    p7.set_defaults(func=cmd_menu)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
