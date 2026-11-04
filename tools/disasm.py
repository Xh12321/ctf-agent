#!/usr/bin/env python3
"""disasm.py —— 反汇编摘要器（B3：把"逐行人读汇编"变成"四类事件表"）

动机（复盘）：一道 Go 游戏题，全靠人读数千行 objdump + 临时写 gdb 脚本才白盒化；
另一道 rev 题也是逐行读。本工具把函数级结论压成四类事件，供上层直接消费：
  1) 常量比较   cmp/sub/test/and 与立即数 → 判定条件与期望值
  2) 内存写     mov [reg+off], imm/reg  → 关键状态/全局变量位置
  3) 系统调用   syscall 及其前一步 eax 装载 → I/O 与文件行为（静态链接时可判）
  4) 字符串引用 lea rip+X → .rodata 解引用 → 提示串/文件路径/格式串

用法:
  python3 disasm.py <binary> [--func check] [--json]
  python3 disasm.py --selftest
设计：pyelftools/capstone 可用则用；否则自动退 objdump 文本解析（镜像内两者都预置）。
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32
    from elftools.elf.elffile import ELFFile
except Exception:                                   # pragma: no cover
    Cs = None


# ------------------------------------------------------------------ 数据结构
@dataclass
class FuncSummary:
    name: str
    addr: int
    size: int
    compares: list = field(default_factory=list)     # [(addr, const, text)]
    memwrites: list = field(default_factory=list)    # [(addr, dst, value)]
    syscalls: list = field(default_factory=list)     # [(addr, nr, text)]
    strings: list = field(default_factory=list)      # [(addr, string)]
    calls: list = field(default_factory=list)        # [(addr, target_name)]

    def to_dict(self):
        return {"name": self.name, "addr": hex(self.addr), "size": self.size,
                "compares": [[hex(a), hex(c), t] for a, c, t in self.compares],
                "memwrites": [[hex(a), d, v] for a, d, v in self.memwrites],
                "syscalls": [[hex(a), n, t] for a, n, t in self.syscalls],
                "strings": [[hex(a), s] for a, s in self.strings],
                "calls": [[hex(a), n] for a, n in self.calls]}

    def brief(self):
        out = [f"### {self.name} @ {hex(self.addr)}  ({self.size} bytes)"]
        if self.compares:
            cs = ", ".join(f"{t}" for _, _, t in self.compares[:12])
            out.append(f"  条件常量({len(self.compares)}): {cs}")
        if self.syscalls:
            out.append("  系统调用: " + ", ".join(t for _, _, t in self.syscalls[:8]))
        if self.strings:
            out.append("  字符串: " + ", ".join(repr(s) for _, s in self.strings[:8]))
        if self.memwrites:
            out.append("  内存写: " + ", ".join(f"{d}={v}" for _, d, v in self.memwrites[:8]))
        if self.calls:
            names = [n for _, n in self.calls if n]
            if names:
                out.append("  调用: " + ", ".join(dict.fromkeys(names))[:120])
        return "\n".join(out)


# -------------------------------------------------------------------- 载入器
def _load_elf_builtin(path):
    """纯 stdlib 兜底：解析 ELF 头 + program header，得到 vaddr 读取器与字符串表。
    funcs 留空（objdump 路径本来就按 <label>: 建函数列表）。"""
    import struct as _st
    with open(path, "rb") as f:
        blob = f.read()
    if blob[:4] != b"\x7fELF":
        raise ValueError("not elf")
    is64 = blob[4] == 2
    little = blob[5] == 1
    en = "<" if little else ">"
    if is64:
        e_phoff, = _st.unpack_from(en + "Q", blob, 0x20)
        e_phentsize, e_phnum = _st.unpack_from(en + "HH", blob, 0x36)
        e_machine = _st.unpack_from(en + "H", blob, 0x12)[0]
        machine = "EM_X86_64" if e_machine == 62 else str(e_machine)
    else:
        e_phoff, = _st.unpack_from(en + "I", blob, 0x1C)
        e_phentsize, e_phnum = _st.unpack_from(en + "HH", blob, 0x2A)
        e_machine = _st.unpack_from(en + "H", blob, 0x12)[0]
        machine = "EM_386" if e_machine == 3 else str(e_machine)
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if is64:
            p_type, p_flags = _st.unpack_from(en + "II", blob, off)
            p_offset, p_vaddr, _p_paddr, p_filesz = _st.unpack_from(en + "QQQQ", blob, off + 8)
        else:
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, p_flags = \
                _st.unpack_from(en + "IIIIIII", blob, off)
        if p_type == 1 and p_filesz:            # PT_LOAD
            segs.append((p_vaddr, p_filesz, p_offset, p_flags))
    segs.sort()

    def read_vaddr(addr, n=80):
        # 优先非可执行段（.rodata/.data），避免把代码字节当成字符串
        for vaddr, filesz, off, fl in sorted(segs, key=lambda x: bool(x[3] & 1)):
            if vaddr <= addr < vaddr + filesz:
                start = off + (addr - vaddr)
                return blob[start:start + n]
        return b""

    def _unused(addr, n=80):
        for vaddr, filesz, off, _fl in segs:
            if vaddr <= addr < vaddr + filesz:
                start = off + (addr - vaddr)
                return blob[start:start + n]
        return b""

    strings = []
    for vaddr, filesz, off, fl in segs:
        if fl & 1:      # 跳过可执行段
            continue
        for m in re.finditer(rb"[\x20-\x7e]{2,80}", blob[off:off + filesz]):
            strings.append((vaddr + m.start(), m.group().decode("ascii", "replace")))
    return {"funcs": [], "code": b"", "code_addr": 0, "strings": strings,
            "machine": machine, "ro": (0, b""), "reader": read_vaddr}


def _load_elf(path):
    try:
        return _load_elf_pyelftools(path)
    except Exception:
        return _load_elf_builtin(path)


def _load_elf_pyelftools(path):
    with open(path, "rb") as f:
        elf = ELFFile(f)
        funcs = []
        for secname in (".symtab", ".dynsym"):
            sec = elf.get_section_by_name(secname)
            if not sec:
                continue
            for sym in sec.iter_symbols():
                if sym.name and sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] > 0:
                    funcs.append((sym.name, sym["st_value"], sym["st_size"]))
        # 代码段
        text = elf.get_section_by_name(".text")
        rodata = elf.get_section_by_name(".rodata") or elf.get_section_by_name(".data.rel.ro")
        code = text.data() if text else b""
        code_addr = text["sh_addr"] if text else 0
        strings, str_base, ro_blob = [], 0, b""
        if rodata:
            str_base = rodata["sh_addr"]
            ro_blob = rodata.data()
            for m in re.finditer(rb"[\x20-\x7e]{2,80}", ro_blob):
                strings.append((str_base + m.start(), m.group().decode("ascii", "replace")))
        return {"funcs": funcs, "code": code, "code_addr": code_addr,
                "strings": strings, "machine": elf["e_machine"],
                "ro": (str_base, ro_blob)}


def _resolve_string(info, addr):
    """先按 vaddr 直读（.rodata / 载入段），再回退 .rodata 基址与 strings 表"""
    reader = info.get("reader")
    if reader:
        run = []
        for b in reader(addr, 80):
            if 32 <= b <= 126:
                run.append(chr(b))
            else:
                break
        if len(run) >= 2:
            return "".join(run)
    base, blob = info.get("ro", (0, b""))
    off = addr - base
    if 0 <= off < len(blob):
        run = []
        for b in blob[off:off + 80]:
            if 32 <= b <= 126:
                run.append(chr(b))
            else:
                break
        if len(run) >= 2:
            return "".join(run)
    strings = info.get("strings", [])
    for a, s in strings:
        if a == addr:
            return s
    best = None
    for a, s in strings:
        if a <= addr < a + len(s) + 1:
            off = addr - a
            if off < len(s):
                best = s[off:]
    return best


# --------------------------------------------------------------- capstone 路径
def summarize_capstone(path, only=None):
    info = _load_elf(path)
    mode = CS_MODE_32 if info["machine"] == "EM_386" else CS_MODE_64
    md = Cs(CS_ARCH_X86, mode)
    md.detail = True
    funcs = sorted(info["funcs"], key=lambda x: x[1])
    if not funcs:                      # 无符号：按 ret 切块
        funcs = [("sub_%x" % i, i, 64) for i in range(0, len(info["code"]), 256)]
    out = []
    for name, addr, size in funcs:
        if only and only not in name:
            continue
        off = addr - info["code_addr"]
        blob = info["code"][off:off + size]
        fs = FuncSummary(name, addr, size)
        last_eax = None
        for ins in md.disasm(blob, addr):
            t = f"{ins.mnemonic} {ins.op_str}".strip()
            ops = ins.operands
            # ① 常量比较
            if ins.mnemonic in ("cmp", "sub", "test", "and") and len(ops) == 2 \
                    and ops[1].type == 2:                        # IMM
                v = ops[1].imm & 0xFFFFFFFF
                fs.compares.append((ins.address, v, t))
            # ② 内存写
            if ins.mnemonic in ("mov", "movzx") and ops and ops[0].type == 3:   # MEM
                src = ops[1]
                if src.type == 2:
                    fs.memwrites.append((ins.address, ins.op_str.split(",")[0].strip(), hex(src.imm)))
                elif src.type == 1:
                    fs.memwrites.append((ins.address, ins.op_str.split(",")[0].strip(),
                                         ins.reg_name(src.reg)))
            # ③ 系统调用
            if ins.mnemonic == "syscall":
                fs.syscalls.append((ins.address, last_eax, f"syscall(nr={last_eax})"))
            if ins.mnemonic == "mov" and ops and ops[0].type == 1 and ins.reg_name(ops[0].reg) == "eax" \
                    and ops[1].type == 2:
                last_eax = ops[1].imm
            # ④ 字符串引用（两种寻址：lea rip+X，以及非 PIE 下的 mov reg, imm）
            if ins.mnemonic in ("mov", "movabs") and len(ops) == 2 and ops[0].type == 1 \
                    and ops[1].type == 2:
                s_imm = _resolve_string(info, ops[1].imm)
                if s_imm:
                    fs.strings.append((ins.address, s_imm))
            if ins.mnemonic == "lea" and "rip" in ins.op_str:
                m = re.search(r"rip \+ (0x[0-9a-f]+)", ins.op_str)
                if m:
                    target = ins.address + ins.size + int(m.group(1), 16)
                    s = _resolve_string(info, target)
                    if s:
                        fs.strings.append((ins.address, s))
            # 调用
            if ins.mnemonic == "call" and ops[0].type == 2:
                tgt = ops[0].imm
                nm = next((n for n, a, _ in info["funcs"] if a == tgt), None)
                fs.calls.append((ins.address, nm))
        out.append(fs)
    return out


# ------------------------------------------------------------- objdump 路径
def summarize_objdump(path, only=None):
    txt = subprocess.run(["objdump", "-d", "--no-show-raw-insn", path],
                         capture_output=True, text=True).stdout
    strs = subprocess.run(["strings", "-a", "-t", "x", path],
                          capture_output=True, text=True).stdout
    try:                      # 有 pyelftools 就用 vaddr→.rodata 直读，比文件偏移表可靠
        info = _load_elf(path)
    except Exception:
        info = None
    out, cur = [], None
    for line in txt.splitlines():
        m = re.match(r"^([0-9a-f]+) <([^>]+)>:", line)
        if m:
            cur = FuncSummary(m.group(2), int(m.group(1), 16), 0)
            out.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r"^\s+([0-9a-f]+):\s+(.*)$", line)
        if not m:
            continue
        addr, ins = int(m.group(1), 16), m.group(2).strip()
        cur.size = max(cur.size, addr - cur.addr)
        if re.match(r"^(cmp|sub|test|and)\b.*\$0x", ins):
            mm = re.search(r"\$0x([0-9a-f]+)", ins)
            if mm:
                cur.compares.append((addr, int(mm.group(1), 16), ins))
        if re.match(r"^mov\w*\s+.*,.*\(", ins):
            cur.memwrites.append((addr, ins.split(",")[0], ins.split(",")[-1].strip()))
        if ins.startswith("syscall"):
            cur.syscalls.append((addr, None, "syscall"))
        # 字符串引用：rip 相对（objdump 会给出 # vaddr）以及非 PIE 下的 mov/lea/push 立即数
        cands = []
        m2 = re.search(r"#\s*([0-9a-f]+)", ins)
        if m2:
            cands.append(int(m2.group(1), 16))
        for imm in re.findall(r"\$0x([0-9a-f]+)", ins):
            v = int(imm, 16)
            if 0x400000 <= v <= 0x800000:      # 典型非 PIE 的 .text/.rodata 地址带
                cands.append(v)
        seen = {s for _, s in cur.strings}
        for tgt in cands:
            got = _resolve_string(info, tgt) if info else None
            if not got:                        # 回退：strings -t x 的文件偏移表
                for line2 in strs.splitlines():
                    mm = re.match(r"^\s*([0-9a-f]+)\s+(.*)$", line2)
                    if mm and int(mm.group(1), 16) == tgt:
                        got = mm.group(2)
                        break
            if got and got not in seen:
                cur.strings.append((addr, got[:60]))
                seen.add(got)
    if only:
        out = [f for f in out if only in f.name]
    return out


# ---------------------------------------------------------------------- 入口
def summarize(path, only=None):
    if Cs is not None:
        try:
            return summarize_capstone(path, only), "capstone"
        except Exception:
            pass
    return summarize_objdump(path, only), "objdump"


# ---------------------------------------------------------------------- 自测
C_SRC = r'''
#include <unistd.h>
int check(const char *s) {
    if (s[0] != 'f') return 0;
    if (s[1] != 'l') return 0;
    if (s[2] != '*') return 0;
    return 1;
}
int main(void) {
    char b[8] = {0};
    if (read(0, b, 7) < 0) return 2;
    if (check(b)) write(1, "OK\n", 3);
    else write(1, "NO\n", 3);
    return 0;
}
'''


def selftest():
    import os
    import tempfile
    print("[selftest] 反汇编摘要器")
    ok_all = True
    d = tempfile.mkdtemp()
    src = os.path.join(d, "t.c")
    binp = os.path.join(d, "t")
    open(src, "w").write(C_SRC)
    r = subprocess.run(["gcc", "-O0", "-no-pie", "-fno-pie", "-o", binp, src],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print("  gcc 不可用，SKIP：", r.stderr.strip()[:100])
        return 0
    funcs, engine = summarize(binp)
    names = [f.name for f in funcs]
    print(f"  引擎={engine} 函数={names[:6]}{'...' if len(names) > 6 else ''}")
    chk = next((f for f in funcs if "check" in f.name), None)
    ok_all &= chk is not None
    if chk:
        consts = {c for _, c, _ in chk.compares}
        ok_all &= {0x66, 0x6c, 0x2a} <= consts
        print(f"  check 条件常量={sorted(hex(c) for c in consts)}")
        print(chk.brief().replace("\n", "\n  "))
    allstr = {s for f in funcs for _, s in f.strings}
    ok_all &= any("OK" in s for s in allstr) and any("NO" in s for s in allstr)
    print(f"  字符串引用={sorted(allstr)[:5]}")
    # 压缩度：单函数摘要行数必须 ≤ 20
    lines = len(chk.brief().splitlines()) if chk else 99
    ok_all &= lines <= 20
    print(f"  摘要行数={lines}（≤20 达标）")
    # JSON 可用
    j = json.dumps([f.to_dict() for f in funcs])[:80]
    ok_all &= j.startswith("[")
    print(f"  JSON 输出可用={j.startswith('[')}")
    print("[selftest]", "全绿" if ok_all else "失败")
    return 0 if ok_all else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("binary", nargs="?")
    ap.add_argument("--func")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest or not a.binary:
        sys.exit(selftest())
    funcs, engine = summarize(a.binary, a.func)
    if a.json:
        print(json.dumps([f.to_dict() for f in funcs], indent=1, ensure_ascii=False))
    else:
        print(f"[disasm] 引擎={engine} 函数数={len(funcs)}")
        for f in funcs:
            print(f.brief())
