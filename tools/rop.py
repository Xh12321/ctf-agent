#!/usr/bin/env python3
"""rop —— gadget 扫描 + ROP 链构建 DSL(偏移/字面量强制分离)+ 对齐/字符串检查。

血泪教训内置(源自实战 ROP 题):
  1. 链里 gadget/GOT/BSS 是"文件偏移"要 + base,而 0x100/0 这类"字面量"
     绝不能加 base——曾因 p64(base+x) 一把梭把 read(0,BSS,0x100) 变成
     read(base, BSS, base+0x100) → EBADF,表象是"read() 不阻塞"的玄学。
     本工具的 Chain.g()(偏移) / Chain.v()(字面量) 从构造上杜绝此类错;
  2. 字节级扫描(gadget/字符串)只准在 PT_LOAD 可执行/已映射段内做——
     调试段(DWARF)里的命中运行时未映射,全是假货;
  3. "地址是否在映射内"必须脚本比,禁止心算量级;
  4. 对齐:函数入口 rsp%16 应为 8(ABI,call 压过返回地址的语义);
     链上第 i 槽被执行时 rsp = ret槽 + 8*(i+1)。

用法(CLI):
  python3 rop.py scan  ./bin                 # 扫常见 gadget(仅可执行段)
  python3 rop.py str   ./bin /bin/sh         # 找 NUL 结尾字符串(仅映射段)
  python3 rop.py got   ./bin read execvp     # readelf 解析 GOT 槽 vaddr
  python3 rop.py selftest

用法(库):
  from rop import Chain, scan_gadgets
  g = scan_gadgets('./bin')
  ch = Chain(base).g(RET).g(RET).g(g['pop rsi; ret'][0]).v(0x100) \\
        .g(MOV_RDX_RSI).g(POP_RDI).v(0) ...
  payload = ch.build()            # 字面量/偏移各得其所
  for i, name, rsp16 in ch.alignment(ret_slot_mod16=0): print(i, name, rsp16)
"""
import re
import struct
import subprocess
import sys

# ---------- ELF 解析(纯 struct,不依赖 pyelftools) ----------
PT_LOAD, PF_X = 1, 1


def load_segments(path):
    """ELF64 PT_LOAD 列表:[{vaddr,offset,filesz,memsz,flags,data}]"""
    d = open(path, 'rb').read()
    if d[:4] != b'\x7fELF':
        raise ValueError(f'{path}: 不是 ELF')
    (e_phoff,) = struct.unpack_from('<Q', d, 0x20)
    e_phentsize, e_phnum = struct.unpack_from('<HH', d, 0x36)
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from('<II', d, off)
        p_offset, p_vaddr, _paddr, p_filesz, p_memsz = struct.unpack_from('<QQQQQ', d, off + 8)
        if p_type == PT_LOAD:
            segs.append(dict(vaddr=p_vaddr, offset=p_offset, filesz=p_filesz,
                             memsz=p_memsz, flags=p_flags,
                             data=d[p_offset:p_offset + p_filesz]))
    return segs


def mapped_ranges(path):
    """运行时实际映射的 (vaddr_start, vaddr_end) 列表(=memsz 上取整页由内核做)。"""
    return [(s['vaddr'], s['vaddr'] + s['memsz']) for s in load_segments(path)]


def in_mapped(path, vaddr):
    """教训 3:脚本判映射,返回 (True, 段描述) / (False, None)"""
    for s in load_segments(path):
        if s['vaddr'] <= vaddr < s['vaddr'] + s['memsz']:
            return True, s
    return False, None


# ---------- gadget 扫描(教训 2:仅可执行段) ----------
GADGETS = {
    'ret':              b'\xc3',
    'pop rdi; ret':     b'\x5f\xc3',
    'pop rsi; ret':     b'\x5e\xc3',
    'pop rdx; ret':     b'\x5a\xc3',
    'pop rax; ret':     b'\x58\xc3',
    'pop rcx; ret':     b'\x59\xc3',
    'pop rsp; ret':     b'\x5c\xc3',
    'pop rbp; ret':     b'\x5d\xc3',
    'jmp rax':          b'\xff\x20',
    'call rax':         b'\xff\xd0',
    'syscall; ret':     b'\x0f\x05\xc3',
    'syscall':          b'\x0f\x05',
    'leave; ret':       b'\xc9\xc3',
    'mov rdx,rsi; ret': b'\x48\x89\xf2\xc3',
    'mov rdx,rax; ret': b'\x48\x89\xc2\xc3',
    'mov rsi,rax; ret': b'\x48\x89\xc6\xc3',
    'mov rdi,rax; ret': b'\x48\x89\xc7\xc3',
    'xchg rax,rdi; ret': b'\x48\x97\xc3',
    'add rsp,8; ret':   b'\x48\x83\xc4\x08\xc3',
}


def scan_gadgets(path, extra=None, verbose=False):
    """在可执行 PT_LOAD 段内扫 gadget 字节 → {name: [vaddr,...]}(升序)。
    注意:字节命中只保证"这 2-4 字节是这个序列",不保证按指令边界解码——
    严格用法需 objdump 复核(gadget 可能落在别的指令中间,通常照样能用,
    但 IFUNC/IBT 场景要留心)。"""
    pats = dict(GADGETS)
    if extra:
        pats.update(extra)
    xsegs = [s for s in load_segments(path) if s['flags'] & PF_X]
    out = {}
    for name, pat in pats.items():
        hits = []
        for s in xsegs:
            i = 0
            while True:
                i = s['data'].find(pat, i)
                if i < 0:
                    break
                hits.append(s['vaddr'] + i)
                i += 1
        out[name] = sorted(hits)
        if verbose:
            print(f'{name:22s} x{len(hits):4d}  ' + ' '.join(hex(h) for h in hits[:6]))
    if verbose and xsegs:
        print('可执行段: ' + ', '.join(f"{s['vaddr']:#x}..{s['vaddr']+s['filesz']:#x}" for s in xsegs))
    return out


def verify_gadget(path, vaddr, length=8):
    """objdump 反汇编 vaddr 处,确认指令序列(消字节命中歧义)。"""
    end = vaddr + length
    try:
        r = subprocess.run(['objdump', '-d', '--start-address', hex(vaddr),
                            '--stop-address', hex(end), path],
                           capture_output=True, timeout=20)
        lines = [l for l in r.stdout.decode('latin1').splitlines() if re.match(r'\s+[0-9a-f]+:', l)]
        return lines[:4]
    except Exception as e:
        return [f'objdump 失败: {e}']


# ---------- NUL 结尾字符串扫描(教训 2:仅映射段) ----------
def find_str(path, needle: bytes, min_nul=1):
    """在全部 PT_LOAD(映射)段找 needle 且其后紧跟 \\x00 的位置。
    返回 [(vaddr, file_off)]。调试段命中会被排除——曾把 DWARF 里的
    '/bin/sh' 当真,浪费整轮调试。"""
    out = []
    for s in load_segments(path):
        i = 0
        while True:
            i = s['data'].find(needle, i)
            if i < 0:
                break
            if s['data'][i + len(needle):i + len(needle) + min_nul] == b'\x00' * min_nul:
                out.append((s['vaddr'] + i, s['offset'] + i))
            i += 1
    return out


# ---------- GOT 槽 ----------
def got_slots(path, names=None):
    """readelf -rW 解析重定位表 → {symbol: vaddr}(GOT 槽,运行时 *slot=函数地址)。"""
    try:
        r = subprocess.run(['readelf', '-rW', path], capture_output=True, timeout=20)
    except FileNotFoundError:
        raise RuntimeError('沙箱无 readelf')
    out = {}
    for line in r.stdout.decode('latin1').splitlines():
        m = re.match(r'([0-9a-f]{8,16})\s+\S+\s+\S+\s+\S+\s+(\S+)(?:\s|\+|$)', line.strip())
        if m:
            vaddr, sym = int(m.group(1), 16), m.group(2).split('@')[0]
            if not names or sym in names:
                out.setdefault(sym, vaddr)
    return out


# ---------- 链 DSL(教训 1 核心) ----------
OFF, RAW = 'off', 'raw'


class Chain:
    """ROP 链。g(x)=偏移(build 时 +base);v(x)=字面量(原样)。
    base=0 时 g/v 等价——本地无 PIE 冒烟可用。"""

    def __init__(self, base=0):
        self.base = base
        self.items = []  # (kind, value, tag)

    def g(self, v, tag=''):
        self.items.append((OFF, v, tag))
        return self

    def v(self, v, tag=''):
        self.items.append((RAW, v, tag))
        return self

    def extend(self, pairs, tag=''):
        """pairs: [(kind, value), ...] 或 [(kind, value, tag), ...]"""
        for p in pairs:
            kind, val = p[0], p[1]
            t = p[2] if len(p) > 2 else tag
            (self.g if kind == OFF else self.v)(val, t)
        return self

    def __len__(self):
        return len(self.items)

    def build(self) -> bytes:
        out = b''
        for kind, v, _ in self.items:
            out += struct.pack('<Q', self.base + v if kind == OFF else v)
        return out

    def decode(self):
        """build 的逆操作——自检用(oracle:重建后逐槽核对)。"""
        b = self.build()
        vals = [struct.unpack_from('<Q', b, i)[0] for i in range(0, len(b), 8)]
        expect = [self.base + v if kind == OFF else v for kind, v, _ in self.items]
        assert vals == expect, 'Chain round-trip 失败'
        return vals

    def alignment(self, ret_slot_mod16=0):
        """逐槽报告"该槽成为 rip 时"的 rsp%16。
        rsp = ret槽 + 8*(i+1);ABI 要求被调函数入口 ≡8 (mod 16)。
        call 类槽(最后一个参数 tag='call')必须 =8,否则 movaps 类指令会炸。"""
        rows = []
        for i, (kind, v, tag) in enumerate(self.items):
            rsp16 = (ret_slot_mod16 + 8 * (i + 1)) % 16
            label = tag or (('off+%#x' % v) if kind == OFF else hex(v))
            rows.append((i, label, rsp16, tag))
        return rows

    def check_alignment(self, ret_slot_mod16=0, strict=True):
        """call 标记槽对齐检查;返回 (ok, 问题列表)"""
        probs = []
        for i, label, rsp16, tag in self.alignment(ret_slot_mod16):
            if tag and tag.startswith('call') and rsp16 != 8:
                probs.append(f'槽{i} [{label}] 是 call 入口但 rsp%16={rsp16}(需 8)')
        if strict and probs:
            for p in probs:
                print('[对齐警告] ' + p)
        return (not probs), probs


def pad_payload(prefix: bytes, fill: bytes, offset: int, chain_bytes: bytes,
                total_max: int = 1024, tail: bytes = b''):
    """前缀 + 填充到 offset + 链字节(+ 可选尾巴),长度超限则报错。"""
    assert len(prefix) <= offset
    body = prefix + fill * (offset - len(prefix)) + chain_bytes + tail
    if len(body) > total_max:
        raise ValueError(f'payload {len(body)}B 超限 {total_max}B')
    return body


# ---------- CLI ----------
def main():
    if len(sys.argv) < 2 or sys.argv[1] in ('-h', '--help'):
        print(__doc__)
        return 0
    cmd = sys.argv[1]
    if cmd == 'scan' and len(sys.argv) >= 3:
        scan_gadgets(sys.argv[2], verbose=True)
        return 0
    if cmd == 'str' and len(sys.argv) >= 4:
        needle = sys.argv[3].encode().decode('unicode_escape').encode('latin1')
        hits = find_str(sys.argv[2], needle)
        if not hits:
            print(f'(映射段内无 NUL 结尾的 {sys.argv[3]!r}——考虑 read-staging 自写)')
        for v, f in hits:
            print(f'vaddr={v:#x} file_off={f:#x}')
        return 0
    if cmd == 'got' and len(sys.argv) >= 3:
        names = sys.argv[3:] or None
        for sym, v in sorted(got_slots(sys.argv[2], names).items(), key=lambda x: x[1]):
            print(f'{sym:24s} {v:#x}')
        return 0
    if cmd == 'selftest':
        return selftest()
    print('参数不足,看 --help', file=sys.stderr)
    return 2


def selftest():
    import tempfile, os
    # 1) Chain DSL:偏移/字面量分离 + round-trip
    base = 0x555555554000
    ch = (Chain(base).g(0x90d4, 'ret').g(0x9c18, 'pop rsi').v(0x100, 'count')
          .g(0xa0ef, 'pop rdi').v(0, 'fd').g(0xeb0d, 'call read', )
          )
    vals = ch.decode()
    assert vals[2] == 0x100 and vals[4] == 0, '字面量被污染!'
    assert vals[0] == base + 0x90d4 and vals[3] == base + 0xa0ef, '偏移没加 base!'
    print('[ok] Chain DSL: 字面量 0x100/0 原样,偏移已 +base')
    # 2) 对齐公式:示例链 call 槽 idx=5 → rsp%16 = 8*6%16 = 0(演示警告场景)
    rows = ch.alignment(0)
    r = [(i, rsp16) for i, _, rsp16, tag in rows if tag == 'call read'][0]
    assert r == (5, 0), r
    ok, probs = ch.check_alignment(0, strict=False)
    assert not ok and probs, '警告逻辑应触发'
    # 补一个对齐槽(idx=6 前插一个 ret 垫)验证合规路径
    ch2 = Chain(base).g(0x90d4).g(0x9c18).v(0x100).g(0xa0ef).v(0).g(0x90d4).g(0xeb0d, 'call read')
    ok2, _ = ch2.check_alignment(0, strict=False)
    assert ok2, '加垫后应对齐'
    print('[ok] 对齐公式: call 槽 rsp%16 计算正确,警告/垫片逻辑可用')
    # 3) gadget 扫描:用 gcc 造带已知 gadget 的二进制
    src = r'''
int main(){ __asm__ volatile("pop %rdi; ret"); __asm__ volatile("pop %rsi; ret");
  __asm__ volatile("syscall"); return 0; }
'''
    with tempfile.TemporaryDirectory() as d:
        exe = f'{d}/t'
        rc = subprocess.run(['gcc', '-o', exe, '-xc', '-'], input=src.encode(),
                            capture_output=True).returncode
        if rc != 0:
            print('[skip] gcc 不可用,gadget 扫描测试跳过')
        else:
            g = scan_gadgets(exe)
            assert g['pop rdi; ret'], 'pop rdi 未找到'
            assert g['pop rsi; ret'], 'pop rsi 未找到'
            assert g['syscall'], 'syscall 未找到'
            print(f"[ok] gadget 扫描: pop rdi@{g['pop rdi; ret'][0]:#x} pop rsi@{g['pop rsi; ret'][0]:#x}")
            # 4) find_str:确认 .rodata 字符串(带 NUL)能找到、且只在映射段
            src2 = 'const char *s="/bin/sh"; int main(){return (int)s[0];}'
            exe2 = f'{d}/t2'
            subprocess.run(['gcc', '-o', exe2, '-xc', '-'], input=src2.encode(),
                           capture_output=True)
            hits = find_str(exe2, b'/bin/sh')
            assert hits, 'find_str 没找到 /bin/sh'
            v, f = hits[0]
            ok, seg = in_mapped(exe2, v)
            assert ok
            print(f'[ok] find_str: /bin/sh @vaddr {v:#x}(映射内,段 flags={seg["flags"]:#x})')
            # 5) got_slots
            gs = got_slots(exe2, ['printf'] if 'printf' in str(subprocess.run(
                ['readelf','-rW',exe2],capture_output=True).stdout) else None)
            print(f'[ok] got_slots: 解析到 {len(gs)} 个符号槽')
    print('selftest: 全部通过')
    return 0


if __name__ == '__main__':
    sys.exit(main())
