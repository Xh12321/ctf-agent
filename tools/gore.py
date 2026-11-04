#!/usr/bin/env python3
"""gore.py —— stripped Go 二进制符号恢复(pclntab 解析)。

动机(战役复盘):Go 二进制 strip 掉符号表但 runtime 依赖 pclntab,函数名
全在里面。手搓解析器两次,还先在 pclnOffset@+56 读错位置报一次错。
固化布局知识:go1.18+ (magic 0xFFFFFFF1):
    magic(4) pad(2) minLC(1) ptrSize(1) | nfunc@8 nfiles@16 textStart@24
    funcnameOff@32 cuOff@40 filetabOff@48 pctabOff@56 **pclnOff@64**(易错!)

库用法:
    from gore import GoBin
    g = GoBin('<go 二进制路径>')
    g.main_funcs()             # [(vaddr, 'main.move'), ...]
    g.lookup(0x492340)         # 'main.main+0x0'
    g.objdump('main.move')     # 直接吐该函数反汇编

CLI:
    python3 gore.py <bin> main
    python3 gore.py <bin> list [子串过滤]
    python3 gore.py <bin> addr 0x492340
    python3 gore.py <bin> objdump main.move

配套知识(来自战役复盘,写入 playbooks/rev.md):
    Go log 包输出走 stderr;bufio 读到 EOF 会 panic;命令解析常见 4 字节
    立即数 cmp;字符串是 (ptr,len) 无终止符,别用 strings 硬扫。
"""
import bisect
import struct
import subprocess
import sys


class GoBin:
    MAGICS = {0xFFFFFFF1: '1.18+', 0xFFFFFFF0: '1.2-1.17'}

    def __init__(self, path):
        self.path = path
        self.data = open(path, 'rb').read()
        self.segs = self._segs()
        self.tab_off = self._find_pclntab()
        if self.tab_off is None:
            raise RuntimeError('未找到 pclntab magic(不是 Go 二进制?)')
        self._parse_header()

    def _segs(self):
        h = self.data
        phoff = struct.unpack_from('<Q', h, 32)[0]
        phentsize = struct.unpack_from('<H', h, 54)[0]
        phnum = struct.unpack_from('<H', h, 56)[0]
        segs = []
        for i in range(phnum):
            o = phoff + i * phentsize
            p_type = struct.unpack_from('<I', h, o)[0]
            p_offset, p_vaddr = struct.unpack_from('<QQ', h, o + 8)
            p_filesz = struct.unpack_from('<Q', h, o + 32)[0]
            if p_type == 1 and p_filesz > 0x1000:
                segs.append((p_vaddr, p_offset, p_filesz))
        return segs

    def _va2off(self, va):
        for p_vaddr, p_offset, p_filesz in self.segs:
            if p_vaddr <= va < p_vaddr + p_filesz:
                return p_offset + (va - p_vaddr)
        return None

    def _find_pclntab(self):
        for magic in self.MAGICS:
            off = self.data.find(struct.pack('<I', magic))
            while off != -1:
                minLC, ptrSize = self.data[off + 6], self.data[off + 7]
                if minLC in (1, 2, 4) and ptrSize in (4, 8):
                    return off
                off = self.data.find(struct.pack('<I', magic), off + 1)
        return None

    def _parse_header(self):
        d, o = self.data, self.tab_off
        self.magic = struct.unpack_from('<I', d, o)[0]
        self.nfunc = struct.unpack_from('<Q', d, o + 8)[0]
        self.textStart = struct.unpack_from('<Q', d, o + 24)[0]
        self.funcnameOff = struct.unpack_from('<Q', d, o + 32)[0]
        self.pclnOff = struct.unpack_from('<Q', d, o + 64)[0]   # ★易错位
        if not (0 < self.nfunc < 5_000_000):
            raise RuntimeError(f'nfunc 异常 {self.nfunc},pclntab 误判')
        self._funcs = []
        ftab = self.tab_off + self.pclnOff
        for i in range(self.nfunc):
            entryoff, funcoff = struct.unpack_from('<II', d, ftab + i * 8)
            fo = ftab + funcoff
            nameoff = struct.unpack_from('<I', d, fo + 4)[0]
            nstart = self.tab_off + self.funcnameOff + nameoff
            name = d[nstart:d.find(b'\x00', nstart)].decode(errors='replace')
            self._funcs.append((self.textStart + entryoff, name))
        self._funcs.sort()
        self._addrs = [f[0] for f in self._funcs]

    def funcs(self):
        return list(self._funcs)

    def main_funcs(self):
        return [(a, n) for a, n in self._funcs if n.startswith('main.')]

    def find(self, substr):
        return [(a, n) for a, n in self._funcs if substr in n]

    def lookup(self, vaddr):
        i = bisect.bisect_right(self._addrs, vaddr) - 1
        if i < 0:
            return None
        a, n = self._funcs[i]
        return f'{n}+{vaddr - a:#x}'

    def objdump(self, name_substr, ctx=0):
        fs = self.find(name_substr)
        if not fs:
            raise RuntimeError(f'无匹配函数 {name_substr}')
        start, _ = fs[0]
        i = self._addrs.index(start)
        end = self._funcs[i + 1][0] if i + 1 < len(self._funcs) else start + 0x800
        r = subprocess.run(['objdump', '-d', self.path,
                            f'--start-address={start}', f'--stop-address={end}'],
                           capture_output=True, text=True)
        return r.stdout



def selftest():
    """负样本必须给明确拒绝；正样本需 GORE_SAMPLE=<go 二进制>（本机无 go 工具链时 SKIP）。"""
    import os
    import tempfile
    ok = True
    d = tempfile.mkdtemp()
    src, binp = os.path.join(d, 't.c'), os.path.join(d, 't')
    open(src, 'w').write('int main(void){ return 0; }\n')
    r = subprocess.run(['gcc', '-O0', '-o', binp, src], capture_output=True, text=True)
    if r.returncode == 0:
        try:
            GoBin(binp)
            print('[FAIL] 非 Go 二进制未被拒'); ok = False
        except RuntimeError as e:
            print(f'[PASS] 非 Go 二进制明确拒绝：{str(e)[:36]}')
    else:
        print('[SKIP] 负样本需要 gcc')
    sample = os.environ.get('GORE_SAMPLE')
    if sample and os.path.exists(sample):
        g = GoBin(sample)
        fs = g.funcs()
        hit = len(fs) > 0 and any(n.startswith('main.') for _a, n in fs)
        ok &= hit
        print(f'[{"PASS" if hit else "FAIL"}] 正样本解析 {len(fs)} 个函数，含 main.*')
    else:
        print('[SKIP] 正样本需要 GORE_SAMPLE=<go 二进制>（本机无 go 工具链）')
    print('gore selftest', 'PASS' if ok else 'FAIL')
    return 0 if ok else 1


def _cli():
    if '--selftest' in sys.argv[1:]:
        return selftest()
    args = sys.argv[1:]
    if len(args) < 2:
        print(__doc__)
        return 2
    g = GoBin(args[0])
    cmd = args[1]
    if cmd == 'main':
        for a, n in g.main_funcs():
            print(f'{a:#x} {n}')
    elif cmd == 'list':
        sub = args[2] if len(args) > 2 else ''
        for a, n in g.funcs():
            if sub in n:
                print(f'{a:#x} {n}')
    elif cmd == 'addr':
        print(g.lookup(int(args[2], 0)))
    elif cmd == 'objdump':
        print(g.objdump(args[2]))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(_cli())
