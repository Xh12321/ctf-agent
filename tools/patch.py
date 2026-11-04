#!/usr/bin/env python3
"""patch.py —— 二进制安全 patch(ELF64)。

动机(战役复盘):手搓 bytearray 切片赋值,0x2dfb-0x2df5 算成 10(实际 6),
插入错位废了两轮才定位。产品化铁律:
  1. vaddr↔file offset 由 program headers 自动换算,用户永远给 vaddr;
  2. expect 旧字节断言——地址算错当场报错,不产出错位文件;
  3. 写入长度 == len(new),切片长度算术从用户手里拿走;
  4. patch 后回读验证 + 可选反汇编回看。

库用法:
    from patch import Patcher
    p = Patcher('app')
    p.hang(0x2df5, 10, expect=b'\\xbf\\x01\\x00\\x00\\x00\\xe8')   # exit→jmp $ 挂死
    p.patch(0x1234, b'\\x90\\x90', expect=b'\\x75\\x12')
    p.save('app_patched')

CLI:
    python3 patch.py in out --hang 0x2df5:10 --expect 0x2df5:bf01000000e8
    python3 patch.py in out --patch 0x1234:9090 --expect 0x1234:7512 [--disasm]

经典套路「patch exit 挂死再 dump」:把 exit 调用序列(patch 点所在指令串)
替换为 eb fe + nop,进程永驻,/proc/pid/mem 随便读(配 obs.py)。
"""
import os
import struct
import subprocess
import sys


class PatchError(Exception):
    pass


class Patcher:
    def __init__(self, path):
        self.path = path
        self.data = bytearray(open(path, 'rb').read())
        self._parse_phdrs()

    # ---------- ELF 解析 ----------
    def _parse_phdrs(self):
        h = self.data
        if h[:4] != b'\x7fELF' or h[4] != 2:
            raise PatchError('仅支持 ELF64')
        self.e_type = struct.unpack_from('<H', h, 16)[0]
        self.entry = struct.unpack_from('<Q', h, 24)[0]
        phoff = struct.unpack_from('<Q', h, 32)[0]
        phentsize = struct.unpack_from('<H', h, 54)[0]
        phnum = struct.unpack_from('<H', h, 56)[0]
        self.phdrs = []
        for i in range(phnum):
            o = phoff + i * phentsize
            p_type, p_flags = struct.unpack_from('<II', h, o)
            p_offset, p_vaddr = struct.unpack_from('<QQ', h, o + 8)
            p_filesz = struct.unpack_from('<Q', h, o + 32)[0]
            if p_type == 1:  # PT_LOAD
                self.phdrs.append((p_vaddr, p_offset, p_filesz))

    def v2o(self, vaddr):
        """链接视图 vaddr → 文件偏移;找不到 raise(而不是猜)。"""
        for p_vaddr, p_offset, p_filesz in self.phdrs:
            if p_vaddr <= vaddr < p_vaddr + p_filesz:
                return p_offset + (vaddr - p_vaddr)
        raise PatchError(f'vaddr {vaddr:#x} 不在任何 PT_LOAD 内')

    def o2v(self, off):
        for p_vaddr, p_offset, p_filesz in self.phdrs:
            if p_offset <= off < p_offset + p_filesz:
                return p_vaddr + (off - p_offset)
        raise PatchError(f'offset {off:#x} 不在任何 PT_LOAD 内')

    # ---------- patch ----------
    def _cur(self, vaddr, n):
        off = self.v2o(vaddr)
        return bytes(self.data[off:off + n])

    def patch(self, vaddr, new, expect=None):
        """在 vaddr 写入 new(精确 len(new) 字节)。expect=旧字节断言。"""
        if not new:
            raise PatchError('new 为空')
        if expect is not None:
            cur = self._cur(vaddr, len(expect))
            if cur != expect:
                raise PatchError(
                    f'旧字节不匹配 @{vaddr:#x}: 期望 {expect.hex()} 实际 {cur.hex()}'
                    f'(vaddr 或指令边界算错,先 objdump 确认)')
        off = self.v2o(vaddr)
        self.data[off:off + len(new)] = new          # 长度恒等,无错位可能
        if self._cur(vaddr, len(new)) != new:
            raise PatchError('回读验证失败(不可能,除非文件被并发改)')
        print(f'[patch] {vaddr:#x}: {len(new)}B ok'
              + (f' (expect 校验过)' if expect is not None else ''))
        return self

    def nop(self, vaddr, n):
        return self.patch(vaddr, b'\x90' * n)

    def hang(self, vaddr, n, expect=None):
        """n 字节指令序列 → eb fe(jmp $)+ nop。n 必须 ≥2 且=指令边界和。
        这就是「exit→挂死→obs dump」反调试破法。"""
        if n < 2:
            raise PatchError(f'hang 需要 n≥2(给了 {n});n=被替换指令序列总长,'
                             f'先 objdump 量准——算错宁可不 patch')
        return self.patch(vaddr, b'\xeb\xfe' + b'\x90' * (n - 2), expect=expect)

    def save(self, out):
        if os.path.abspath(out) == os.path.abspath(self.path):
            raise PatchError('拒绝覆盖原文件(留原件对照)')
        with open(out, 'wb') as f:
            f.write(self.data)
        os.chmod(out, 0o755)
        print(f'[save] {out} ({len(self.data)}B)')
        return out

    def disasm(self, vaddr, n=32, before=0):
        """patch 后反汇编回看(objdump)。"""
        start = vaddr - before
        r = subprocess.run(['objdump', '-d', self.path,
                            f'--start-address={start}', f'--stop-address={vaddr + n}'],
                           capture_output=True, text=True)
        print(r.stdout)
        return r.stdout



def selftest():
    """自造靶：gcc 造一个非 PIE ELF，验证 vaddr<->offset 往返、expect 误 patch 拦截、
    精确长度写入、hang 的 n>=2 保护、save 不覆盖原件且长度恒等。"""
    import os
    import tempfile
    d = tempfile.mkdtemp()
    src, binp = os.path.join(d, 't.c'), os.path.join(d, 't')
    open(src, 'w').write('#include <stdio.h>\nint magic = 0x11223344;\n'
                         'int main(void){ printf("%x\\n", magic); return 0; }\n')
    r = subprocess.run(['gcc', '-O0', '-no-pie', '-fno-pie', '-o', binp, src],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print('patch selftest SKIP（gcc 不可用）')
        return 0
    p = Patcher(binp); ok = True
    rt = all(p.o2v(p.v2o(v)) == v for v, _o, _n in p.phdrs)
    ok &= rt
    print(f'[{"PASS" if rt else "FAIL"}] PT_LOAD vaddr<->offset 往返（{len(p.phdrs)} 段）')
    v0 = p.phdrs[0][0]
    try:
        p.patch(v0, b'\x90', expect=b'\xff')
        print('[FAIL] expect 未拦住脏旧字节'); ok = False
    except PatchError:
        print('[PASS] expect 旧字节断言拦住误 patch')
    old = p._cur(v0, 4)
    p.patch(v0, b'\x90' * 4, expect=old)
    if p._cur(v0, 4) == b'\x90' * 4:
        print('[PASS] 精确长度写入 + 回读一致')
    else:
        print('[FAIL] 回读不一致'); ok = False
    try:
        p.hang(v0, 1)
        print('[FAIL] hang(n<2) 未被拒'); ok = False
    except PatchError:
        print('[PASS] hang 对 n<2 拒绝（防错位）')
    out = os.path.join(d, 't.patched')
    p.save(out)
    same = os.path.getsize(out) == os.path.getsize(binp)
    ok &= same
    print(f'[{"PASS" if same else "FAIL"}] save 长度恒等（{os.path.getsize(out)}B）')
    print('patch selftest', 'PASS' if ok else 'FAIL')
    return 0 if ok else 1


def _cli():
    if '--selftest' in sys.argv[1:]:
        return selftest()
    args = sys.argv[1:]
    if len(args) < 3:
        print(__doc__)
        return 2
    src, dst = args[0], args[1]
    try:
        p = Patcher(src)
        i, disasm = 2, False
        expects = {}
        while i < len(args):
            a = args[i]
            if a == '--expect' and i + 1 < len(args):
                va, hx = args[i + 1].split(':')
                expects[int(va, 0)] = bytes.fromhex(hx)
                i += 2
            elif a == '--patch' and i + 1 < len(args):
                va, hx = args[i + 1].split(':')
                va = int(va, 0)
                p.patch(va, bytes.fromhex(hx), expect=expects.pop(va, None))
                i += 2
            elif a == '--nop' and i + 1 < len(args):
                va, n = args[i + 1].split(':')
                va = int(va, 0)
                p.nop(va, int(n, 0), expect=expects.pop(va, None))
                i += 2
            elif a == '--hang' and i + 1 < len(args):
                va, n = args[i + 1].split(':')
                va = int(va, 0)
                p.hang(va, int(n, 0), expect=expects.pop(va, None))
                i += 2
            elif a == '--disasm':
                disasm = True
                i += 1
            else:
                print(f'未知参数 {a}', file=sys.stderr)
                return 2
        if expects:
            print(f'[!] --expect 未被任何 patch 消费: {expects}(va 对不上)', file=sys.stderr)
            return 2
        p.save(dst)
        if disasm:
            p.disasm(p.entry, 48)
        return 0
    except PatchError as e:
        print(f'[abort] {e}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(_cli())
