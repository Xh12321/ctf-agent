#!/usr/bin/env python3
"""obs.py —— 运行态进程观测(ProcLens)。

动机(战役复盘):三道 rev 题连续手搓同一套 /proc/pid/mem 代码;其中一次忘
了 PIE 基址直接 EIO 浪费一轮,一次 stride 扫描只试 char\\x00 交错漏掉命中。
产品化:基址自动换算 / snapshot / 变 stride+相位扫描 / 结构 hex dump。

库用法:
    from obs import ProcLens
    lens = ProcLens(pid)                      # 自动定位主模块 load bias(PIE/非PIE 通用)
    lens.read(0x60a0, 64)                     # 链接视图 vaddr → 运行时地址自动换算
    lens.read_abs(0x7f..., 16)                # 绝对运行时地址(栈/堆/其它映射)
    lens.scan(rb'(flag|FLAG|CTF)\\{[\\x20-\\x7e]{4,80}\\}')  # 扫全部可写区(正则)
    lens.stride_scan(min_run=24)              # 变 stride × 相位,伴生字节任意(stride 扫描模式)
    lens.hexdump(addr, data)                  # 对齐 hex dump(人工确认结构边界专用)

CLI:
    python3 obs.py <pid> maps
    python3 obs.py <pid> read 0x60a0:64
    python3 obs.py <pid> abs 0x7fabc0001000:32
    python3 obs.py <pid> scan 'gctf\\{[^}]{4,60}\\}'
    python3 obs.py <pid> stride [--min-run 24] [--strides 2,4,8,16]
    python3 obs.py <pid> stop|cont

纪律:结构配对假设先用 hexdump 人工确认边界,再写解析(obs 只给观测,
不给假设);Go 目标优先本被动观测而非 ptrace(见 dbg.py 文档)。
"""
import os
import re
import struct
import subprocess
import sys

SIG_STOP = 19


class Region:
    __slots__ = ('start', 'end', 'perms', 'offset', 'path')

    def __init__(self, line):
        f = line.split(None, 5)          # 最多 6 段:末段是完整路径(可含空格/(deleted))
        self.start, self.end = (int(x, 16) for x in f[0].split('-'))
        self.perms = f[1]
        self.offset = int(f[2], 16)
        self.path = f[5].strip() if len(f) > 5 else ''

    @property
    def size(self):
        return self.end - self.start

    def __repr__(self):
        return f'<{self.start:#x}-{self.end:#x} {self.perms} {self.path or "anon"}>'


class ProcLens:
    """对一个活进程的只读观测透镜。"""

    def __init__(self, pid, bin_path=None):
        self.pid = pid
        self._mem = open(f'/proc/{pid}/mem', 'rb', 0)
        self.regions = [Region(l) for l in open(f'/proc/{pid}/maps')]
        self.exe = os.path.realpath(f'/proc/{pid}/exe')
        self.bin_path = bin_path or self.exe
        self.bias = self._load_bias()
        self.header_vaddr = self._first_load_vaddr()  # ELF 头所在 vaddr(PIE=0,非PIE=0x400000 类)

    # ---------- 基址 ----------
    def _elf_type(self, path):
        try:
            with open(path, 'rb') as f:
                h = f.read(64)
            if h[:4] != b'\x7fELF':
                return None
            return struct.unpack_from('<H', h, 16)[0]  # e_type
        except OSError:
            return None

    def _same_module(self, r):
        """region 属于主模块?(容忍 maps 里 '(deleted)' 尾巴与重建覆盖)"""
        p = r.path.split(' (deleted)')[0]
        return p == self.bin_path or os.path.realpath(p) == self.bin_path

    def _load_bias(self):
        """主模块 load bias:ET_EXEC→0;ET_DYN→首个文件映射 start-offset。
        read(vaddr) = mem[bias + vaddr],两种情况都对。"""
        et = self._elf_type(self.bin_path)
        if et is None:
            return 0
        if et == 2:  # ET_EXEC 非PIE
            return 0
        for r in self.regions:
            if r.path and self._same_module(r) and r.offset == 0:
                return r.start
        # 兜底:路径比较失败时取 exe 映射
        for r in self.regions:
            if r.path and r.offset == 0 and r.perms.startswith('r'):
                return r.start
        return 0

    def _first_load_vaddr(self):
        """主模块 ELF 头的链接视图 vaddr = 最小 PT_LOAD p_vaddr。
        read(header_vaddr, 4) == b'\\x7fELF' 对 PIE/非PIE 都成立。"""
        try:
            with open(self.bin_path, 'rb') as f:
                h = f.read(64)
                phoff = struct.unpack_from('<Q', h, 32)[0]
                phentsize = struct.unpack_from('<H', h, 54)[0]
                phnum = struct.unpack_from('<H', h, 56)[0]
                f.seek(phoff)
                ph = f.read(phentsize * phnum)
            vs = [struct.unpack_from('<Q', ph, i * phentsize + 16)[0]
                  for i in range(phnum)
                  if struct.unpack_from('<I', ph, i * phentsize)[0] == 1]
            return min(vs) if vs else 0
        except OSError:
            return 0

    def find_base(self, name_substr):
        """任意映射模块的基址(如 libc)。"""
        for r in self.regions:
            if name_substr in r.path and r.offset == 0:
                return r.start
        return None

    def to_vaddr(self, abs_addr):
        """运行时地址 → 主模块链接视图 vaddr(不在模块内返回 None)。"""
        for r in self.regions:
            if r.path and self._same_module(r) and r.start <= abs_addr < r.end:
                return abs_addr - self.bias
        return None

    # ---------- 读 ----------
    def read(self, vaddr, n):
        self._mem.seek(self.bias + vaddr)
        return self._mem.read(n)

    def read_abs(self, addr, n):
        self._mem.seek(addr)
        return self._mem.read(n)

    def read_u32(self, vaddr):
        return struct.unpack('<I', self.read(vaddr, 4))[0]

    def read_u64(self, vaddr):
        return struct.unpack('<Q', self.read(vaddr, 8))[0]

    def read_cstr(self, vaddr, maxn=256):
        d = self.read(vaddr, maxn)
        return d.split(b'\x00', 1)[0]

    def snapshot(self, spec):
        """spec: {name: (vaddr, n)} → {name: bytes}。一次拿全,减少竞态窗口。"""
        return {k: self.read(va, n) for k, (va, n) in spec.items()}

    # ---------- 停/续 ----------
    def stop(self):
        """SIGSTOP + 等 WUNTRACED(勿用 waitpid(0):等不到终止事件=死锁)。"""
        os.kill(self.pid, SIG_STOP)
        try:
            os.waitpid(self.pid, os.WUNTRACED)
        except ChildProcessError:
            pass  # 非子进程:SIGSTOP 即将生效,读方自行重试

    def cont(self):
        os.kill(self.pid, 18)  # SIGCONT

    def detach(self):
        """关闭 /proc/pid/mem 句柄(不影响目标进程)。"""
        self._mem.close()

    # ---------- 扫描 ----------
    def iter_rw(self, max_mb=64, perms='w'):
        for r in self.regions:
            if perms in r.perms and 0 < r.size <= max_mb * 1024 * 1024:
                try:
                    self._mem.seek(r.start)
                    yield r, self._mem.read(r.size)
                except OSError:
                    continue

    def scan(self, pattern, max_mb=64, group=1):
        """正则扫描可写区。返回 [(abs_addr, match_bytes, vaddr_or_None)]。"""
        if isinstance(pattern, str):
            pattern = pattern.encode()
        pat = re.compile(pattern, re.DOTALL)
        g = group if 0 < group <= pat.groups else 0   # 无捕获组→整匹配
        hits = []
        for r, data in self.iter_rw(max_mb):
            for m in pat.finditer(data):
                hits.append((r.start + m.start(), m.group(g),
                             self.to_vaddr(r.start + m.start())))
        return hits

    def stride_scan(self, min_run=24, strides=(2, 3, 4, 6, 8, 12, 16, 20, 24, 32, 40, 48, 64),
                    min_distinct=8, max_mb=64):
        """变 stride × 相位扫描:伴生字节任意值(不要只试 char\\x00 交错!)。
        命中 = 子采样流里出现长可打印段(去重后仍够多样)。
        返回 [(stride, phase, abs_addr, text, vaddr_or_None)]。"""
        hits = []
        for r, data in self.iter_rw(max_mb):
            for s in strides:
                for p in range(s):
                    seq = data[p::s]
                    for m in re.finditer(rb'[\x20-\x7e]{%d,}' % min_run, seq):
                        txt = m.group()
                        if len(set(txt)) < min_distinct:
                            continue
                        addr = r.start + p + m.start() * s
                        hits.append((s, p, addr, txt.decode('latin1'),
                                     self.to_vaddr(addr)))
        return hits

    # ---------- 展示 ----------
    @staticmethod
    def hexdump(addr, data, width=16):
        out = []
        for i in range(0, len(data), width):
            chunk = data[i:i + width]
            hexs = ' '.join(f'{b:02x}' for b in chunk)
            txt = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            out.append(f'{addr + i:#x}  {hexs:<{width * 3}} {txt}')
        return '\n'.join(out)


# ---------- CLI ----------

def selftest():
    """Region 解析（含 "(deleted)" 尾巴）+ 活进程透镜：PIE 基址页对齐、vaddr0 读到 ELF 头。"""
    import subprocess
    import sys as _sys
    import time
    ok = True
    r = Region('7f00a000-7f00b000 r-xp 00001000 fd:01 1234 /tmp/x (deleted)\n')
    hit = r.size == 0x1000 and r.perms == 'r-xp' and r.offset == 0x1000 and r.path.endswith('(deleted)')
    ok &= hit
    print(f'[{"PASS" if hit else "FAIL"}] Region 解析（含 (deleted) 尾巴）')
    p = subprocess.Popen([_sys.executable, '-c', 'import time; time.sleep(15)'])
    try:
        time.sleep(0.5)
        L = ProcLens(p.pid)
        hit = L.bias % 0x1000 == 0
        ok &= hit
        print(f'[{"PASS" if hit else "FAIL"}] PIE 基址页对齐 bias={L.bias:#x}')
        hit = L.read(L.header_vaddr, 4) == b'\x7fELF'
        ok &= hit
        print(f'[{"PASS" if hit else "FAIL"}] vaddr 读取命中 ELF 头（header_vaddr={L.header_vaddr:#x}）')
        hit = L.to_vaddr(L.bias + L.header_vaddr) == L.header_vaddr
        ok &= hit
        print(f'[{"PASS" if hit else "FAIL"}] 运行时地址 → 链接视图 vaddr 反算')
    finally:
        p.kill()
        p.wait()
    print('obs selftest', 'PASS' if ok else 'FAIL')
    return 0 if ok else 1


def _cli():
    if '--selftest' in sys.argv[1:]:
        return selftest()
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    pid = int(sys.argv[1])
    cmd = sys.argv[2]
    lens = ProcLens(pid)
    if cmd == 'maps':
        for r in lens.regions:
            print(f'{r.start:#14x}-{r.end:#14x} {r.perms} off={r.offset:#10x} {r.path}')
        print(f'bias = {lens.bias:#x}  (read(vaddr) 自动加 bias)')
    elif cmd == 'read':
        va, n = int(sys.argv[3], 0), int(sys.argv[4], 0)
        print(ProcLens.hexdump(va, lens.read(va, n)))
    elif cmd == 'abs':
        va, n = int(sys.argv[3], 0), int(sys.argv[4], 0)
        print(ProcLens.hexdump(va, lens.read_abs(va, n)))
    elif cmd == 'scan':
        pat = sys.argv[3]
        for addr, m, va in lens.scan(pat):
            print(f'{addr:#x} (vaddr {va and hex(va)}) {m[:80]!r}')
    elif cmd == 'stride':
        min_run = 24
        strides = None
        args = sys.argv[3:]
        if '--min-run' in args:
            min_run = int(args[args.index('--min-run') + 1])
        if '--strides' in args:
            strides = tuple(int(x) for x in args[args.index('--strides') + 1].split(','))
        kw = {'min_run': min_run}
        if strides:
            kw['strides'] = strides
        for s, p, addr, txt, va in lens.stride_scan(**kw):
            print(f'stride={s:2d} phase={p:2d} @{addr:#x} vaddr={va and hex(va)} {txt[:70]!r}')
    elif cmd == 'stop':
        lens.stop()
        print(f'[{pid}] SIGSTOP ok')
    elif cmd == 'cont':
        lens.cont()
        print(f'[{pid}] SIGCONT ok')
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(_cli())
