#!/usr/bin/env python3
"""dbg —— ptrace 极简调试器:无 gdb/strace 沙箱的平替(库 + CLI)。

血泪教训全部内置(源自实战破案过程):
  1. libc.ptrace.resttype 必须 c_long,否则 PEEKDATA 返回被截断的 -1;
  2. PTRACE_SYSCALL 模式下收输出必须"select 读管道 + waitpid(WNOHANG) +
     ptrace(SYSCALL) 恢复"交错进行,否则 tracee 停在 syscall-stop,banner 永远空;
  3. fork 后 tracee 端管道 fd 必须全关(自建 harness 曾因 fd 泄漏调试了一轮);
  4. PEEKDATA 时 tracee 必须处于 stopped(自由跑会 ESRCH);
  5. 崩溃归因先看证据(寄存器 + si_addr + /proc/pid/maps 分区),禁止先入为主
     理论化(IFUNC/CET/对齐之类玄学大多是把"参数错了/地址未映射"看岔了);
  6. "地址是否落在映射区"的比较必须脚本算,禁止心算十六进制量级。

用法(CLI):
  python3 dbg.py sys    ./bin arg... < payload.txt   # syscall 全程追踪
  python3 dbg.py triage ./bin < payload.txt          # 崩溃现场分类(regs+si_addr+maps 判区)
  python3 dbg.py peek   ./bin 0x798a8 [--after-write 2]  # 运行中读内存(GOT 槽解析验证)
  python3 dbg.py selftest

用法(库):
  from dbg import Tracee, SIGTRAP, SIGSEGV
  t = Tracee(['./bin'])
  t.pump_until(b'menu> ')          # 交互推进(自动交错恢复)
  t.send(b'3\n'); t.pump_until(b': ')
  t.send(payload)
  for ev in t.sys_events():        # syscall 事件流(entry/exit + regs)
      if ev['entry'] and ev['nr'] == 0:
          print('read(%#x, %#x, %#x)' % (ev.regs.rdi, ev.regs.rsi, ev.regs.rdx))

Go 目标注意:runtime 的 SIGURG 异步抢占会让 ptrace 追踪断流/卡死,
优先用 tools/obs.py 被动观测(/proc/pid/mem);确要追,sys_events 的
pass_signals 默认已转交 SIGURG。
"""
import ctypes
import os
import select
import struct
import sys
import time

# ---- ptrace 常量(x86_64 Linux) ----
PTRACE_TRACEME = 0
PTRACE_PEEKTEXT = 1
PTRACE_PEEKDATA = 2
PTRACE_POKEDATA = 5
PTRACE_CONT = 7
PTRACE_KILL = 8
PTRACE_SINGLESTEP = 9
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13
PTRACE_GETSIGINFO = 0x4202
PTRACE_SETOPTIONS = 0x4200
PTRACE_O_TRACESYSGOOD = 1
PTRACE_SYSCALL = 24
SIGTRAP = 5
SIGSEGV = 11
SIGSTOP = 19

libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.ptrace.restype = ctypes.c_long  # 教训 1
libc.ptrace.argtypes = [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]

REG_NAMES = ("r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax "
             "rip cs eflags rsp ss fs_base gs_base ds es fs gs").split()


class user_regs(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in REG_NAMES]


class TraceeExit(Exception):
    """tracee 结束(status 附带)"""

    def __init__(self, status):
        super().__init__(f"tracee exited: status={status:#x}")
        self.status = status


class Tracee:
    """fork + TRACEME + execv 的受控进程,管道化 stdin/stdout/stderr。

    初始停在 exec 后的第一个 SIGTRAP(mode='stop')。
    """

    def __init__(self, argv, cwd=None, env=None):
        assert argv and argv[0].startswith('/'), "argv[0] 需绝对路径或 ./ 前缀"
        r_out, w_out = os.pipe()
        r_in, w_in = os.pipe()
        pid = os.fork()
        if pid == 0:  # child —— 教训 3:fd 全关
            try:
                if cwd:
                    os.chdir(cwd)
                os.dup2(r_in, 0)
                os.dup2(w_out, 1)
                os.dup2(w_out, 2)
                for fd in (r_out, w_out, r_in, w_in):
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                if env:
                    os.environ.update(env)
                libc.ptrace(PTRACE_TRACEME, 0, 0, 0)
                os.execv(argv[0], argv)
            finally:
                os._exit(127)
        os.close(r_in)
        os.close(w_out)
        self.pid = pid
        self.out_fd = r_out
        self.in_fd = w_in
        self.outbuf = b''
        self._sysgood = False
        wp, st = os.waitpid(pid, 0)  # exec trap
        if not os.WIFSTOPPED(st):
            raise TraceeExit(st)
        self.status = st
        self._running = False  # 已收割 exec-trap、尚未恢复:S1 态

    # ---------- 基础操作 ----------
    def send(self, data: bytes):
        n = 0
        while n < len(data):
            n += os.write(self.in_fd, data[n:])

    def drain(self, wait=0.05):
        r, _, _ = select.select([self.out_fd], [], [], wait)
        if r:
            self.outbuf += os.read(self.out_fd, 65536)
        return self.outbuf

    def resume(self, mode='syscall', sig=0):
        """恢复 tracee;成功则 _running=True。对运行中的 tracee 调用会 ESRCH
        (返回 -1,不致命——模式仍生效),调用方据此判断状态。"""
        op = {'syscall': PTRACE_SYSCALL, 'cont': PTRACE_CONT,
              'step': PTRACE_SINGLESTEP}[mode]
        if op == PTRACE_SYSCALL and not self._sysgood:
            libc.ptrace(PTRACE_SETOPTIONS, self.pid, 0, PTRACE_O_TRACESYSGOOD)
            self._sysgood = True
        rc = libc.ptrace(op, self.pid, 0, sig)
        self._running = (rc == 0)
        return rc

    def getregs(self) -> user_regs:
        regs = user_regs()
        if libc.ptrace(PTRACE_GETREGS, self.pid, 0, ctypes.byref(regs)) != 0:
            raise OSError(ctypes.get_errno(), 'GETREGS')
        return regs

    def peek(self, addr: int) -> int:
        """读 8 字节(教训 1/4:restype 已设;须 stopped 状态调用)"""
        ctypes.set_errno(0)
        v = libc.ptrace(PTRACE_PEEKDATA, self.pid, ctypes.c_void_p(addr), 0)
        if v == -1 and ctypes.get_errno():
            raise OSError(ctypes.get_errno(), f'PEEKDATA @{addr:#x}')
        return v & 0xffffffffffffffff

    def peek_bytes(self, addr: int, n: int) -> bytes:
        out = b''
        for i in range(0, n, 8):
            chunk = self.peek(addr + i)
            out += struct.pack('<Q', chunk)
        return out[:n]

    def poke(self, addr: int, val: int):
        if libc.ptrace(PTRACE_POKEDATA, self.pid, ctypes.c_void_p(addr),
                       ctypes.c_void_p(val & 0xffffffffffffffff)) != 0:
            raise OSError(ctypes.get_errno(), f'POKEDATA @{addr:#x}')

    def getsiginfo(self):
        """返回 (si_signo, si_code, si_addr)——崩溃现场三件套"""
        buf = ctypes.create_string_buffer(128)
        if libc.ptrace(PTRACE_GETSIGINFO, self.pid, 0, buf) != 0:
            raise OSError(ctypes.get_errno(), 'GETSIGINFO')
        signo, code = struct.unpack_from('<ii', buf, 0)
        addr, = struct.unpack_from('<Q', buf, 16)
        return signo, code, addr

    def detach(self):
        """PTRACE_DETACH:让 tracee 完全自由运行。exploit 验证的最后一步:
        注入 stage2 后 detach——否则 shell 的 execve 会撞 ptrace exec-trap
        被冻住(tracee 换了映像,老教训:调试器本身也会改变被调试者行为)。"""
        rc = libc.ptrace(17, self.pid, 0, 0)  # PTRACE_DETACH
        self._running = (rc == 0)
        return rc

    def close_stdin(self):
        """一次性模式:关闭写端,目标读到 EOF 后退出。"""
        try:
            os.close(self.in_fd)
        except OSError:
            pass

    def kill(self):
        try:
            os.kill(self.pid, 9)
            os.waitpid(self.pid, 0)
        except OSError:
            pass

    # ---------- 输出泵(教训 2 核心) ----------
    def pump_until(self, token: bytes, timeout=6.0, mode='syscall') -> bytes:
        """推进进程直到输出含 token;SYSCALL 模式下交错恢复 tracee。
        结构:收割 stop → 零延迟 drain+恢复(紧循环,syscall 密集型程序如
        Rust 运行时每秒可推进数百 stop);无事件时才 select 等待。
        token 必须 bytes:str 进来 `in` 比较当场 TypeError,与其让调用方
        对着栈回溯猜,不如这里给人话报错(rpgo 教训)。"""
        if not isinstance(token, bytes):
            raise TypeError(
                f'pump_until token 需要 bytes,得到 {type(token).__name__}'
                f'({token!r:.60})——检查是否漏了 b 前缀')
        deadline = time.time() + timeout
        if not getattr(self, '_running', True):
            self.resume(mode)  # S1:exec-trap 已收割未恢复
        while token not in self.outbuf:
            if time.time() > deadline:
                raise TimeoutError(f'pump_until {token!r} 超时;已有输出尾: {self.outbuf[-120:]!r}')
            wp, st = os.waitpid(self.pid, os.WNOHANG)
            if wp:
                if os.WIFEXITED(st) or os.WIFSIGNALED(st):
                    raise TraceeExit(st)
                self.drain(0)  # 零等待捞输出(write syscall 刚落管)
                if token in self.outbuf:
                    self.resume(mode)   # 不变量:正常返回时 tracee 必须在跑
                    return self.outbuf  # (否则后续 sys_events 的 waitpid(0) 永等=死锁)
                self.resume(mode)
                continue
            r, _, _ = select.select([self.out_fd], [], [], 0.02)
            if r:
                self.outbuf += os.read(self.out_fd, 65536)
        return self.outbuf

    # ---------- syscall 事件流 ----------
    def sys_events(self, max_events=100000, pass_signals=(23,)):
        """生成 syscall 事件 dict:entry(bool)/nr/regs;SIGSEGV 时 yield signal 事件后停止。
        调用前 tracee 应处于 stopped 或 syscall 模式运行中;S1 态自动恢复。
        pass_signals:这些信号 yield 后转交 tracee 并继续 trace(默认 SIGURG=23
        ——Go runtime 异步抢占信号:吞掉会把 Go 目标卡死,直接 return 又会
        把 trace 截断,这是 g-21 rpgo 追踪早早断流的根因)。
        注意:Go 目标优先 tools/obs.py 被动观测(/proc/pid/mem,零 ptrace 干扰),
        ptrace 追 Go 是下策。"""
        if not getattr(self, '_running', True):
            self.resume('syscall')
        entry = True
        for _ in range(max_events):
            wp, st = os.waitpid(self.pid, 0)
            if os.WIFEXITED(st) or os.WIFSIGNALED(st):
                yield {'exit': st}
                return
            sig = os.WSTOPSIG(st)
            regs = self.getregs()
            if sig == (SIGTRAP | 0x80):
                yield {'entry': entry, 'nr': regs.orig_rax & 0xffffffff, 'regs': regs}
                entry = not entry
                self.resume('syscall')
            elif sig == SIGTRAP:
                yield {'trap': True, 'regs': regs}
                self.resume('syscall')
            else:
                yield {'signal': sig, 'regs': regs,
                       'siginfo': self.getsiginfo() if sig == SIGSEGV else None}
                if sig in pass_signals:
                    self.resume('syscall', sig)   # 转交信号继续追(Go SIGURG)
                else:
                    return

    # ---------- 单步 + gadget 命中打印(单步追链破案法) ----------
    def step_trace(self, base, watch, max_steps=5000, verbose_filter=None):
        """单步执行;rip-base ∈ watch(dict off->name)或不在主模块/libc 时打印一行。
        用于 ROP 链 dry-run:每步打印 rip/rsp/关键寄存器,定位"值在第几步被污染"。
        verbose_filter: callable(regs)->bool 额外打印条件(默认只打印命中/异常)。"""
        for step in range(max_steps):
            self.resume('step')
            wp, st = os.waitpid(self.pid, 0)
            if os.WIFEXITED(st) or os.WIFSIGNALED(st):
                print(f'[step{step}] 进程结束 status={st:#x}')
                return 'exit'
            sig = os.WSTOPSIG(st)
            regs = self.getregs()
            off = regs.rip - base
            hit = watch.get(off) if 0 <= off < 0x1000000 else None
            in_main = 0 <= off < 0x1000000
            if hit or sig == SIGSEGV or (not in_main and _outside_libc(regs.rip)) or \
               (verbose_filter and verbose_filter(regs)):
                name = f' <<{hit}>>' if hit else ''
                print(f'[step{step}] rip={"bin+%#x" % off if in_main else hex(regs.rip)}{name} '
                      f'rsp={regs.rsp:#x} rdi={regs.rdi:#x} rsi={regs.rsi:#x} '
                      f'rdx={regs.rdx:#x} rax={regs.rax:#x}')
            if sig == SIGSEGV:
                si = self.getsiginfo()
                print(f'[SEGV] si_addr={si[2]:#x} code={si[1]} rip={"bin+%#x" % off if in_main else hex(regs.rip)}')
                return 'segv'
        return 'maxsteps'


def _outside_libc(rip):
    """粗判:不在常见高地址库区(0x7f...)即视为'值得打印'的异常跳转。"""
    return not (0x7000_0000_0000 <= rip < 0x8000_0000_0000 or rip == 0)


# ---------- /proc maps 与崩溃分类(教训 5/6) ----------
def read_maps(pid) -> list:
    out = []
    with open(f'/proc/{pid}/maps') as f:
        for line in f:
            parts = line.split()
            rng, perms = parts[0], parts[1]
            path = parts[5] if len(parts) > 5 else ''
            s, e = (int(x, 16) for x in rng.split('-'))
            out.append((s, e, perms, path))
    return out


def classify_addr(addr, maps):
    """地址 → (判定, 详情)。所有比较脚本算——禁止心算。"""
    for s, e, perms, path in maps:
        if s <= addr < e:
            return f'映射内[{perms}] {path or "anon"} +{addr - s:#x}', (s, e, perms, path)
    return f'★未映射★(距最近映射见下)', None


def nearest_mapping(addr, maps):
    best, bestd = None, 1 << 62
    for m in maps:
        for edge in (m[0], m[1]):
            d = abs(addr - edge)
            if d < bestd:
                best, bestd = m, d
    return best, bestd


# ---------- 常用 syscall 名 ----------
SYS = {0: 'read', 1: 'write', 2: 'open', 3: 'close', 9: 'mmap', 10: 'mprotect',
       11: 'munmap', 12: 'brk', 21: 'access', 41: 'socket', 42: 'connect',
       43: 'accept', 44: 'sendto', 45: 'recvfrom', 49: 'bind', 50: 'listen',
       56: 'clone', 57: 'fork', 59: 'execve', 60: 'exit', 231: 'exit_group',
       257: 'openat', 262: 'newfstatat', 318: 'getrandom'}


def fmt_ev(ev):
    if 'exit' in ev:
        return f'== exit status={ev["exit"]:#x}'
    if 'signal' in ev:
        return f'== 信号 {ev["signal"]}'
    r = ev['regs']
    nr = ev['nr']
    name = SYS.get(nr, str(nr))
    if ev['entry']:
        return f'{name}({r.rdi:#x}, {r.rsi:#x}, {r.rdx:#x})'
    ret = r.rax
    if ret & (1 << 63):
        ret_s = f'{ret:#x} (errno {-(ret - (1 << 64))})'
    else:
        ret_s = f'{ret:#x}'
    return f'  -> {ret_s}'


# ---------- CLI ----------
def _spawn_stdin_pipe(payload: bytes):
    """让 tracee 的 stdin 来自 payload 文件描述符(一次性喂入)。"""
    r, w = os.pipe()
    os.write(w, payload)
    os.close(w)
    return r


def cli_sys(argv, payload):
    t = Tracee(argv)
    try:
        if payload:
            t.send(payload)
        t.close_stdin()  # 一次性模式:送完关管,目标才能读到 EOF
        t.resume('syscall')
        for ev in t.sys_events():
            print(fmt_ev(ev))
            if 'exit' in ev or 'signal' in ev:
                break
    finally:
        t.kill()
    return 0


def cli_triage(argv, payload):
    """跑到崩溃/退出,给出崩溃现场分类。字符串扫进调试段这类弯路的专用解药。"""
    t = Tracee(argv)
    try:
        if payload:
            t.send(payload)
        t.close_stdin()
        t.resume('cont')
        while True:
            wp, st = os.waitpid(t.pid, 0)
            if os.WIFEXITED(st):
                print(f'正常退出 code={os.WEXITSTATUS(st)}(无崩溃)')
                return 0
            if os.WIFSIGNALED(st):
                print(f'被信号杀死 sig={os.WTERMSIG(st)}')
                return 0
            sig = os.WSTOPSIG(st)
            if sig in (SIGTRAP,):
                t.resume('cont')
                continue
            regs = t.getregs()
            print(f'== 信号 {sig} ==')
            print(''.join(f'  {n:10s} = {getattr(regs, n):#018x}' for n in
                          ('rip', 'rsp', 'rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9', 'rax')))
            if sig == SIGSEGV:
                signo, code, si_addr = t.getsiginfo()
                maps = read_maps(t.pid)
                verdict, _ = classify_addr(si_addr, maps)
                print(f'  si_addr   = {si_addr:#x}  → {verdict}')
                v2, _ = classify_addr(regs.rip, maps)
                print(f'  rip 落点  → {v2}')
                # 常见误诊提示:指向"未映射"基本就是野指针/越界,先查参数来源
                if '未映射' in verdict:
                    m, d = nearest_mapping(si_addr, maps)
                    print(f'  (距最近映射 {m[3] or "anon"} [{m[2]}] 边界 {d:#x})')
            return 1
    finally:
        t.kill()


def cli_peek(argv, addr, after_write=2):
    """跑到第 N 个 write syscall 退出点后停住,读 addr 处 8 字节(GOT 解析验证)。"""
    t = Tracee(argv)
    try:
        t.close_stdin()
        t.resume('syscall')
        seen = 0
        for ev in t.sys_events(max_events=4000):
            if not ev.get('entry') and ev.get('nr') == 1:
                seen += 1
                if seen >= after_write:
                    break
            if 'exit' in ev or 'signal' in ev:
                print('进程提前结束')
                return 1
        v = t.peek(addr)
        print(f'[{addr:#x}] = {v:#x}')
        return 0
    finally:
        t.kill()


def selftest():
    ok = 0
    # 1) syscall trace:跑 /bin/true
    t = Tracee(['/bin/true'])
    try:
        t.resume('syscall')
        evs = []
        for ev in t.sys_events(200):
            evs.append(ev)
            if 'exit' in ev:
                break
        names = [e.get('nr') for e in evs if e.get('entry')]
        assert 231 in names or 60 in names, f'未观察到 exit_group: {names[:10]}'
        print('[ok] syscall trace (/bin/true): exit_group 观测到')
        ok += 1
    finally:
        t.kill()
    # 2) triage:造一个必崩二进制(读未映射地址)
    import subprocess, tempfile
    src = 'int main(){ volatile int *p = (int*)0x1337000; return *p; }'
    with tempfile.TemporaryDirectory() as d:
        exe = f'{d}/crash'
        r = subprocess.run(['gcc', '-o', exe, '-xc', '-'], input=src.encode(),
                           capture_output=True)
        if r.returncode != 0:
            print('[skip] gcc 不可用,triage 测试跳过')
        else:
            t = Tracee([exe])
            try:
                t.resume('cont')
                wp, st = os.waitpid(t.pid, 0)
                assert os.WIFSTOPPED(st) and os.WSTOPSIG(st) == SIGSEGV
                signo, code, si_addr = t.getsiginfo()
                assert si_addr == 0x1337000, hex(si_addr)
                maps = read_maps(t.pid)
                v, _ = classify_addr(si_addr, maps)
                assert '未映射' in v, v
                print('[ok] triage: si_addr 精确 + 未映射判定正确')
                ok += 1
            finally:
                t.kill()
    # 3) peek:/bin/true 的 ELF header magic
    t = Tracee(['/bin/true'])
    try:
        t.resume('syscall')
        for ev in t.sys_events(200):
            if 'exit' in ev or 'signal' in ev:
                break
            if not ev.get('entry') and ev.get('nr') in (231, 60):
                break
        # 进程已退出场景下 peek 无意义——改为在第一个 syscall 停点 peek
        t2 = Tracee(['/bin/true'])
        try:
            t2.resume('syscall')
            ev = next(t2.sys_events(5))
            assert ev.get('entry')
            # 读 tracee 自身 maps 找 /bin/true 基址(取最低地址段,ELF 头在 r-- 段)
            base = None
            for s, e, perms, path in read_maps(t2.pid):
                if path.endswith('/true'):
                    base = s
                    break
            v = t2.peek(base)
            assert v & 0xffffffff == 0x464c457f, hex(v)  # \x7fELF
            print('[ok] peek: 运行时读 ELF magic 正确')
            ok += 1
        finally:
            t2.kill()
    finally:
        t.kill()
    print(f'selftest: {ok} 项通过')
    return 0


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ('-h', '--help'):
        print(__doc__)
        return 0
    cmd = sys.argv[1]
    if cmd == 'selftest':
        return selftest()
    if cmd in ('sys', 'triage', 'peek') and len(sys.argv) >= 3:
        payload = sys.stdin.buffer.read() if not sys.stdin.isatty() else b''
        argv = [os.path.abspath(sys.argv[2])] + sys.argv[3:]
        if cmd == 'sys':
            return cli_sys(argv, payload)
        if cmd == 'triage':
            return cli_triage(argv, payload)
        if cmd == 'peek':
            addr = int(sys.argv[3], 0)
            aw = 2
            if '--after-write' in sys.argv:
                aw = int(sys.argv[sys.argv.index('--after-write') + 1])
            return cli_peek(argv, addr, aw)
    print('参数不足,看 --help', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main())
