#!/usr/bin/env python3
"""triage.py —— 开题第 0 步:二进制静态分诊报告。

动机(战役复盘):黑盒试 CLI 参数浪费一整轮(其实 objdump main 两分钟就能
看清是纯 stdin→stdout);log→stderr 的程序只盯 stdout 误判「零输出」。
分诊必须在任何动态交互之前跑,输出结构化报告 + 下一步建议(radar 检索)。

报告内容:
  1. 基本面:架构/PIE/静态动态/strip/语言(Go buildinfo)
  2. 主函数定位:动态→entry 附近 lea rdi;Go→pclntab main.main
  3. PLT imports 分类:IO/文件/信号/反调试/网络/随机/执行
  4. ★信号处理器注册表:signal/sigaction 调用点回溯 mov $imm,%edi
     (状态组装型反调试的直接证据 → patch.py hang + obs.py dump)
  5. init_array 构造器
  6. 壳检测(UPX/节名)
  7. 下一步建议(特征→攻击族,见 playbooks/radar.md)

用法: python3 triage.py <binary>
"""
import re
import struct
import subprocess
import sys

SIG_NAMES = {1: 'SIGHUP', 2: 'SIGINT', 3: 'SIGQUIT', 4: 'SIGILL', 5: 'SIGTRAP',
             6: 'SIGABRT', 7: 'SIGBUS', 8: 'SIGFPE', 9: 'SIGKILL', 10: 'SIGUSR1',
             11: 'SIGSEGV', 12: 'SIGUSR2', 13: 'SIGPIPE', 14: 'SIGALRM',
             15: 'SIGTERM', 16: 'SIGSTKFLT', 17: 'SIGCHLD', 18: 'SIGCONT',
             19: 'SIGSTOP', 20: 'SIGTSTP', 21: 'SIGTTIN', 22: 'SIGTTOU',
             23: 'SIGURG', 24: 'SIGXCPU', 25: 'SIGXFSZ', 26: 'SIGVTALRM',
             27: 'SIGPROF', 28: 'SIGWINCH', 29: 'SIGIO', 31: 'SIGSYS'}

IMPORT_CATS = {
    'stdin/stdout IO': ('read', 'write', 'fgets', 'gets', 'getchar', 'fgetc',
                        'printf', 'puts', 'fwrite', 'fprintf', 'scanf', 'getline'),
    '文件': ('open', 'openat', 'fopen', 'fread', 'close', 'lseek', 'stat'),
    '信号': ('signal', 'sigaction', 'kill', 'raise', 'sigprocmask'),
    '反调试': ('ptrace', 'prctl'),
    '网络': ('socket', 'connect', 'bind', 'listen', 'accept', 'recv', 'send'),
    '随机': ('getrandom', 'rand', 'srand', 'gettimeofday', 'clock_gettime'),
    '执行': ('execve', 'system', 'fork', 'popen', 'clone'),
    '内存': ('malloc', 'calloc', 'mmap', 'free', 'memcpy', 'memset'),
}


def sh(cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout


def basics(path):
    h = open(path, 'rb').read(4096)
    info = {}
    if h[:4] != b'\x7fELF':
        info['类型'] = '非 ELF(file 命令自看)'
        return info
    info['arch'] = {0x3e: 'x86-64', 0x28: 'ARM', 0xb7: 'AArch64'}.get(
        struct.unpack_from('<H', h, 18)[0], '?')
    et = struct.unpack_from('<H', h, 16)[0]
    info['PIE'] = '是(ET_DYN)' if et == 3 else '否(ET_EXEC)'
    info['entry'] = struct.unpack_from('<Q', h, 24)[0]
    interp = re.search(rb'/[^\x00]*ld[^\x00]*so[^\x00]*', h[:4096])
    info['链接'] = '动态' if interp else '静态'
    has_symtab = '.symtab' in sh(['readelf', '-S', '-W', path])
    info['strip'] = '否(有符号表)' if has_symtab else '是(stripped)'
    if b'\xff Go buildinf:' in open(path, 'rb').read(4096 * 16) or b'go1.' in h[:4096]:
        info['语言'] = 'Go(静态编译)'
    if b'rustc' in open(path, 'rb').read(1024 * 1024):
        info.setdefault('语言', 'Rust(线索)')
    return info


def find_main(path, info):
    """entry 附近找传给 __libc_start_main 的 main;Go 用 pclntab。"""
    e = info.get('entry', 0)
    dis = sh(['objdump', '-d', path, f'--start-address={e}',
              f'--stop-address={e + 96}'])
    m = re.search(r'lea\s+-?0x[0-9a-f]+\(%rip\),%rdi\s+#\s+([0-9a-f]+)', dis)
    if m:
        return int(m.group(1), 16), '__libc_start_main 参数'
    try:
        sys.path.insert(0, __file__.rsplit('/', 1)[0])
        from gore import GoBin
        g = GoBin(path)
        for a, n in g.main_funcs():
            if n == 'main.main':
                return a, 'pclntab main.main'
    except Exception:
        pass
    return None, '未定位(手查 entry)'


def imports(path):
    syms = set()
    for line in sh(['objdump', '-R', path]).splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1].startswith('R_'):
            syms.add(parts[2].split('@')[0])
    if not syms:  # 静态链接无动态重定位
        return None
    cats = {}
    for cat, names in IMPORT_CATS.items():
        hit = sorted(s for s in syms if s.split('@')[0] in names)
        if hit:
            cats[cat] = hit
    return cats


def signal_handlers(path):
    """★核心:找 signal/sigaction 调用点,回溯 mov $imm,%edi + lea rsi。
    返回 [(signum, name, handler_vaddr)]。"""
    dis = sh(['objdump', '-d', path, '--section=.text'])
    if not dis:
        dis = sh(['objdump', '-d', path])
    lines = dis.splitlines()
    hits = []
    for i, l in enumerate(lines):
        if not re.search(r'call\s+.*<(signal|sigaction)@plt>', l):
            continue
        imm = handler = None
        for j in range(max(0, i - 8), i):
            m = re.search(r'mov\s+\$0x([0-9a-f]+),%edi', lines[j])
            if m:
                imm = int(m.group(1), 16)
            m = re.search(r'lea\s+-?0x[0-9a-f]+\(%rip\),%rsi\s+#\s+([0-9a-f]+)', lines[j])
            if m:
                handler = int(m.group(1), 16)
        if imm is not None:
            hits.append((imm, SIG_NAMES.get(imm, f'sig{imm}'), handler))
    return hits


def init_array(path):
    out = sh(['readelf', '-S', '-W', path])
    sec = re.search(r'\.init_array\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)', out)
    if not sec:
        return []
    addr, off, size = (int(x, 16) for x in sec.groups())
    data = open(path, 'rb').read()
    return [struct.unpack_from('<Q', data, off + i)[0]
            for i in range(0, size, 8)], addr


def packer(path):
    data = open(path, 'rb').read(4096)
    out = sh(['readelf', '-S', '-W', path])
    if 'UPX' in out or b'UPX!' in data:
        return 'UPX 壳 → GitHub 拉 official upx -d(勿手搓脱壳)'
    if b'PK\x03\x04' in data[:2]:
        return 'ZIP(先解压)'
    return None


def report(path):
    print(f'===== 分诊报告: {path} =====')
    info = basics(path)
    for k, v in info.items():
        v = f'{v:#x}' if k == 'entry' else v
        print(f'  {k:10} {v}')
    pk = packer(path)
    if pk:
        print(f'  壳        {pk}')
        print('  → 先脱壳再继续分诊')
        return
    main_addr, how = find_main(path, info)
    if main_addr:
        print(f'  main      {main_addr:#x}  ({how})')
    imps = imports(path)
    if imps is None:
        print('  imports   无(静态链接)')
    else:
        for cat, syms in imps.items():
            print(f'  {cat:12} {", ".join(syms)}')
    sigs = signal_handlers(path)
    if sigs:
        seen = {}
        for n, name, h in sigs:
            seen[(n, h)] = name
        print(f'  ★信号处理器({len(sigs)} 个注册点,状态组装型反调试嫌疑):')
        for (n, h), name in sorted(seen.items()):
            print(f'      {name:10}({n:2d}) → handler {h and hex(h)}')
    try:
        ctors, addr = init_array(path)
        if ctors:
            print(f'  init_array @{addr:#x}: ' + ' '.join(hex(c) for c in ctors))
    except TypeError:
        pass
    # 下一步建议
    print('  ----- 下一步(radar: playbooks/radar.md) -----')
    todo = []
    if sigs:
        todo.append('信号组装反调试 → patch.py --hang 挂死 exit,obs.py dump 组装出的状态')
    if imps and '随机' in imps and imps:
        todo.append('有随机源+若读入与密文等长再比较 → 密钥流推导(输出 XOR 已知输入)')
    if info.get('语言', '').startswith('Go'):
        todo.append('Go → gore.py main 恢复符号;log 输出走 stderr 别只看 stdout')
    if imps and ('stdin/stdout IO' in imps) and not (imps.get('文件')):
        todo.append('纯 stdin→stdout 嫌疑 → objdump main 看 IO 模型再交互,别黑盒试 CLI')
    if info.get('PIE', '').startswith('是'):
        todo.append('PIE → obs.py 自动基址;patch.py 给 vaddr 即可')
    for t in todo:
        print(f'    • {t}')
    if not todo:
        print('    • dbg.py sys 先看 syscall 流')



def selftest():
    """自造靶：gcc 造一个注册 SIGSEGV 处理器 + 调 read/write 的程序，
    验证 basics/imports/signal_handlers 三条分诊主线。"""
    import os
    import tempfile
    d = tempfile.mkdtemp()
    src, binp = os.path.join(d, 't.c'), os.path.join(d, 't')
    open(src, 'w').write('#include <signal.h>\n#include <unistd.h>\n'
                         'void h(int s){ (void)s; write(1,"x",1); }\n'
                         'int main(void){ signal(SIGSEGV,h); char b[4];'
                         ' if(read(0,b,4)<0) return 1; write(1,b,4); return 0; }\n')
    r = subprocess.run(['gcc', '-O0', '-no-pie', '-fno-pie', '-o', binp, src],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print('triage selftest SKIP（gcc 不可用）')
        return 0
    ok = True
    info = basics(binp)
    hit = bool(info.get('entry'))
    ok &= hit
    print(f'[{"PASS" if hit else "FAIL"}] basics 拿到 entry={info.get("entry", 0):#x}')
    imps = imports(binp) or {}
    flat = ','.join(x for v in imps.values() for x in v)
    hit = 'write' in flat and 'read' in flat
    ok &= hit
    print(f'[{"PASS" if hit else "FAIL"}] imports 认出 read/write（分类 {list(imps)}）')
    sigs = [s[0] for s in signal_handlers(binp)]
    hit = 11 in sigs
    ok &= hit
    print(f'[{"PASS" if hit else "FAIL"}] signal_handlers 命中 SIGSEGV(11)：{sigs}')
    print('triage selftest', 'PASS' if ok else 'FAIL')
    return 0 if ok else 1


def _cli():
    if '--selftest' in sys.argv[1:]:
        return selftest()
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    report(sys.argv[1])
    return 0


if __name__ == '__main__':
    sys.exit(_cli())
