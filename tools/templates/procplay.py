#!/usr/bin/env python3
"""procplay —— 交互式进程观测台模板(复制到挑战目录后改 CMD 与 play())。

动机(战役复盘两次踩坑):
  1. Go 的 log 包输出走 stderr——只收 stdout 判「零输出」会误诊程序卡死;
  2. 逐命令交互的程序,要「喂一条→收干净→快照内存」三拍节奏,
     盲发全部输入再等输出 = 竞态 + 状态推进对不上。

本模板三件套:
  feed(data)      写 stdin(自动 flush)
  drain(t)        非阻塞收双管道,打 [out]/[err] 标签(Go 记住看 err!)
  lens / snap()   绑定 obs.ProcLens:stop→读→cont 原子快照
  play()          你的交互脚本(逐命令改这里)

用法: 复制到 ~/ctf-data/<ch>/play.py,改 CMD 后 python3 play.py
"""
import os
import select
import subprocess
import sys
import time

sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.dirname(__import__('os').path.abspath(__file__))))
from obs import ProcLens   # 被动观测(非 ptrace,Go/信号 VM 安全)

CMD = ['./game']           # ← 改:目标与参数
FEED_DELAY = 0.15          # 喂→收的最小间隔(按目标手感调)


class ProcPlay:
    def __init__(self, cmd=None, cwd=None, env=None):
        self.cmd = cmd or CMD
        self.p = subprocess.Popen(
            self.cmd, cwd=cwd, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        # 两个管道都非阻塞,drain 永不卡死
        for f in (self.p.stdout, self.p.stderr):
            os.set_blocking(f.fileno(), False)
        self._lens = None

    # ---------- 基础 ----------
    def feed(self, data, newline=True):
        if isinstance(data, str):
            data = data.encode()
        if newline and not data.endswith(b'\n'):
            data += b'\n'
        self.p.stdin.write(data)
        self.p.stdin.flush()

    def drain(self, timeout=1.0, echo=True):
        """收干净双管道(stdout+stderr 都要),带标签返回。"""
        out = {'out': b'', 'err': b''}
        fds = {'out': self.p.stdout.fileno(), 'err': self.p.stderr.fileno()}
        deadline = time.monotonic() + timeout
        pending = dict(fds)
        while pending and time.monotonic() < deadline:
            r, _, _ = select.select(list(pending.values()), [], [], 0.05)
            for name, fd in list(pending.items()):
                if fd in r:
                    chunk = os.read(fd, 65536)
                    if chunk:
                        out[name] += chunk
                    else:                     # EOF
                        del pending[name]
                elif self.p.poll() is not None:
                    # 进程已退:再轮询一次残余
                    try:
                        chunk = os.read(fd, 65536)
                        if chunk:
                            out[name] += chunk
                        else:
                            del pending[name]
                    except OSError:
                        del pending[name]
        if echo:
            for k in ('out', 'err'):
                if out[k]:
                    for line in out[k].decode(errors='replace').splitlines():
                        print(f'[{k}] {line}')
        return out

    def feed_drain(self, data, timeout=1.0, delay=None):
        self.feed(data)
        time.sleep(delay if delay is not None else FEED_DELAY)
        return self.drain(timeout)

    # ---------- 观测 ----------
    @property
    def lens(self):
        if self._lens is None:
            self._lens = ProcLens(self.p.pid)
        return self._lens

    def snap(self, spec):
        """原子快照:SIGSTOP → 读 {name:(vaddr,n)} → SIGCONT。
        教训:运行中直读会看到撕裂状态。"""
        self.lens.stop()
        try:
            return {k: v for k, v in self.lens.snapshot(spec).items()}
        finally:
            self.lens.cont()

    def scan(self, pattern):
        """SIGSTOP 下扫可写区(结果更稳)。"""
        self.lens.stop()
        try:
            return self.lens.scan(pattern)
        finally:
            self.lens.cont()

    # ---------- 生命周期 ----------
    def alive(self):
        return self.p.poll() is None

    def close(self):
        try:
            if self._lens:
                self._lens.detach()
        except Exception:
            pass
        for f in (self.p.stdin, self.p.stdout, self.p.stderr):
            try:
                f.close()
            except Exception:
                pass
        if self.alive():
            self.p.kill()
        return self.p.wait()


# ================= 你的交互脚本 =================
def play(pp: ProcPlay):
    # 逐命令节奏示例:
    #   pp.feed_drain('look')
    #   st = pp.snap({'gold': (0x4e20, 8), 'hp': (0x4e28, 4)})
    #   for cmd in plan: pp.feed_drain(cmd)
    pp.drain(1.0)                     # 开场 banner(stderr 也要看!)
    pp.feed_drain('help')
    st = pp.snap({'example': (0, 16)})  # ← 改成真实 vaddr
    print('snap:', st)


if __name__ == '__main__':
    pp = ProcPlay()
    try:
        play(pp)
    finally:
        rc = pp.close()
        print(f'--- exit {rc} ---')
