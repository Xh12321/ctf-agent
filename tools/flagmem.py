#!/usr/bin/env python3
"""flagmem —— 从进程内存里找 flag（文件/环境变量/数据库都翻遍时的最后一站）。

【触发条件（只看观察到的形状）】
  · 已经拿到 root / 任意代码执行，但 `find / -iname '*flag*'`、`grep -ral 'flag{' /`、
    `env`、`psql -c 'select * from ...'` 全部空手；
  · 目标服务是常驻进程（uvicorn / gunicorn / node / java），启动时把配置读了进来；
  · 题面说「拿到本不属于你的数据」，而你不确定这份数据到底落在哪一层。

【两个实测教训】

  1) **`grep -rIl` 会静默跳过二进制文件**。`-I` 是「忽略 binary」，
     数据库、内存转储、编译产物全都不在结果里 —— 很容易得出「文件系统里没有」的错误结论。
     正确姿势是 `grep -ral`（不带 -I），确认完文件系统再来扫内存。

  2) **flag 常常只在内存里**。实测某题：文件系统、环境变量、SQLite 全干净，
     flag 只在 uvicorn 进程的匿名内存段里。以 root 读 `/proc/<pid>/mem` 逐段扫即可。

【做法】
  读 `/proc/<pid>/maps` 取可读段 → 按段 `pread` 读 `/proc/<pid>/mem` →
  用正则找 `xxx{...}` / 自定义前缀 → 去重输出。
  大段（>128MB）默认跳过，避免读爆内存；`--max-seg` 可调。

用法:
  flagmem.py scan                          # 扫所有 python/node/java 进程
  flagmem.py scan --pid 1,18               # 只扫指定 pid
  flagmem.py scan --pattern 'flag\\{'
  flagmem.py --selftest

退出码: 0 找到 / 3 没找到 / 1 参数或权限错误
仅用于已授权测试。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

# 默认匹配 flag{...} / CTF{...} / 任意 20 字符内的 token{...}
DEFAULT_PATTERN = r"[A-Za-z0-9_]{2,24}\{[ -~]{3,120}\}"
# 常见「会常驻并缓存配置」的运行时
INTERESTING = ("python", "uvicorn", "gunicorn", "node", "java", "gunicorn",
               "flask", "deno", "ruby", "php-fpm")


def _is_pid_dir(name: str) -> bool:
    return name.isdigit()


def candidate_pids(only: list[int] | None = None) -> list[int]:
    """默认挑出常驻服务进程；--pid 指定时直接用。"""
    if only:
        return [int(p) for p in only]
    out = []
    for name in os.listdir("/proc"):
        if not _is_pid_dir(name):
            continue
        pid = int(name)
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\x00", b" ").decode("utf-8", "replace").lower()
        except Exception:  # noqa: BLE001
            continue
        if any(k in cmd for k in INTERESTING):
            out.append(pid)
    return out


def scan_pid(pid: int, pattern: re.Pattern, max_seg: int = 128 * 1024 * 1024,
             timeout_seg: int = 0) -> list[str]:
    """扫一个进程的可读内存段，返回命中的字符串（去重、保序）。"""
    hits: list[str] = []
    seen: set[str] = set()
    try:
        maps = open(f"/proc/{pid}/maps").read().splitlines()
    except Exception:  # noqa: BLE001
        return hits
    try:
        mem = open(f"/proc/{pid}/mem", "rb", 0)
    except Exception:  # noqa: BLE001
        return hits
    try:
        for line in maps:
            parts = line.split()
            if len(parts) < 2 or "r" not in parts[1]:
                continue
            try:
                start_s, end_s = parts[0].split("-")
                start, end = int(start_s, 16), int(end_s, 16)
            except Exception:  # noqa: BLE001
                continue
            size = end - start
            if size <= 0 or size > max_seg:
                continue
            try:
                mem.seek(start)
                chunk = mem.read(size)
            except Exception:  # noqa: BLE001
                continue
            for m in pattern.finditer(chunk.decode("latin-1", "ignore")):
                val = m.group(0)
                if val not in seen:
                    seen.add(val)
                    hits.append(val)
    finally:
        try:
            mem.close()
        except Exception:  # noqa: BLE001
            pass
    return hits


def scan(pids: list[int], pattern: str = DEFAULT_PATTERN,
         max_seg: int = 128 * 1024 * 1024) -> dict:
    rx = re.compile(pattern)
    result: dict[str, list[str]] = {}
    for pid in pids:
        hits = scan_pid(pid, rx, max_seg=max_seg)
        if hits:
            result[str(pid)] = hits
    return result


def _selftest() -> int:
    fails = 0

    def chk(name, cond, extra=""):
        nonlocal fails
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + str(extra)) if extra else ''}")
        if not cond:
            fails += 1

    rx = re.compile(DEFAULT_PATTERN)
    chk("能匹配 flag{uuid}", bool(rx.search("... FLAG=flag{8dec16fc-3c40-4392} ...")))
    chk("能匹配大写前缀", bool(rx.search("CTF{abc_123}")))
    chk("不误匹配普通花括号", not rx.search("{not a flag}"))
    chk("不误匹配空花括号", not rx.search("flag{}"))

    # 真扫自己：先往本进程内存里塞一个标记，再扫回来
    marker = "flag{SELFTEST_" + "a" * 12 + "}"
    keep = marker  # 保持引用，确保在内存里
    hits = scan([os.getpid()], max_seg=512 * 1024 * 1024)
    found = [h for v in hits.values() for h in v if "SELFTEST" in h]
    chk("能扫到本进程内存里的标记", bool(found), found[:2] if found else "")
    del keep

    # 不存在的 pid 不炸
    chk("无效 pid 返回空而不抛", scan([999999], max_seg=1024) == {})
    # candidate_pids 用 --pid 时直通
    chk("candidate_pids 直通", candidate_pids([1, 2]) == [1, 2])

    print(f"\n{'全部通过' if not fails else f'{fails} 项失败'}")
    return 0 if not fails else 1


def main(argv: list[str]) -> int:
    if "--selftest" in argv:
        return _selftest()
    ap = argparse.ArgumentParser(prog="flagmem", description="进程内存找 flag")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("scan")
    p.add_argument("--pid", default="", help="逗号分隔；缺省自动挑 python/node/java 进程")
    p.add_argument("--pattern", default=DEFAULT_PATTERN)
    p.add_argument("--max-seg", type=int, default=128 * 1024 * 1024)
    p.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    pids = [int(x) for x in a.pid.split(",") if x.strip()] if a.pid else candidate_pids()
    if not pids:
        print("没有候选进程（试 --pid）", file=sys.stderr)
        return 1
    res = scan(pids, a.pattern, a.max_seg)
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    else:
        print(f"[scan] {len(pids)} 个进程: {pids}")
        if not res:
            print("  未命中。下一步：确认是 root（/proc/<pid>/mem 需要权限）；"
                  "换 --pattern；或把 --max-seg 调大")
        for pid, hits in res.items():
            for h in hits:
                print(f"  pid={pid}  {h}")
    return 0 if res else 3


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
