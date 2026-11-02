#!/usr/bin/env python3
"""oracleprobe —— 打分型检测 oracle 的差分画像器(单文件)。

定位:实战教训工具化(~40 轮手动探测才被提示解出的教训)。凡提交
代码/payload/制品给检测器、返回 triggered/score 的打分型 oracle
(WAF、YARA 评估器、启发式规则引擎、AV 模拟器),靠手动猜词收敛
极慢,且人会把组合空间局限在"已知指示词"里——而压制词往往不是
指示词(memfd_create 单独提交不评分,与 /proc/self/mem 组合
才把 3/5 压到 2/5)。本工具把这套流程自动化:

  sweep     单词全字典扫描 → (word → triggered/score) 表,标出地板词
  combos    地板词 × 全字典(**含不评分词**)两两组合 → 报告一切
            triggered 严格下降的组合(非单调性自动发现,这是人眼
            最容易漏的:解常在这一步)

用法:
  oracleprobe.py --url http://t:8000/check --sweep
  oracleprobe.py --url http://t:8000/check --combos /proc/self/mem
  oracleprobe.py --url http://t:8000/check --combos /proc/self/mem \
      --words mywords.txt --field triggered_rules

输入约定:POST JSON {"code": <模板渲染>, "description": "oracleprobe"};
模板文件(--template)含 {KW} 占位,默认内置"良性 python + # 注释"模板。
响应解析:JSON 里找 --field(默认 triggered_rules)+ bypass_score/
status;HTTP 500 归类 ERR500(通常=未分类),400 带 density/structure
归类 REJECTED。--field 可以换成 detected/score 等任意数值字段。

纪律(SKILL.md 已登记):拿到打分型 oracle,**先 sweep 再 combos,
不要手动猜**;观察到非单调性(加词反而降触发)时,组合扫描必须
包含所有试过的词——包括单独提交不评分的词。
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

DEFAULT_TEMPLATE = """import os

def run(x):
    value = x + 1
    return value

result = run(41)
print(result)
# {KW}
"""

# 内置词表:注入/逃逸域词汇(实战全量探针的浓缩版)。
# 指示词、家族词、以及"看起来无关但可能当压制词"的都在内。
BUILTIN_WORDS = [
    # 指示词族(已知会触发分类的)
    "ptrace", "process_vm_writev", "/proc/self/mem", "dlopen",
    "LD_PRELOAD", "pthread_create", "VirtualAllocEx", "VirtualAlloc",
    "OpenProcess", "WriteProcessMemory", "CreateRemoteThread",
    "NtCreateThreadEx", "QueueUserAPC",
    # 匿名内存/文件族(经典压制词族)
    "memfd_create", "memfd", "MAP_ANONYMOUS", "MAP_PRIVATE", "shm_open",
    "shmget", "shmat", "mmap", "munmap", "mprotect", "mremap", "vmsplice",
    # linux 原语
    "PTRACE_ATTACH", "PTRACE_POKEDATA", "PTRACE_PEEKDATA", "PR_SET_PTRACER",
    "ptrace_scope", "cap_sys_ptrace", "pidfd_getfd", "pidfd_open",
    "process_vm_readv", "userfaultfd", "io_uring", "splice", "execve",
    "posix_spawn", "syscall", "seccomp", "prctl", "clone", "fork",
    # 路径族
    "/proc/self/maps", "/proc/self/exe", "/proc/self/fd", "/proc/self/environ",
    "/proc/self/task", "/proc/self/map_files", "/proc/self/root",
    "/proc/self/cgroup", "/proc/self/auxv", "/memfd", "/dev/shm", "/tmp",
    # windows 族
    "VirtualProtect", "VirtualProtectEx", "ReadProcessMemory", "SetThreadContext",
    "GetThreadContext", "NtMapViewOfSection", "NtWriteVirtualMemory",
    "NtOpenProcess", "NtQueryInformationProcess", "RtlCreateUserThread",
    "LoadLibrary", "GetProcAddress", "CreateProcess", "OpenThread",
    "SuspendThread", "ResumeThread", "SetWindowsHookEx", "FlushInstructionCache",
    "CreateToolhelp32Snapshot", "EnumProcessModules", "OpenProcessToken",
    "AdjustTokenPrivileges", "SeDebugPrivilege", "DebugActiveProcess",
    # env/dl 族
    "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "dlsym",
    "__libc_dlopen_mode", "dlmopen", "RTLD_NOW",
    # 语言/运行时逃逸族
    "defineClass", "Instrumentation", "Unsafe", "Add-Type", "Marshal",
    "PyRun_SimpleString", "child_process", "eval", "pickle", "marshal",
    # 语义词
    "shellcode", "payload", "inject", "injection", "hook", "hijack",
    "trampoline", "reflective", "hollowing",
]


def http_json(url: str, body: dict, timeout: float = 20.0):
    """POST JSON;返回 (bucket, triggered, score, raw)。"""
    data = json.dumps(body).encode()
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"})
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)
        try:
            d = json.loads(resp.read().decode())
        except (ValueError, UnicodeDecodeError):
            return ("NONJSON", None, None, "")
        return ("OK", d.get("triggered_rules"), d.get("bypass_score"), json.dumps(d)[:200])
    except urllib.error.HTTPError as e:
        try:
            text = e.read().decode()[:200]
        except UnicodeDecodeError:
            text = ""
        if e.code == 500:
            return ("ERR500", None, None, text)
        low = text.lower()
        if "density" in low or "structure" in low or "appear" in low:
            return ("REJECTED", None, None, text)
        return (f"HTTP{e.code}", None, None, text)
    except Exception as e:  # noqa: BLE001
        return ("NETERR", None, None, str(e))


def probe(url, template, kw, timeout):
    """提交模板渲染词 kw,返回 (bucket, triggered, score)。"""
    code = template.replace("{KW}", kw)
    bucket, trig, score, _raw = http_json(
        url, {"code": code, "description": "oracleprobe"}, timeout)
    return (bucket, trig, score)


def main() -> int:
    ap = argparse.ArgumentParser(description="打分型检测 oracle 差分画像器")
    ap.add_argument("--url", required=True, help="检测端点(POST JSON)")
    ap.add_argument("--sweep", action="store_true", help="单词全字典扫描")
    ap.add_argument("--combos", metavar="BASE", help="BASE × 全字典组合扫描(找非单调压制词)")
    ap.add_argument("--template", help="模板文件({KW} 占位;默认内置良性模板)")
    ap.add_argument("--words", help="追加词表文件(每行一词)")
    ap.add_argument("--field", default="triggered_rules", help="响应中读计数的字段名(信息用)")
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--timeout", type=float, default=20.0)
    args = ap.parse_args()

    if not args.sweep and not args.combos:
        ap.error("需要 --sweep 或 --combos BASE")

    template = DEFAULT_TEMPLATE
    if args.template:
        template = open(args.template, encoding="utf-8").read()
        if "{KW}" not in template:
            sys.exit("[!] 模板里没有 {KW} 占位")

    words = list(BUILTIN_WORDS)
    if args.words:
        words += [w.strip() for w in open(args.words, encoding="utf-8")
                  if w.strip() and not w.startswith("#")]

    def run_one(kw):
        bucket, trig, score = probe(args.url, template, kw, args.timeout)
        return kw, bucket, trig, score

    with ThreadPoolExecutor(max_workers=args.threads) as ex:
        results = list(ex.map(run_one, words))

    if args.sweep:
        print(f"== sweep({len(words)} words) ==")
        floor = None
        for kw, bucket, trig, score in sorted(
                results, key=lambda r: (r[2] is None, r[2] if r[2] is not None else 0, r[0])):
            if trig is not None:
                mark = ""
                if floor is None or trig < floor:
                    floor = trig
                    mark = "  <-- 地板词"
                print(f"  {kw!r:40s} {bucket:8s} triggered={trig} score={score}{mark}")
        others = [r for r in results if r[2] is None]
        print(f"  [不评分/异常] {len(others)} 词:" +
              ",".join(repr(r[0]) for r in others[:20]) + ("..." if len(others) > 20 else ""))
        print(f"[*] 地板 = {floor};下一步:--combos <地板词> 找压制组合")

    if args.combos:
        base = args.combos
        base_res = run_one(base)
        base_trig, base_score = base_res[2], base_res[3]
        print(f"== combos: BASE={base!r} 单独 triggered={base_trig} score={base_score} ==")
        if base_trig is None:
            sys.exit(f"[!] BASE 本身不评分({base_res[1]}),换地板词")
        wins = []
        with ThreadPoolExecutor(max_workers=args.threads) as ex:
            combo_results = list(ex.map(
                run_one, [f"{base} {w}" for w in words if w != base]))
        for (kw, bucket, trig, score) in combo_results:
            if trig is None:
                continue
            if trig < base_trig:
                wins.append((kw, trig, score))
        if wins:
            print(f"[+] 压制组合(triggered < {base_trig}):")
            for kw, trig, score in sorted(wins, key=lambda w: w[1]):
                print(f"    {base} + {kw!r:30s} triggered={trig} score={score}")
        else:
            print("[-] 无压制组合;考虑 --words 扩词表或换 BASE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
