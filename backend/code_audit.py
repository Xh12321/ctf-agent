#!/usr/bin/env python3
"""代码结构审计：体量热点、重复定义、无人引用模块、测试占比（只读）。"""
import ast
import os
import re
from collections import Counter, defaultdict

ROOT = "ctfagent"
files = []
for r, dirs, fs in os.walk(ROOT):
    dirs[:] = [d for d in dirs if d not in ("__pycache__", ".pytest_cache", ".ruff_cache")]
    for f in fs:
        if f.endswith(".py"):
            files.append(os.path.join(r, f))

print(f"★ py 文件 {len(files)}")

def loc(p):
    try:
        return sum(1 for _ in open(p, encoding="utf-8", errors="replace"))
    except OSError:
        return 0

# 1) 探测：非测试 vs 测试
tests = [p for p in files if os.path.basename(p).startswith("test_")]
prod = [p for p in files if p not in tests]
print(f"★ 生产 {len(prod)} 个 / {sum(loc(p) for p in prod)} 行；测试 {len(tests)} 个 / {sum(loc(p) for p in tests)} 行")

# 2) 最长函数（AST）
long_funcs = []
for p in prod:
    try:
        tree = ast.parse(open(p, encoding="utf-8", errors="replace").read())
    except SyntaxError:
        continue
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            n = (node.end_lineno or node.lineno) - node.lineno
            long_funcs.append((n, p, node.name, len(node.args.args) + len(node.args.kwonlyargs)))
long_funcs.sort(reverse=True)
print("\n★ 最长函数 top12")
for n, p, name, nargs in long_funcs[:12]:
    print(f"  {n:5d}行 args={nargs:2d} {p}:{name}")

# 3) 同名函数跨文件重复定义
defs = defaultdict(list)
for p in prod:
    try:
        tree = ast.parse(open(p, encoding="utf-8", errors="replace").read())
    except SyntaxError:
        continue
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("__"):
            defs[node.name].append(p)
dup = {k: v for k, v in defs.items() if len(v) > 1}
print(f"\n★ 同名函数定义在多个文件：{len(dup)} 个")
for k, v in sorted(dup.items(), key=lambda kv: -len(kv[1]))[:10]:
    print(f"  {k:36s} x{len(v)}  {', '.join(os.path.basename(x) for x in v[:4])}")

# 4) 引用可达性（模块名是否在别处出现）
alltext = {}
for p in files:
    try:
        alltext[p] = open(p, encoding="utf-8", errors="replace").read()
    except OSError:
        alltext[p] = ""
big = "\n".join(t for p, t in alltext.items() if p not in tests)
dead = []
for p in prod:
    mod = os.path.basename(p)[:-3]
    if mod in ("__init__", "main", "conftest"):
        continue
    if os.path.dirname(p) == ROOT and mod in ("app_version", "upgrade"):
        pass
    pat = re.compile(r"\b(?:import\s+%s\b|from\s+\S+\s+import\s+.*\b%s\b|from\s+\S*%s\s+import)" % (re.escape(mod), re.escape(mod), re.escape(mod)))
    hits = [q for q, t in alltext.items() if q != p and pat.search(t)]
    if not hits:
        dead.append((loc(p), p))
dead.sort(reverse=True)
print(f"\n★ 疑似无人 import 的模块 {len(dead)} 个")
for n, p in dead[:12]:
    print(f"  {n:5d}行 {p}")

# 5) 提示词静态体量
pp = os.path.join(ROOT, "agents", "prompts.py")
op = os.path.join(ROOT, "objective.py")
for p in (pp, op):
    src = alltext.get(p, "")
    strs = [s.value for s in ast.walk(ast.parse(src)) if isinstance(s, ast.Constant) and isinstance(s.value, str)] if src else []
    print(f"\n★ {p}: 文件 {len(src)}B，字符串常量合计 {sum(len(s) for s in strs)}B（{len(strs)} 段）")

# 6) TODO/FIXME/禁用
todo = Counter()
for p, t in alltext.items():
    for m in re.finditer(r"#\s*(TODO|FIXME|HACK|XXX|临时|先这样)", t):
        todo[m.group(1)] += 1
print(f"\n★ 注释标记 {dict(todo)}")

# 7) 仓库垃圾
for junk in ("backend/data/workspaces", "work", "var", "backend/.ruff_cache", "backend/.pytest_cache", "frontend/node_modules"):
    pass
print("\n★ 仓库内非源码体量")
for d in ("frontend/node_modules", "frontend/dist", "tools", "work", "var", ".venv"):
    if os.path.isdir(os.path.join("..", d)):
        tot = sum(os.path.getsize(os.path.join(r, f)) for r, _, fs in os.walk(os.path.join("..", d)) for f in fs)
        print(f"  {d}: {tot/1048576:.0f}M")
