#!/usr/bin/env python3
"""jseval.py —— JS 打包应用的"常量层"还原（Electron / asar / 前端 bundle 通用）

【触发条件（只看观察到的形状）】
  · 客户端逻辑在 .js 里（Electron app.asar、Next/Vite bundle、Hybrid App assets）
  · 密钥/令牌是"运行时拼出来的"：`a + b + c`、`((0x5A^0x3C)*3).toString(16)`、
    `atob("...")`、`String.fromCharCode(...)`、`Uint8Array.from([0x..])`
  · 直接 grep 拿不到明文密钥，但表达式全在文件里

【核心判据】
  「源码里有表达式」≠「运行时的值」。把常量表达式**真跑一遍**比手算可靠：
  位运算优先级 / `>>>` 与 `>>` / `toString(16)` 的小写输出 / 字符串拼接顺序，
  手算四个坑里必踩一个。本工具用 node 逐条求值，把结果作为**候选素材**输出，
  交给上层（keyforge.py）做组合搜索；不做任何"猜算法"。

用法:
  jseval.py expr '((0x5A^0x3C)*3).toString(16)'          # 单条求值
  jseval.py sweep main.js [--limit 400] [--json]          # 全文件常量表达式/常量串
  jseval.py func main.js --name deriveKey [--args '1,2']  # 调一个零依赖函数
  jseval.py literal main.js                               # atob/fromCharCode/hex 数组
  jseval.py nodes main.js                                 # 列出函数名（找入口用）
  jseval.py --selftest
退出码: 0 成功 / 3 目标不存在或表达式全部失败 / 1 输入/环境错误（无 node 时 SKIP rc=0）
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

NODE = shutil.which("node")


def have_node() -> bool:
    return NODE is not None


# ---------------------------------------------------------------- node bridge
def run_node(script: str, timeout: int = 25) -> tuple[int, str, str]:
    if not have_node():
        return 127, "", "node 不在 PATH"
    try:
        p = subprocess.run([NODE, "-e", script], capture_output=True,
                           text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as e:  # noqa: BLE001
        return 1, "", str(e)


def js_str(s: str) -> str:
    return json.dumps(s)


# ---------------------------------------------------------------- 表达式求值
def eval_exprs(exprs: list[str], radix: int = 0) -> list[dict]:
    """批量求值：一次 node 调用，避免 N 次进程启动。"""
    payload = json.dumps(exprs)
    suffix = f".toString({radix})" if radix else ""
    script = f"""
const exprs = {payload};
const out = [];
for (const e of exprs) {{
  try {{
    // eslint-disable-next-line no-new-func
    const v = Function('"use strict";return (' + e + ')')();
    let s;
    if (v === undefined) s = undefined;
    else if (typeof v === 'string') s = v;
    else if (v instanceof Uint8Array || Array.isArray(v)) s = Array.from(v).join(',');
    else if (typeof v === 'number') s = v{suffix};
    else s = String(v);
    out.push({{e: e, ok: true, v: s}});
  }} catch (err) {{
    out.push({{e: e, ok: false, err: String(err && err.message || err)}});
  }}
}}
process.stdout.write(JSON.stringify(out));
"""
    rc, out, err = run_node(script)
    if rc != 0:
        return [{"e": e, "ok": False, "err": (err or "node failed")[:160]} for e in exprs]
    try:
        data = json.loads(out)
    except Exception:  # noqa: BLE001
        return [{"e": e, "ok": False, "err": "bad json from node"} for e in exprs]
    keep = []
    for item in data:
        if item.get("ok") and item.get("v") is not None:
            keep.append(item)
    return keep


# ---------------------------------------------------------------- 扫描器
def _balanced_before(src: str, end: int, maxlen: int = 160) -> str:
    """从 end 向前截一段"括号平衡"的表达式（end 指向表达式结束位置后）。"""
    depth = 0
    i = end - 1
    start = end
    while i >= 0 and end - i <= maxlen:
        ch = src[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth == 0:
                start = i
                break
            depth -= 1
        elif depth == 0 and ch in ";,\n=:" and i < end - 1:
            start = i + 1
            break
        i -= 1
    return src[start:end].strip()


TOSTR_RE = re.compile(r"\.toString\s*\(\s*(\d+)\s*\)")


def find_tostring_exprs(src: str, limit: int = 400) -> list[str]:
    exprs, seen = [], set()
    for m in TOSTR_RE.finditer(src):
        expr = _balanced_before(src, m.start())
        if not expr or expr in seen:
            continue
        if len(expr) < 2 or len(expr) > 140:
            continue
        # 只留"常量表达式"：允许字面量/运算符/括号，禁止标识符调用（除 parseInt 等纯函数）
        naked = re.sub(r"0[xX][0-9a-fA-F]+", "0", expr)
        naked = re.sub(r"parseInt|Number|String", "", naked)
        if re.search(r"[A-Za-z_$]", naked):
            continue
        seen.add(expr)
        exprs.append(expr)
        if len(exprs) >= limit:
            break
    return exprs


def find_string_concat(src: str, limit: int = 200) -> list[str]:
    """形如 'a' + 'b' 的常量拼接（Electron 里密钥常用）。"""
    out, seen = [], set()
    for m in re.finditer(r"(?:(?:'[^'\\\\\n]{1,60}'|\"[^\"\\\\\n]{1,60}\")\s*\+\s*){1,6}"
                         r"(?:'[^'\\\\\n]{1,60}'|\"[^\"\\\\\n]{1,60}\")", src):
        e = m.group(0)
        if e in seen:
            continue
        seen.add(e)
        out.append(e)
        if len(out) >= limit:
            break
    return out


def find_literals(src: str) -> dict:
    """atob / String.fromCharCode / hex 数组 / base64 串，直接在 python 侧解码。"""
    import base64

    res = {"atob": [], "fromcharcode": [], "hexarrays": [], "b64": []}
    for m in re.finditer(r"atob\s*\(\s*(['\"])([A-Za-z0-9+/=_-]{8,})\1\s*\)", src):
        try:
            res["atob"].append(base64.b64decode(m.group(2) + "=" * (-len(m.group(2)) % 4),
                                                validate=False).decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001
            pass
    for m in re.finditer(r"String\.fromCharCode\s*\(([0-9xXa-fA-F,\s]{3,400})\)", src):
        nums = [int(x, 0) for x in re.findall(r"0x[0-9a-fA-F]+|\d+", m.group(1))]
        if nums and len(nums) <= 200:
            res["fromcharcode"].append("".join(chr(n & 0xFFFF) for n in nums))
    for m in re.finditer(r"\[\s*((?:0x[0-9a-fA-F]{1,2}\s*,\s*){3,}0x[0-9a-fA-F]{1,2})\s*\]", src):
        nums = [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]{1,2}", m.group(1))]
        res["hexarrays"].append(bytes(nums).hex())
    for m in re.finditer(r"(['\"])([A-Za-z0-9+/]{20,}={0,2})\1", src):
        s = m.group(2)
        try:
            dec = base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
        except Exception:  # noqa: BLE001
            continue
        if len(dec) >= 8:
            res["b64"].append(dec.hex())
    return res


# ---------------------------------------------------------------- 函数调用
FUNC_DECL = re.compile(r"(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{")


def list_functions(src: str) -> list[str]:
    names = set(FUNC_DECL.findall(src))
    names |= set(re.findall(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?"
                            r"(?:function\s*\([^)]*\)|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)", src))
    names |= set(re.findall(r"(?:^|\n)\s*([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{", src))
    return sorted(names)


def run_function(path: str, name: str, args: str = "") -> tuple[bool, str]:
    """把整个文件放进 vm 沙箱跑，再调目标函数。允许 require 返回空对象。"""
    arglist = ", ".join(x.strip() for x in args.split(",") if x.strip())
    script = r"""
const fs = require('fs'), vm = require('vm');
const file = %(file)s, name = %(name)s, args = [%(args)s];
let src = fs.readFileSync(file, 'utf8');
const sandbox = {
  require: function(){ return {}; }, module: {exports:{}}, exports: {},
  console: {log: function(){}, error: function(){}, warn: function(){}},
  Buffer: Buffer, process: {env:{}, argv:[], cwd:function(){return '/';}, platform:'linux',
                            version:'v20.0.0', versions:{}},
  __dirname: '/', __filename: file, setTimeout, setInterval, clearTimeout, clearInterval,
  TextEncoder, TextDecoder, atob, btoa, crypto: require('crypto'),
};
sandbox.global = sandbox; sandbox.globalThis = sandbox; sandbox.window = sandbox;
sandbox.self = sandbox; sandbox.document = {};
try {
  vm.createContext(sandbox);
  vm.runInContext(src, sandbox, {timeout: 4000, filename: file});
} catch (e) {
  // 模块文件常带顶层副作用，忽略执行错误，只要函数已定义
}
let fn = sandbox[name];
if (typeof fn !== 'function') {
  process.stdout.write(JSON.stringify({ok:false, err:'function '+name+' not found'}));
  process.exit(0);
}
try {
  let v = fn.apply(sandbox, args);
  if (v && typeof v.then === 'function') {
    // 不支持异步：只报告
    process.stdout.write(JSON.stringify({ok:false, err:'async function'}));
    process.exit(0);
  }
  let s;
  if (Buffer.isBuffer(v)) s = 'buffer:' + v.toString('hex');
  else if (v instanceof Uint8Array || Array.isArray(v)) s = 'bytes:' + Buffer.from(v).toString('hex');
  else if (typeof v === 'object') s = 'json:' + JSON.stringify(v);
  else s = String(v);
  process.stdout.write(JSON.stringify({ok:true, v:s}));
} catch (e) {
  process.stdout.write(JSON.stringify({ok:false, err:String(e && e.message || e)}));
}
""" % {"file": js_str(os.path.abspath(path)), "name": js_str(name), "args": arglist}
    rc, out, err = run_node(script)
    if rc != 0:
        return False, (err or "node failed").strip()[:300]
    try:
        d = json.loads(out.strip() or "{}")
    except Exception:  # noqa: BLE001
        return False, "bad json"
    if d.get("ok"):
        return True, str(d.get("v"))
    return False, str(d.get("err"))


# ---------------------------------------------------------------- CLI
def cmd_expr(a) -> int:
    if not have_node():
        print("SKIP（无 node）")
        return 0
    got = eval_exprs([a.expr], radix=a.radix)
    if not got:
        print(f"[miss] 求值失败: {a.expr}")
        return 3
    print(got[0]["v"])
    return 0


def cmd_sweep(a) -> int:
    if not have_node():
        print("SKIP（无 node）")
        return 0
    src = open(a.file, encoding="utf-8", errors="replace").read()
    exprs = find_tostring_exprs(src, a.limit)
    consts = eval_exprs(exprs)
    concat = find_string_concat(src)
    concat_vals = eval_exprs(concat) if concat else []
    lits = find_literals(src)
    if a.json:
        print(json.dumps({"constants": consts, "concats": concat_vals, "literals": lits},
                         ensure_ascii=False, indent=1))
        return 0 if (consts or concat_vals or any(lits.values())) else 3
    print(f"[stats] 表达式 {len(exprs)} 条 → 命中 {len(consts)}；常量拼接 {len(concat_vals)}；"
          f"atob {len(lits['atob'])} / fromCharCode {len(lits['fromcharcode'])} / "
          f"hex 数组 {len(lits['hexarrays'])} / b64 {len(lits['b64'])}")
    for c in consts:
        print(f"  [const] {c['v']!r:<40} <= {c['e'][:90]}")
    for c in concat_vals:
        print(f"  [concat] {c['v']!r:<40} <= {c['e'][:90]}")
    for k in ("atob", "fromcharcode", "b64"):
        for v in lits[k][:10]:
            print(f"  [{k}] {v!r}"[:200])
    for v in lits["hexarrays"][:10]:
        print(f"  [hexarray] {v}"[:200])
    return 0 if (consts or concat_vals or any(lits.values())) else 3


def cmd_func(a) -> int:
    if not have_node():
        print("SKIP（无 node）")
        return 0
    ok, v = run_function(a.file, a.name, a.args)
    print(("[hit] " if ok else "[miss] ") + v)
    return 0 if ok else 3


def cmd_literal(a) -> int:
    src = open(a.file, encoding="utf-8", errors="replace").read()
    lits = find_literals(src)
    print(json.dumps(lits, ensure_ascii=False, indent=1))
    return 0 if any(lits.values()) else 3


def cmd_nodes(a) -> int:
    src = open(a.file, encoding="utf-8", errors="replace").read()
    names = list_functions(src)
    for n in names:
        print(n)
    return 0 if names else 3


# ---------------------------------------------------------------- 自测
SELFTEST_JS = r"""
const _pad = 'x';
function rot13ish(s) { return s; }
function deriveKey() {
  const p1 = 'FancSybj';
  const p2 = ((0x5A ^ 0x3C) * 3).toString(16);
  const p3 = (((0xDEAD ^ 0xBEEF) >>> 4)).toString(16);
  return p1 + p2 + p3;
}
const enc = [0x11, 0x22, 0x33, 0x44];
const hidden = atob('VEVTVC9oaWRkZW4=');
const cc = String.fromCharCode(65, 66, 67);
const s = 'ab' + 'cd' + 'ef';
"""


def selftest() -> int:
    fails = 0

    def chk(name, cond, extra=""):
        nonlocal fails
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        if not cond:
            fails += 1

    if not have_node():
        print("SKIP（缺 node）")
        return 0
    chk("node 可用", True, NODE)

    got = eval_exprs(["((0x5A^0x3C)*3)", "(((0xDEAD^0xBEEF)>>>4))"], radix=16)
    vals = {g["e"]: g["v"] for g in got}
    chk("常量表达式按 hex 求值", vals.get("((0x5A^0x3C)*3)") == "132"
        and vals.get("(((0xDEAD^0xBEEF)>>>4))") == "604", str(vals))

    with tempfile.TemporaryDirectory() as td:
        f = os.path.join(td, "main.js")
        open(f, "w").write(SELFTEST_JS)
        src = open(f).read()
        exprs = find_tostring_exprs(src)
        chk("sweep 找到 2 条 toString 常量", len(exprs) == 2, str(exprs))
        concat = find_string_concat(src)
        cv = eval_exprs(concat)
        chk("sweep 还原常量拼接", any(x["v"] == "abcdef" for x in cv), str(cv))

        ok, v = run_function(f, "deriveKey")
        chk("func 调用得到派生密钥", ok and v == "FancSybj132604", v)

        lits = find_literals(src)
        chk("literal 解码 atob", "TEST/hidden" in lits["atob"], str(lits["atob"]))
        chk("literal 解码 fromCharCode", "ABC" in lits["fromcharcode"], str(lits["fromcharcode"]))
        chk("literal 解出 hex 数组", "11223344" in lits["hexarrays"], str(lits["hexarrays"]))

        names = list_functions(src)
        chk("nodes 列出函数", "deriveKey" in names, str(names))

    print(f"\n{'全部通过' if not fails else f'失败 {fails} 个'}")
    return 0 if not fails else 1


def _cli() -> int:
    if "--selftest" in sys.argv:
        return selftest()
    ap = argparse.ArgumentParser(description="JS 常量层还原（node 求值，不做算法猜测）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("expr", help="求值单条 JS 表达式")
    p.add_argument("expr")
    p.add_argument("--radix", type=int, default=0)
    p.set_defaults(fn=cmd_expr)

    p = sub.add_parser("sweep", help="扫描文件里的常量表达式与拼接")
    p.add_argument("file")
    p.add_argument("--limit", type=int, default=400)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_sweep)

    p = sub.add_parser("func", help="在沙箱里调用一个函数")
    p.add_argument("file")
    p.add_argument("--name", required=True)
    p.add_argument("--args", default="")
    p.set_defaults(fn=cmd_func)

    p = sub.add_parser("literal", help="解码 atob/fromCharCode/hex 数组")
    p.add_argument("file")
    p.set_defaults(fn=cmd_literal)

    p = sub.add_parser("nodes", help="列出函数名")
    p.add_argument("file")
    p.set_defaults(fn=cmd_nodes)

    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(_cli())
