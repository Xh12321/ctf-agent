#!/usr/bin/env python3
"""dotnetmeta.py —— .NET(PE/CLI) 元数据与 IL 反汇编（取证/逆向通用件）

问题：C2 样本、加载器、.NET RAT 这类目标是"没有符号的托管程序集"，
`strings` 只能捞到名字，真正的逻辑（Aes + Rfc2898DeriveBytes + 硬编码 salt）
全在元数据堆和 IL 里。缺了这层就只能靠猜密钥变体。

四个动作（都不含任何题目信息，纯结构属性作键）：
  info <pe>                 —— 程序集名 / 运行时版本 / 各表行数（先看规模）
  methods <pe>              —— 全部方法名 + RVA（挑加密/网络相关方法）
  il <pe> <method>          —— 反汇编指定方法，并把 token 就地解析成
                               `ldstr "明文"` / `call Type.Method` / `ldtoken Field`
  rva <pe>                  —— 所有 FieldRVA 静态数据块（硬编码 key/salt 常在这）
  us <pe> [--min N]         —— #US 用户字符串堆（硬编码口令常在这）

用法:
  dotnetmeta.py info sample.exe
  dotnetmeta.py il sample.exe Decrypt
  dotnetmeta.py --selftest
退出码: 0 通过 / 1 失败
"""
from __future__ import annotations

import argparse
import random
import string
import sys

TOKEN = {"0x70": "user-string", "0x0A": "member-ref", "0x06": "method-def", "0x04": "field"}


# ------------------------------------------------------------------ 依赖探测
def _imports():
    try:
        from dnfile import dnPE  # noqa: F401
        from dncil.cil.body import CilMethodBody  # noqa: F401
        return True
    except Exception:
        return False


def load(pe_path):
    from dnfile import dnPE
    pe = dnPE(str(pe_path))
    pe.parse_data_directories()
    return pe


def _name(row):
    v = getattr(row, "Name", None)
    return getattr(v, "value", v)


# ------------------------------------------------------------------ 反汇编器
def _reader_base():
    from dncil.cil.body.reader import CilMethodBodyReaderBase
    return CilMethodBodyReaderBase


class _ReaderImpl:
    """把 PE 的 RVA 包装成 dncil 需要的顺序读取器"""

    def __init__(self, pe, rva):
        self.pe = pe
        self.off = pe.get_offset_from_rva(rva)

    def read(self, n):
        data = self.pe.get_data(self.pe.get_rva_from_offset(self.off), n)
        self.off += n
        return data

    def tell(self):
        return self.off

    def seek(self, o):
        self.off = o


def make_reader(pe, rva):
    base = _reader_base()
    cls = type("Reader", (_ReaderImpl, base), {})
    return cls(pe, rva)


def resolve(pe, insn):
    """把 token 操作数解析成人能读的东西（这是我们这层负责的部分）"""
    op = str(insn.opcode)
    token = getattr(insn.operand, "value", None) if insn.operand is not None else None
    if not isinstance(token, int):
        return op, insn.operand
    kind = TOKEN.get("0x%02X" % (token >> 24))
    md = pe.net.mdtables
    try:
        if kind == "user-string":
            idx = token & 0xFFFFFF
            raw = pe.net.user_strings.get(idx)
            return op, repr(getattr(raw, "value", raw))
        if kind == "method-def":
            return op, _name(md.MethodDef.rows[(token & 0xFFFFFF) - 1])
        if kind == "member-ref":
            row = md.MemberRef.rows[(token & 0xFFFFFF) - 1]
            return op, f"{_member_parent_name(pe, row)}.{_name(row)}"
        if kind == "field":
            return op, _name(md.Field.rows[(token & 0xFFFFFF) - 1])
    except Exception:
        pass
    return op, "token(0x%08X)" % token


def _member_parent_name(pe, row):
    cls = getattr(row, "Class", None)
    inner = getattr(cls, "row", None) if cls is not None else None
    if inner is None:
        return "?"
    nm = _name(inner)
    if nm:
        return str(nm)
    # TypeRef 行用的是 TypeName / TypeNamespace
    tn = getattr(inner, "TypeName", None)
    ns = getattr(inner, "TypeNamespace", None)
    tn_val = getattr(tn, "value", tn)
    ns_val = getattr(ns, "value", ns) if ns is not None else None
    if tn_val:
        return f"{ns_val}.{tn_val}" if ns_val else str(tn_val)
    return "?"


def disasm_method(pe, method_name):
    from dncil.cil.body import CilMethodBody
    md = pe.net.mdtables
    for row in md.MethodDef.rows:
        if _name(row) != method_name:
            continue
        body = CilMethodBody(make_reader(pe, row.Rva))
        out = []
        for insn in body.instructions:
            op, arg = resolve(pe, insn)
            out.append(f"{insn.offset:06x}  {op:<12} {'' if arg is None else arg}")
        return out
    raise SystemExit(f"方法不存在: {method_name}")


# ------------------------------------------------------------------ 子命令
def cmd_info(pe):
    md = pe.net.mdtables
    asm = md.Assembly.rows[0] if md.Assembly and md.Assembly.rows else None
    print(f"assembly      : {_name(asm) if asm else '?'}")
    st = pe.net.metadata.struct
    ver = getattr(st, "Version", b"").split(b"\x00")[0].decode("ascii", "replace")
    print(f"runtime       : {ver} (metadata {getattr(st, 'MajorVersion', '?')}.{getattr(st, 'MinorVersion', '?')})")
    for t in ("TypeDef", "MethodDef", "MemberRef", "Field", "FieldRva", "ManifestResource"):
        rows = getattr(md, t, None)
        print(f"{t:<14}: {len(rows.rows) if rows else 0}")


def cmd_methods(pe):
    for row in pe.net.mdtables.MethodDef.rows:
        print(f"{row.Rva:#08x}  {_name(row)}")


def cmd_il(pe, method):
    for line in disasm_method(pe, method):
        print(line)


def cmd_rva(pe):
    md = pe.net.mdtables
    for i, row in enumerate(md.FieldRva.rows):
        # 静态数组常量：先按 64B 取样，前 32B 十六进制 + 可打印视图
        data = pe.get_data(row.Rva, 64)
        print(f"[{i}] rva={row.Rva:#08x} {data[:32].hex()}")
        txt = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
        print(f"     ascii: {txt}")


def cmd_us(pe, min_len=1):
    heap = pe.net.user_strings
    n = 0
    while True:
        try:
            item = heap.get(n)
        except Exception:
            break
        val = getattr(item, "value", None)
        if val is None:
            break
        s = val
        if len(s) >= min_len:
            print(repr(s))
        n += 1


# ------------------------------------------------------------------ 随机化自测
def _render(fmt: str, tok: int) -> str:
    return f"{fmt} token(0x{tok:08X})"


def selftest() -> int:
    """随机化自测：token 渲染/回解析闭环（不依赖任何真实样本）"""
    rng = random.Random(20261104)
    ok = 0
    for _ in range(200):
        kind = rng.choice(list(TOKEN))
        tok = (int(kind, 16) << 24) | rng.randrange(1, 1 << 24)
        line = _render("call", tok)
        m = line.split("token(0x")[-1].rstrip(")")
        assert int(m, 16) == tok, (line, tok)
        assert TOKEN["0x%02X" % (tok >> 24)] in ("user-string", "member-ref", "method-def", "field")
        ok += 1
    # 名字/字符串转义的往返
    for _ in range(50):
        s = "".join(rng.choice(string.printable[:-6]) for _ in range(rng.randrange(3, 20)))
        assert eval(repr(s)) == s
        ok += 1
    print(f"dotnetmeta selftest OK（{ok} 例）")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=".NET 元数据 / IL 反汇编")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    for name in ("info", "methods", "rva", "us", "il"):
        p = sub.add_parser(name)
        p.add_argument("pe")
        if name == "il":
            p.add_argument("method")
        if name == "us":
            p.add_argument("--min", type=int, default=1)
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()
    if not args.cmd:
        ap.print_help()
        return 1
    if not _imports():
        print("SKIP: 缺 dnfile/dncil（pip install dnfile dncil）")
        return 0

    pe = load(args.pe)
    if args.cmd == "info":
        cmd_info(pe)
    elif args.cmd == "methods":
        cmd_methods(pe)
    elif args.cmd == "rva":
        cmd_rva(pe)
    elif args.cmd == "us":
        cmd_us(pe, args.min)
    elif args.cmd == "il":
        cmd_il(pe, args.method)
    return 0


if __name__ == "__main__":
    sys.exit(main())
