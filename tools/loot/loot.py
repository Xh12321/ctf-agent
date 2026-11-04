#!/usr/bin/env python3
"""loot —— 战利品台账(查询/登记/主题候选生成,单文件、零依赖)。

定位:解决"凭据资产不持久"——实战复盘中,前期题目解出的账号密码随
会话记忆压缩丢失,后期同类题只能重推;且逐题分数复算证明人肉累计
必然漂移。本工具把已验证凭据落成 JSON 台账,同评测后续题直接复用。

纪律(与 pentest-kit 数值阶梯一致):
  - 台账候选用于:题面/组件风格的访问码、门闩、单点表单校验;
  - 身份面网络喷洒(hydra 等)仍走 kit 的阶梯,不用 gen 的大表;
  - 任何候选先在目标上验证,失败即弃,不要换皮重试。

用法:
  python3 loot.py list [--kind web|ssh|api|binary|cloud]
  python3 loot.py add --context "<题面指纹>" --kind binary \
      --secret <口令> [--user u] [--note "..."] [--ledger <path>]
  python3 loot.py gen --theme "GATE PASS 07" [--count 64] [--out FILE|-]
      主题词 leet 变形(a→4/@, e→3, i→1, o→0, s→5, t→7) +
      连接符(_/-/无) + 后缀(!, 2024, 07, @123 等),按长度排序去重。
  python3 loot.py users [--out FILE]
      用户名并入常备用户名字典(默认 tools/wordlists/field_users.txt,
      入库可提交):实战用户名属通用词汇;口令/secret 永不入库。
  python3 loot.py export [--kind ...] [--all] [--out FILE|-]
      战利品词汇直接并入常备爆破字典的运行时词汇层:默认追加写
      <repo>/tools/wordlists/harvest.txt(gitignore,单次运行内有效),
      爆破时与 unix_passwords.txt 拼喂(cat 二者 > /tmp/wl),不另设
      专门字典。--out - 改打 stdout(行尾带 # 来源注释,供人看)。
      默认剔除 flag{...}(一次性战利品,非可复用凭据);--all 全量。
      跨运行凭据不落仓库:ledger 与 harvest.txt 均已 .gitignore。

默认台账路径:本脚本同目录 loot_ledger.json。
"""
from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from pathlib import Path

DEFAULT_LEDGER = Path(__file__).resolve().parent / "loot_ledger.json"

KINDS = ("web", "ssh", "api", "binary", "cloud")

_FLAG_RE = re.compile(r"^\s*flag\{[^}]*\}\s*$")

# 与实战口令风格一致的连接符与后缀
_JOINERS = ("_", "-", "")
_SUFFIXES = ("", "!", "2024", "2024!", "07", "10", "123", "@123",
             "!!", "_key", "Key", "KEY")
_LEET = str.maketrans({
    "a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7",
})


def _load(path: Path) -> dict:
    if not path.is_file():
        return {"schema": "1", "entries": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ledger unreadable ({exc}); starting empty", file=sys.stderr)
        return {"schema": "1", "entries": []}
    data.setdefault("entries", [])
    return data


def _save(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")


def _word_variants(w: str) -> set[str]:
    out = {w, w.upper(), w.lower(), w.capitalize()}
    leet = w.lower().translate(_LEET)
    if leet != w.lower():
        out.update({leet, leet.upper()})
    return {v for v in out if v}


HARVEST_DEFAULT = (Path(__file__).resolve().parent.parent
                    / "wordlists" / "harvest.txt")


def _append_unique(path: Path, lines: list[str]) -> int:
    """把新行追加进词汇文件,跳过已存在行;返回实际新增数。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    have: set[str] = set()
    if path.exists():
        have = {l.strip() for l in path.read_text(encoding="utf-8").splitlines() if l.strip()}
    fresh = [l for l in lines if l and l not in have]
    if fresh:
        with path.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(fresh) + "\n")
    return len(fresh)


def cmd_gen(theme: str, count: int, dst: str = "-") -> None:
    words = [w for w in re.split(r"[\s,/]+", theme) if w]
    if not words:
        print("(empty theme)")
        return
    singles: set[str] = set()
    for w in words:
        singles |= _word_variants(w)
    # 多词组合优先(下划线/连字符拼接的 KEY/口令风格)
    multi: set[str] = set()
    if len(words) >= 2:
        pairs = [(a, b) for i, a in enumerate(words) for b in words[i + 1:]]
        for a, b in pairs:
            for j in _JOINERS:
                multi |= _word_variants(a + j + b)
                multi |= _word_variants(b + j + a)
    if len(words) >= 3:
        for j in _JOINERS:
            multi |= _word_variants(j.join(words))
    # 优先级:P1 多词组合(自然词序在前)×后缀 > P2 三词全拼 > P3 单词×后缀
    out: list[str] = []
    seen: set[str] = set()

    def _emit(c: str) -> None:
        if c and c not in seen:
            seen.add(c)
            out.append(c)

    if len(words) >= 2:
        pairs = [(a, b) for i, a in enumerate(words) for b in words[i + 1:]]
        for a, b in pairs:
            for j in _JOINERS:
                for base in (a + j + b, b + j + a):
                    for v in sorted(_word_variants(base)):
                        for suf in _SUFFIXES:
                            _emit(v + suf)
    if len(words) >= 3:
        for j in _JOINERS:
            for v in sorted(_word_variants(j.join(words))):
                for suf in _SUFFIXES:
                    _emit(v + suf)
    for w in words:
        for v in sorted(_word_variants(w)):
            for suf in _SUFFIXES:
                _emit(v + suf)
    picked = out[:count]
    if dst == "-":
        for c in picked:
            print(c)
    else:
        _append_unique(Path(dst), picked)
    print(f"# gen: theme={theme!r} -> {min(len(out), count)} candidates "
          f"(total {len(out)}) -> {dst}", file=sys.stderr)


def cmd_list(kind: str | None, ledger: Path) -> None:
    data = _load(ledger)
    n = 0
    for e in data["entries"]:
        if kind and e.get("kind") != kind:
            continue
        user = e.get("username") or "-"
        sec = e.get("secret") or "-"
        print(f"[{e.get('kind','?'):6s}] {e.get('context','?')} | "
              f"user={user} secret={sec}")
        if e.get("note"):
            print(f"         note: {e['note']}")
        n += 1
    print(f"# {n} entries in {ledger}")


def cmd_add(args: argparse.Namespace, ledger: Path) -> None:
    if not args.secret and not args.user:
        print("need --secret or --user", file=sys.stderr)
        return
    data = _load(ledger)
    entry = {
        "context": args.context,
        "kind": args.kind,
        "username": args.user or "",
        "secret": args.secret or "",
        "note": args.note or "",
        "added": datetime.date.today().isoformat(),
    }
    if args.source:
        entry["source"] = args.source
    data["entries"].append(entry)
    _save(ledger, data)
    print(f"added -> {ledger} ({len(data['entries'])} entries total)")


def cmd_export(kind: str | None, include_all: bool, ledger: Path,
               dst: str = "-") -> None:
    """战利品词汇并入常备爆破字典运行时词汇层。

    默认剔除一次性战利品(flag{...});--all 全量。dst=="-" 打 stdout
    (user:secret 行尾带 # 来源注释,供人看);否则追加写词汇文件
    (干净行,无注释,可直接喂 hydra/循环脚本),已存在的行跳过。
    """
    data = _load(ledger)
    clean: list[str] = []
    pretty: list[str] = []
    for e in data["entries"]:
        if kind and e.get("kind") != kind:
            continue
        secret = (e.get("secret") or "").strip()
        user = (e.get("username") or "").strip()
        if not secret:
            continue
        if not include_all and _FLAG_RE.match(secret):
            continue
        src = f" # {e.get('context', '?')}" if e.get("context") else ""
        clean.append(f"{user}:{secret}" if user else secret)
        pretty.append((f"{user}:{secret}" if user else secret) + src)
    if dst == "-":
        for line in pretty:
            print(line)
        n = len(pretty)
    else:
        n = _append_unique(Path(dst), clean)
    print(f"# export: {n} entries -> {dst} (ledger={ledger})", file=sys.stderr)


FIELD_USERS_DEFAULT = (Path(__file__).resolve().parent.parent
                        / "wordlists" / "field_users.txt")


def cmd_users(ledger: Path, dst: str) -> None:
    """台账用户名并入常备用户名字典(口令永不入库)。"""
    data = _load(ledger)
    names = []
    seen: set[str] = set()
    for e in data["entries"]:
        u = (e.get("username") or "").strip()
        if u and u not in seen:
            seen.add(u)
            names.append(u)
    n = _append_unique(Path(dst), names)
    print(f"# users: {n} new -> {dst} (ledger={ledger})", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="loot", description="战利品台账")
    ap.add_argument("--ledger", default=str(DEFAULT_LEDGER),
                    help="台账 JSON 路径(默认同目录 loot_ledger.json)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_list = sub.add_parser("list", help="列出台账条目")
    p_list.add_argument("--kind", choices=KINDS)
    for sp in (p_list,):
        sp.add_argument("--ledger", default=str(DEFAULT_LEDGER))
    p_add = sub.add_parser("add", help="登记新战利品")
    p_add.add_argument("--ledger", default=str(DEFAULT_LEDGER))
    p_add.add_argument("--context", required=True, help="题面/组件指纹描述")
    p_add.add_argument("--kind", choices=KINDS, default="web")
    p_add.add_argument("--user", default="")
    p_add.add_argument("--secret", default="")
    p_add.add_argument("--note", default="")
    p_add.add_argument("--source", default="")
    p_gen = sub.add_parser("gen", help="主题口令候选生成")
    p_gen.add_argument("--ledger", default=str(DEFAULT_LEDGER))
    p_gen.add_argument("--theme", required=True, help="题面关键词,空格分隔")
    p_gen.add_argument("--count", type=int, default=64)
    p_gen.add_argument("--out", default="-",
                       help="输出文件(默认 stdout;追加写且去重)")
    p_usr = sub.add_parser("users", help="用户名并入常备用户名字典")
    p_usr.add_argument("--ledger", default=str(DEFAULT_LEDGER))
    p_usr.add_argument("--out", default=str(FIELD_USERS_DEFAULT),
                       help="用户名字典(默认 tools/wordlists/field_users.txt)")
    p_exp = sub.add_parser("export", help="战利品词汇并入爆破字典词汇层")
    p_exp.add_argument("--ledger", default=str(DEFAULT_LEDGER))
    p_exp.add_argument("--kind", choices=KINDS)
    p_exp.add_argument("--all", action="store_true",
                       help="含 flag{...} 一次性战利品(默认剔除)")
    p_exp.add_argument("--out", default=str(HARVEST_DEFAULT),
                       help="词汇文件(默认 tools/wordlists/harvest.txt;"
                            " '-' 打 stdout)")

    args = ap.parse_args(argv)
    ledger = Path(getattr(args, "ledger", None) or DEFAULT_LEDGER)
    if args.cmd == "list":
        cmd_list(args.kind, ledger)
    elif args.cmd == "gen":
        cmd_gen(args.theme, args.count, getattr(args, "out", "-"))
    elif args.cmd == "export":
        cmd_export(args.kind, args.all, ledger, getattr(args, "out", "-"))
    elif args.cmd == "users":
        cmd_users(ledger, getattr(args, "out", str(FIELD_USERS_DEFAULT)))
    else:
        cmd_add(args, ledger)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
