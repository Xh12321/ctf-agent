#!/usr/bin/env python3
"""kbfind — 本地知识库检索(动手搜 web 之前先查这里)

根因(实战):版本→CVE 反射只走了 web_search,而 repo 的
references/pocs 里躺着已沉淀的同产品案例与现成 PoC 脚本,却没人检索。
「知识在库不检索 = 没有知识」。本工具把「查本地 KB」变成一条机械命令。

用法:
  kbfind.py <关键词1> [关键词2 ...]        # 多词 = 各自命中行都列出
  kbfind.py --any <词1>,<词2>,...          # 任一命中即列出(OR 语义)
检索范围:repo 内 *.md / *.py / *.sh(SKILL、references、pocs、tools 源码)。
输出:命中文件:行号 + 行内容(题目特定内容本库不存,见 SKILL 记忆卫生节)。
退出码:0=有命中,1=无命中(可直接接 `||` 走 web 检索)。
"""
from __future__ import annotations
import argparse
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "dist", "build",
    "target", "coverage", "wordlists", "dirsearch", "JSFinder", "bypass-403",
}
SKIP_FILES = {"pnpm-lock.yaml", "package-lock.json", "poetry.lock"}
MAX_LINE = 240


def iter_files():
    for p in REPO.rglob("*"):
        if not p.is_file():
            continue
        if p.suffix.lstrip(".") not in {"md", "py", "sh"}:
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.name in SKIP_FILES:
            continue
        yield p


def search(terms, mode_any):
    pats = [(t, re.compile(re.escape(t), re.IGNORECASE)) for t in terms]
    hits = []
    for f in iter_files():
        try:
            lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        rel = str(f.relative_to(REPO))
        for i, line in enumerate(lines, 1):
            matched = [t for t, p in pats if p.search(line)]
            if matched and (mode_any or len(matched) == len(pats)):
                text = line.strip()
                if len(text) > MAX_LINE:
                    text = text[:MAX_LINE] + "…"
                hits.append((rel, i, ",".join(matched), text))
    return hits



def selftest():
    import os
    """在临时目录造 KB：验证命中、AND 语义（多词须同一行）、以及 --any 的 OR 语义。"""
    global REPO
    import tempfile
    d = tempfile.mkdtemp()
    open(os.path.join(d, 'a.md'), 'w').write('CVE-2021-1234 现成 poc\n无关行\n')
    open(os.path.join(d, 'b.sh'), 'w').write('echo hello\n')
    old, REPO = REPO, Path(d)
    try:
        h1 = search(['CVE-2021-1234'], False)
        h2 = search(['CVE-2021-1234', 'absent-term'], False)
        h3 = search(['CVE-2021-1234', 'absent-term'], True)
        h4 = search(['echo hello'], False)
    finally:
        REPO = old
    ok = len(h1) == 1 and len(h2) == 0 and len(h3) == 1 and len(h4) == 1
    print(f'[{"PASS" if len(h1) == 1 else "FAIL"}] 单词命中 1 行')
    print(f'[{"PASS" if len(h2) == 0 else "FAIL"}] 多词 AND 语义（缺词则不报）')
    print(f'[{"PASS" if len(h3) == 1 else "FAIL"}] --any OR 语义')
    print(f'[{"PASS" if len(h4) == 1 else "FAIL"}] 后缀过滤（.sh 纳入检索）')
    print('kbfind selftest', 'PASS' if ok else 'FAIL')
    return 0 if ok else 1


def main():
    if '--selftest' in sys.argv[1:]:
        return selftest()
    ap = argparse.ArgumentParser(description="repo 本地知识库检索(web 搜索前先跑这个)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("terms", nargs="*", help="关键词(默认 AND:全部命中才列)")
    g.add_argument("--any", dest="anyterms", help="逗号分隔,任一命中即列(OR)")
    args = ap.parse_args()

    if args.anyterms:
        terms = [t.strip() for t in args.anyterms.split(",") if t.strip()]
        mode_any = True
    else:
        terms = args.terms
        mode_any = False
    if not terms:
        ap.error("需要至少一个关键词,或用 --any 词1,词2")

    hits = search(terms, mode_any)
    if not hits:
        print(f"[kbfind] 无命中({'+'.join(terms)})→ 走 web_search,命中后记得沉淀回 repo")
        sys.exit(1)

    cur = None
    for rel, i, matched, text in hits:
        if rel != cur:
            print(f"\n== {rel} ==")
            cur = rel
        print(f"  L{i} [{matched}] {text}")
    print(f"\n[kbfind] {len(hits)} 命中 / {len(set(h[0] for h in hits))} 文件。命中即读全文,别只看行。")
    sys.exit(0)


if __name__ == "__main__":
    main()
