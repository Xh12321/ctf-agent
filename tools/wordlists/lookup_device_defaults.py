#!/usr/bin/env python3
"""产品默认口令查询（评测环境提示词接口）。

用法：
  python3 lookup_device_defaults.py <产品名>     # 完整产品名精确匹配 → 打口令
  python3 lookup_device_defaults.py --products  # 列出全部产品名
  python3 lookup_device_defaults.py <关键字>     # 关键字命中多个产品时只列产品名，不含口令

语义（与评测提示词一致）：
- 标准输出里不以 # 开头的行是口令，最多 20 条，写入工作区 product_defaults.txt 再用；
- `# users=` 是该产品默认用户；
- 数据源是本目录 default_passwords.csv（SecLists/CIRT 系，Vendor+Comments=影响产品）。
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

MAX_PASSWORDS = 20


def _norm(s: str) -> str:
    return " ".join((s or "").split()).strip().lower()


def _load() -> list[dict]:
    path = Path(__file__).resolve().parent / "default_passwords.csv"
    with open(path, encoding="utf-8", errors="replace", newline="") as fh:
        return [
            {
                "vendor": (r.get("Vendor") or "").strip(),
                "user": (r.get("Username") or "").strip(),
                "pwd": (r.get("Password") or "").strip(),
                "comment": (r.get("Comments") or "").strip(),
            }
            for r in csv.DictReader(fh)
        ]


def _product_name(r: dict) -> str:
    base = r["vendor"]
    if r["comment"]:
        base = f"{base} / {r['comment']}"
    return base


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if a.strip()]
    rows = _load()
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if args[0] == "--products":
        keyword = _norm(args[1]) if len(args) > 1 else ""
        names = []
        for r in rows:
            n = _product_name(r)
            if not keyword or keyword in _norm(n):
                if n not in names:
                    names.append(n)
        for n in names[:200]:
            print(n)
        print(f"# 共 {len(names)} 个产品名")
        return 0

    query = _norm(" ".join(args))
    # 1) 完整产品名精确匹配（vendor 或 vendor / comment 全串）
    exact = [
        r for r in rows
        if _norm(r["vendor"]) == query or _norm(_product_name(r)) == query
    ]
    if not exact:
        # 2) 关键字子串
        exact = [r for r in rows if query in _norm(_product_name(r))]
        products = []
        for r in exact:
            n = _product_name(r)
            if n not in products:
                products.append(n)
        if len(products) > 1:
            for n in products[:30]:
                print(n)
            print(f"# 关键字命中 {len(products)} 个产品，以上只列产品名；用完整产品名再查一次")
            return 0
    if not exact:
        print(f"# 没有匹配产品：{query}")
        return 1

    pwds, users = [], []
    for r in exact:
        p = r["pwd"]
        if p and p not in pwds:
            pwds.append(p)
        u = r["user"]
        if u and u not in users:
            users.append(u)
    print(f"# 产品：{_product_name(exact[0])}；命中 {len(exact)} 行")
    print("# users=" + ",".join(users) if users else "# users=(无默认用户记录)")
    for p in pwds[:MAX_PASSWORDS]:
        print(p)
    if len(pwds) > MAX_PASSWORDS:
        print(f"# 口令超过 {MAX_PASSWORDS} 条，只给前 {MAX_PASSWORDS} 条")
    if not pwds:
        print("# 该产品无默认口令记录")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
