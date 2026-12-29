#!/usr/bin/env python3
"""portform —— 端口形态闸的命令行入口：把台账文本过一遍，告诉你哪些端口「开了但没判形态」。

## 为什么（T-Vuls 2026-12-08，96 份 self-log）

007 与 009 都扫到 `9000`，都写成「形态符合 php-fpm/FastCGI」，然后都没有下一步；
而满分参照解里 009 的整条链起点就是未授权 php-fpm:9000（`PHP_VALUE: auto_prepend_file=php://input`）。
`open` 是扫描回执，「符合/疑似」是猜测——**都不是结论**。

## 用法

  # 直接读台账 / 交接 / 简报文件（可多个）
  portform --file FINDINGS.md --file handoff.md

  # 从 stdin（比如刚跑完的 nmap 输出）
  nmap -p9000,6379,3306 --open 10.0.0.9 | portform

  # 只要一行（喂简报/收工门）
  portform --file FINDINGS.md --line

退出码：0=没有未判形态的端口 / 4=有（方便当闸门用）/ 1=输入错误
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.ctfagent import portform as _pf  # noqa: E402

_SELFTEST_CASES = (
    ("9000/tcp open  cslistener?", [9000]),
    ("PORT STATE SERVICE\n6379/tcp open redis", [6379]),
    ("80/tcp open http\n443/tcp open https", []),
    ("- **端口**：top-1000 仅 `80` 与 `9000`（形态符合 php-fpm）", [9000]),
    ("3306 端口开放，版本 8.0.35", [3306]),
)


def _selftest() -> int:
    for text, want in _SELFTEST_CASES:
        got = _pf.candidate_ports(text)
        assert got == want, f"{text!r} -> {got} != {want}"
    assert _pf.warning("9000/tcp open cslistener?").startswith("⚠ 端口形态未判：9000")
    assert _pf.warning("9000/tcp open php-fpm\nfastcgi.py baseline 回 canned 200") == ""
    print(f"portform selftest: {len(_SELFTEST_CASES)} 例通过")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(add_help=True, description="端口形态闸：open 之后必须判形态")
    ap.add_argument("--file", action="append", default=[], help="台账/交接/简报文件（可多次）")
    ap.add_argument("--line", action="store_true", help="只输出一行（空=没有问题）")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        return _selftest()

    texts: list[str] = []
    for name in args.file:
        try:
            texts.append(Path(name).read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:
            print(f"读不到 {name}: {exc}", file=sys.stderr)
            return 1
    blob = "\n".join(texts)
    if not blob.strip() and not sys.stdin.isatty():
        blob = sys.stdin.read()

    rows = _pf.unjudged(blob)
    if args.line:
        print(_pf.warning(blob))
        return 4 if rows else 0
    if not rows:
        print("端口形态：没有「开了但没判」的受管端口")
        return 0
    for r in rows:
        print(f"UNJUDGED {r['port']:>5}  {r['family']:<14}  {r['hint']}")
    return 4


if __name__ == "__main__":
    raise SystemExit(main())
