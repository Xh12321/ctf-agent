#!/usr/bin/env python3
"""relayclip —— 中继截断闸：把「体只有 4096」和「目标取不到」分开。

## 为什么（T-Vuls 2026-12-08，005 嵌套 SSRF）

入口预览服务把内层响应包成 `{"body": "...", "status": N}`，字段有 4096 上限。
worker 写下的收尾是：

    样本经入口中继被 **4096 字符截断 + UTF-8 lossy 解码**（U+FFFD×1956，无中央目录），
    二进制不可复原 → 样本内 flag 需文本化通道或等 web:80 重上线立刻取。

截断说的是**这条通道的字段上限**，不是「目标不可达」；而这一题的会话到这里就结束了。

## 用法

  relayclip --file handoff.md            # 打印截断证据 + 是否被判死 + 提醒
  relayclip --file handoff.md --line     # 只要一行（空=没问题）
  cat resp.json | relayclip --line
  relayclip --selftest

退出码：0=没有「截断+判死」的组合 / 4=有（可当收工门）/ 1=输入错误
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.ctfagent import relayclip as _rc  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(add_help=True, description="中继截断 ≠ 取不到")
    ap.add_argument("--file", action="append", default=[], help="台账/交接/响应文件（可多次）")
    ap.add_argument("--line", action="store_true", help="只输出一行")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        print(f"relayclip selftest: rc={_rc._selftest()}（0=通过）")
        return 0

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

    ev = _rc.clip_evidence(blob)
    dead = _rc.claims_dead_end(blob)
    warn = _rc.warning(blob)
    if args.line:
        print(warn)
        return 4 if warn else 0
    print(f"clipped={ev['clipped']} cap={ev['cap']} why={ev['why'] or '-'}")
    print(f"dead_end={dead or '-'}")
    if warn:
        print(warn)
        return 4
    if ev["clipped"]:
        print("（有截断证据但没判死：不用吵，继续找别的通道）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
