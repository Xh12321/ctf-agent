#!/usr/bin/env python3
"""tailresume —— 把一回合的尾巴翻出来：有没有一发「已上膛没击发」。

## 为什么（T-Vuls 2026-12-08，96 份 self-log）

- **18/96 会话的最后一条就是 `tool_call`**（动作发出、结果没回来）。
- 004：worker 写好 `diagfuzz.py`、13:59:26 发出 fuzz，然后整题静默 8 分 47 秒 ——
  这正是参照解里 004 的制胜一步，却成了这一轮的终点。
- 12 个会话有 >3 分钟静默尾巴，合计 111.5 分钟。

## 用法

  # 单份会话（平台 self-log 格式：{session, steps[]}）
  tailresume --session 6051233.json

  # 整批（只打印「断在动作口 / 长静默」的那些）
  tailresume --dir self-log/ --only-bad

  # 只出可粘进下一轮开头的一行
  tailresume --dir self-log/ --only-bad --lines

  # 自检（不读文件、不联网）
  tailresume --selftest

退出码：0=没有断在动作口 / 4=有（可当闸门用）/ 1=输入错误
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.ctfagent.engine import tail_resume as _tr  # noqa: E402


def _items_of(doc: dict) -> list[dict]:
    """把平台 self-log 的 steps 摊平成 items，并把 step 时间挂到每条上。"""
    out: list[dict] = []
    for step in doc.get("steps") or []:
        if not isinstance(step, dict):
            continue
        at = step.get("captured_at") or ""
        for it in step.get("items") or []:
            if not isinstance(it, dict):
                continue
            row = dict(it)
            row.setdefault("at", at)
            out.append(row)
    return out


def _load(path: Path) -> dict:
    raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(raw, dict):
        raise ValueError("not a session object")
    return raw


def _report(path: Path, min_silence: float) -> dict | None:
    doc = _load(path)
    sess = doc.get("session") or {}
    sid = sess.get("id")
    items = _items_of(doc)
    if not items:
        return None
    v = _tr.verdict(items, sess.get("last_active_at"), min_silence=min_silence)
    if not v.get("reason"):
        return None
    title = re.sub(r"\s+", " ", str(sess.get("title") or ""))[:42]
    return {
        "path": str(path),
        "id": sid,
        "title": title,
        "reason": v["reason"],
        "pending": v.get("pending"),
        "silence": v.get("silence") or 0.0,
        "line": _tr.line(v),
    }


def _selftest() -> int:
    call = {"kind": "tool_call", "name": "run_cmd", "args": {"command": "python3 diagfuzz.py"}, "at": "2026-12-08T13:59:26Z"}
    res = {"kind": "tool_result", "name": "run_cmd", "text": "ok", "at": "2026-12-08T13:59:30Z"}
    # 1) 断在动作口
    v = _tr.verdict([call], "2026-12-08T14:08:13Z")
    assert v["reason"] == "pending_call" and v["silence"] == 527.0, v
    assert "原样重放" in _tr.line(v)
    # 2) 正常收尾：有结果、也不静默
    assert _tr.verdict([call, res], "2026-12-08T13:59:35Z")["reason"] == ""
    # 3) 结果回来了但静默很久
    v2 = _tr.verdict([call, res], "2026-12-08T14:09:00Z")
    assert v2["reason"] == "silent_tail" and v2["silence"] >= 180
    assert "静默" in _tr.line(v2)
    # 4) 多出来的调用取最后一发
    v3 = _tr.verdict([call, call, res], None)
    assert v3["reason"] == "pending_call" and v3["pending"]["unanswered"] == 1
    print("tailresume selftest: 4 项通过")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(add_help=True, description="动作口续跑：判「已上膛没击发」")
    ap.add_argument("--session", action="append", default=[], help="会话 json（可多次）")
    ap.add_argument("--dir", default="", help="self-log 目录（读 *.json）")
    ap.add_argument("--min-silence", type=float, default=_tr.DEFAULT_MIN_SILENCE)
    ap.add_argument("--only-bad", action="store_true", help="只打印断在动作口/长静默的")
    ap.add_argument("--lines", action="store_true", help="只输出可粘进下一轮的一行")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        return _selftest()

    paths: list[Path] = [Path(p) for p in args.session]
    if args.dir:
        paths += sorted(Path(args.dir).glob("*.json"))
    if not paths:
        ap.print_help()
        return 1

    rows: list[dict] = []
    for p in paths:
        try:
            row = _report(p, args.min_silence)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"跳过 {p}: {exc}", file=sys.stderr)
            continue
        if row:
            rows.append(row)

    if args.lines:
        for r in rows:
            print(r["line"])
        return 4 if rows else 0
    for r in rows:
        pend = r.get("pending") or {}
        detail = f"{pend.get('name')}" if r["reason"] == "pending_call" else f"silence={int(r['silence'])}s"
        print(f"{r['reason']:<12} {str(r['id']):<9} {detail:<28} {r['title']}")
    print(f"-- {len(rows)}/{len(paths)} 份会话有尾巴问题（min_silence={int(args.min_silence)}s）")
    return 4 if rows else 0


if __name__ == "__main__":
    raise SystemExit(main())
