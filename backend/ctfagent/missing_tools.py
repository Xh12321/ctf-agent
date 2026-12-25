"""缺件拖累核算：一次 `command not found` 到底伤在哪、烧了多少。

## 立场（别搞错）

缺件**不是** agent 的能力缺陷 —— 库没装、镜像缺包，是环境事实。所以本模块只干两件事：

1. **把缺件从"体感"变成"账"**：哪些题、哪件工具、几次调用白烧了；
2. **把归因写清楚**：碰过缺件的题，失败时先扣环境分，别急着说模型不会。

第 2 条很重要。首跑的复盘里，"某某题失败"和"某某题因为没 `r2` 才失败"混在一起，
读的人会得出"模型不行"的错误结论，下一轮就去改 prompt —— 改错了地方。

## 为什么不扫 "not found"

太脏。大量 404 页面正文就写着 `Not Found`，把它当缺件信号会得到满屏假阳性。
这里只认**高精度**信号：shell 的 `command not found`、python 的 `No module named`、
动态库的 `cannot open shared object file`、`Exec format error`（架构不对，装了也白装）。

## 与 toolchain 体检的关系

`engine/toolchain.py` 回答"**现在**缺什么"（启动时探一遍）；本模块回答"这一轮
**实际被缺件绊了几次**"。两者互补：前者是静态清单，后者是动态账本 —— 只有后者能
告诉你"补哪一件能立刻省回多少调用"。
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Iterable

# 每条信号：(正则, 分组说明)。正则第 1 组尽量给出"那件东西"的名字。
SIGNALS: list[tuple[re.Pattern, str]] = [
    # bash: line 1: nmap: command not found  /  sh: 1: r2: not found
    (re.compile(r"(?:^|[\s:;])([A-Za-z0-9_.+-]+):\s*command not found", re.I), "shell"),
    (re.compile(r"command not found:?\s*([A-Za-z0-9_.+-]+)", re.I), "shell"),
    (re.compile(r"^\s*(?:sh|bash|/bin/sh|/bin/bash):\s*\d*:?\s*([A-Za-z0-9_.+-]+):\s*not found",
                re.I | re.M), "shell"),
    # python 侧
    (re.compile(r"No module named '?([A-Za-z0-9_.]+)'?"), "python"),
    (re.compile(r"ImportError:\s*cannot import name '?([A-Za-z0-9_.]+)'?"), "python"),
    # 装了但跑不起来
    (re.compile(r"error while loading shared libraries:\s*(lib[A-Za-z0-9_.+-]+)\s*:", re.I), "broken"),
    (re.compile(r"([A-Za-z0-9_./+-]+):\s*cannot execute binary file", re.I), "broken"),
    (re.compile(r"Exec format error", re.I), "broken"),
]

MAX_SAMPLES_PER_CHALLENGE = 4
MAX_TOOL_ROWS = 8

# 命令名 ↔ 清单名的别名。不带这张表就无法把"本轮绊到的 r2"和"开跑前缺的 radare2"
# 对上，交叉核对会退化成两张互不相干的表。
ALIASES = {
    "r2": "radare2", "rabin2": "radare2", "radiff2": "radare2", "rastream": "radare2",
    "rizin": "rizin", "pwn": "pwn", "pwntools": "pwn", "pwnlib": "pwn",
    "z3": "z3", "z3-solver": "z3", "Crypto": "crypto", "pycryptodome": "crypto",
    "elftools": "elftools", "pyelftools": "elftools",
    "objdump": "objdump", "readelf": "readelf", "nc": "nc", "ncat": "ncat",
    "sqlmap": "sqlmap", "sage": "sage", "gdb": "gdb", "python": "python3",
}


def _payload_text(payload: Any) -> str:
    """tool_result 的正文可能藏在 body/stdout/stderr/output 里；取不到就扫整段。"""
    if isinstance(payload, str):
        try:
            data = json.loads(payload)
        except (TypeError, ValueError):
            return payload
    elif isinstance(payload, dict):
        data = payload
    else:
        return ""
    if not isinstance(data, dict):
        return str(data)
    parts: list[str] = []
    for key in ("stdout", "stderr", "output", "body", "result", "error", "text"):
        val = data.get(key)
        if isinstance(val, str) and val:
            parts.append(val)
    if not parts:
        return json.dumps(data, ensure_ascii=False)
    return "\n".join(parts)


def _tool_of(payload: Any) -> str:
    if isinstance(payload, str):
        try:
            data = json.loads(payload)
        except (TypeError, ValueError):
            return ""
    else:
        data = payload
    return str(data.get("tool") or data.get("name") or "") if isinstance(data, dict) else ""


def _norm_name(name: str) -> str:
    base = str(name or "").strip().strip("'\"").split("/")[-1]
    # python 包名与 import 名常有出入，统一小写做键；显示时再挑一个好看的
    return base.lower()


def scan(rows: Iterable[tuple]) -> dict:
    """喂 (project_id, ts, type, payload) 行，返回缺件账本（纯函数）。

    只认 `tool_result`：别的类型（thought/text）里也会出现同样的字符串，但那是模型
    在**复述**报错，不是真的又绊了一次 —— 按它们计数会重复记账。
    """
    per_challenge: dict[str, dict] = {}
    by_name: dict[str, dict] = {}
    calls_total = 0
    for project_id, _ts, typ, payload in rows:
        if str(typ) != "tool_result":
            continue
        calls_total += 1
        text = _payload_text(payload)
        if not text:
            continue
        tool = _tool_of(payload)
        hits: list[tuple[str, str, str]] = []       # (kind, name, line)
        for line in text.splitlines():
            for pattern, kind in SIGNALS:
                m = pattern.search(line)
                if not m:
                    continue
                raw = m.group(1) if m.groups() else ""
                name = _norm_name(raw) if raw else "?"
                hits.append((kind, name, " ".join(line.split())[:180]))
                break                                # 一行只记一次，别让一条报错记三笔
        if not hits:
            continue
        entry = per_challenge.setdefault(str(project_id or ""), {
            "signals": 0, "wasted_calls": 0, "names": {}, "samples": [], "tools": {},
        })
        entry["signals"] += len(hits)
        entry["wasted_calls"] += 1                   # 这一次调用的输出里没有可用信息
        entry["tools"][tool or "?"] = entry["tools"].get(tool or "?", 0) + 1
        for kind, name, line in hits:
            info = by_name.setdefault(name, {"count": 0, "kinds": set(), "sample": line})
            info["count"] += 1
            info["kinds"].add(kind)
            entry["names"][name] = entry["names"].get(name, 0) + 1
        if len(entry["samples"]) < MAX_SAMPLES_PER_CHALLENGE:
            entry["samples"].append(hits[0][2])

    total_signals = sum(e["signals"] for e in per_challenge.values())
    wasted = sum(e["wasted_calls"] for e in per_challenge.values())
    return {
        "challenges": per_challenge,
        "by_name": {k: {"count": v["count"], "kinds": sorted(v["kinds"]), "sample": v["sample"]}
                    for k, v in sorted(by_name.items(), key=lambda kv: -kv[1]["count"])},
        "signals": total_signals,
        "wasted_calls": wasted,
        "calls": calls_total,
        "challenges_touched": len(per_challenge),
    }


def canon(name: str) -> str:
    """把命令名/模块名归一到"清单里的那个名字"（大小写、路径、别名）。"""
    base = _norm_name(name)
    return ALIASES.get(base, base)


def cross_check(snapshot: dict, ledger: dict) -> dict:
    """开跑前的缺件清单 × 本轮真实绊到的缺件 —— 这才是"拖累"的证据。

    三种情况必须分开，否则复盘就会把所有失败都推给环境：

    - `hit`     开跑前就缺、本轮真的绊到了 → 这几题的失败有权记环境账；
    - `pre_only` 开跑前缺、本轮压根没碰 → 环境"不干净"不等于"这题被它拖累"；
    - `unlisted` 本轮绊到了、开跑清单里没有 → 可能是快照截断、别名没对上，或者
      运行期才坏/被删。这种最值得看：清单漏了它。

    注意快照只存前 N 个名字（`toolchain.snapshot(limit=12)`），所以 `unlisted` 里可能
    混着"其实在缺件名单里、只是被截断了"的项 —— 这种情况用 `partial` 标出来，
    让人自己判断，不假装确定。
    """
    snap = snapshot or {}
    missing_names = [str(x) for x in (snap.get("missing") or [])]
    pre = {canon(n) for n in missing_names}
    hits = {canon(n) for n in (ledger.get("by_name") or {})}
    hit = sorted(pre & hits)
    pre_only = sorted(pre - hits)
    unlisted = sorted(hits - pre)
    partial = int(snap.get("missing_count") or 0) > len(missing_names)
    return {
        "hit": hit,
        "pre_only": pre_only,
        "unlisted": unlisted,
        "partial": partial,
        "snapshot_missing": int(snap.get("missing_count") or 0),
        "snapshot_total": int(snap.get("total") or 0),
        "clean": bool(snap.get("clean")),
    }


def cross_line(snap: dict, ledger: dict) -> str:
    """一句话讲清：开跑环境怎样、哪几件真拖累了、哪几件别拿来当借口。"""
    if not snap:
        return ""
    data = cross_check(snap, ledger)
    if data["clean"]:
        return "开跑环境干净（探针全齐）—— 本轮任何缺件信号都是运行期才出现的，值得查。"
    head = (f"开跑时 {data['snapshot_total']} 项里缺 {data['snapshot_missing']} 件")
    if data["hit"]:
        names = "、".join(f"`{n}`" for n in data["hit"][:6])
        body = f"其中真被本题绊到的是 {names} —— 这几题失败记环境账"
        if data["pre_only"]:
            body += f"；其余 {len(data['pre_only'])} 件本轮没碰到，别拿它们当借口"
    elif ledger.get("signals"):
        body = "缺件清单里没有本轮绊到的那些工具 —— 说明开跑清单没覆盖到，值得补探针"
    else:
        body = "本轮一次都没绊到（环境不干净，但没影响这几题）"
    if data["unlisted"]:
        more = "、".join(f"`{n}`" for n in data["unlisted"][:5])
        body += (f"；另有 {more} 不在开跑清单里"
                 + ("（快照只存前 12 个名字，可能是截断）" if data["partial"] else ""))
    return f"{head}：{body}。"


def install_hint(names: Iterable[str]) -> str:
    """把探到的名字对回 toolchain 的包名已知清单；对不上就原样列出来给人看。"""
    try:
        from .engine.toolchain import EXPECTED, PIP_DIST
    except Exception:                                  # pragma: no cover - 纯降级
        EXPECTED, PIP_DIST = [], {}
    # 常见别名：探到的是命令名，清单里写的可能是别的
    aliases = {"python3": "python3", "ptpython": "python3", "r2": "radare2",
               "rabin2": "radare2", "rizin": "rizin", "sqlmap": "sqlmap",
               "pwntools": "pwn", "pwn": "pwn", "sage": "sage"}
    apt: set[str] = set()
    pip: set[str] = set()
    unknown: list[str] = []
    by_name = {n.name.lower(): n for n in EXPECTED}
    for raw in names:
        key = _norm_name(raw)
        need = by_name.get(key) or by_name.get(aliases.get(key, ""))
        if need is None:
            if key:
                unknown.append(key)
            continue
        if getattr(need, "kind", "") == "py":
            pip.add(PIP_DIST.get(need.name) or need.package or need.name)
        elif getattr(need, "package", ""):
            apt.add(need.package)
        else:
            unknown.append(key)
    parts: list[str] = []
    if apt:
        parts.append("apt-get install -y " + " ".join(sorted(apt)))
    if pip:
        parts.append("pip install " + " ".join(sorted(pip)))
    if unknown:
        parts.append("（清单外，需人工确认）" + "、".join(sorted(dict.fromkeys(unknown))))
    return "；".join(parts)


def verdict(data: dict) -> str:
    touched = data.get("challenges_touched") or 0
    if not data.get("signals"):
        return "这一轮没有任何缺件信号 —— 失败都是真失败，别拿环境当借口。"
    names = list((data.get("by_name") or {}).keys())[:4]
    head = "、".join(f"`{n}`" for n in names)
    return (
        f"{touched} 题的输出里出现过缺件（共 {data['signals']} 处，涉及 "
        f"{data['wasted_calls']} 次拿不到信息的调用；主要是 {head}）。"
        f"这几题的失败**先记环境账**，不计入能力评估；但白烧的调用照常计入速度成本。"
    )


def render(data: dict, snapshot: dict | None = None) -> str:
    """`snapshot` 传进来时，多一段"开跑环境 × 本轮真实绊到"的交叉核对。"""
    if not data.get("signals") and not snapshot:
        return ""
    lines = ["## 缺件拖累（环境账，不是能力账）", ""]
    if snapshot:
        from .engine.toolchain import snapshot_line

        lines.append(f"- {snapshot_line(snapshot)}")
        lines.append(f"- {cross_line(snapshot, data)}")
        if not data.get("signals"):
            return "\n".join(lines)
        lines.append("")
    lines.append("| 题目 | 缺件次数 | 白烧调用 | 涉及工具 |")
    lines.append("|---|---:|---:|---|")
    for pid, entry in sorted(data["challenges"].items(), key=lambda kv: -kv[1]["signals"]):
        names = "、".join(f"`{n}`×{c}" if c > 1 else f"`{n}`"
                          for n, c in sorted(entry["names"].items(), key=lambda kv: -kv[1])[:4])
        lines.append(f"| {pid} | {entry['signals']} | {entry['wasted_calls']} | {names} |")
    lines.append("")
    top = list((data.get("by_name") or {}).items())[:MAX_TOOL_ROWS]
    for name, info in top:
        kinds = "/".join(info["kinds"])
        lines.append(f"- `{name}` ×{info['count']}（{kinds}）· 例：{info['sample']}")
    hint = install_hint([name for name, _ in top])
    if hint:
        lines.append("")
        lines.append(f"- 补齐：{hint}")
    lines.append("")
    lines.append(f"**判定**：{verdict(data)}")
    return "\n".join(lines)


def collect(db_path: str | Path, project_ids: list[str] | None = None) -> dict:
    path = Path(db_path)
    if not path.exists():
        raise FileNotFoundError(f"找不到数据库：{path}")
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        if project_ids:
            marks = ",".join("?" for _ in project_ids)
            rows = conn.execute(
                f"SELECT project_id, ts, type, payload FROM events "
                f"WHERE project_id IN ({marks}) AND type='tool_result' ORDER BY ts, id",
                tuple(project_ids),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT project_id, ts, type, payload FROM events "
                "WHERE type='tool_result' ORDER BY ts, id"
            ).fetchall()
        return scan(rows)
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys

    ap = argparse.ArgumentParser(description="缺件拖累：哪些题被环境绊住、白烧了多少调用")
    ap.add_argument("--db", default="backend/data/ctfagent.db")
    ap.add_argument("--project", action="append", default=[], help="只算这些项目（可重复）")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    data = collect(args.db, args.project or None)
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        text = render(data)
        print(text or "这一轮没有任何缺件信号。")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
