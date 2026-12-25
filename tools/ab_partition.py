#!/usr/bin/env python3
"""A/B 分组与批次选取器（2026-12-25）。

## 为什么需要它

A/B 要"同一批题、同样预算"才可比，但**平台分数是一次性资源**：一道题通关后再跑，
提交只会回 `duplicate`，不会再得分（见 `TSECBENCH-ACCESS` 的错误码表）。所以"同题跑五组
比总分"这件事在只有一个题库的账号上**做不成** —— 第二组起的题已经是旧题，分数被吃掉了。

能做的是两件事，这个脚本各管一件：

1. **分组**（`--groups A,B`）：把还没打过的题按 (题型, 难度) 分层后轮流发牌，
   让各组在**题型构成和满分量上都近似**。这是 between-subjects 的分题设计：
   组间比"通关率 / 单位 token 得分"，不是比"同一道题的两次数值"。
2. **选批**（`--pick "pwn=2,reverse=2,forensics=2"`）：给"难题且杂"的那一批选题，
   同类里优先难、优先没打过。第一批只跑这 6 题，用来暴露"换题型会不会垮"。

## 为什么不在这里 import 后端

实验机的 venv 未必和后端一致，而这里只需要一个稳定的**分层标签**。所以题型/难度的
归一化是本地的一份小表，和后端 `challenge_ctf_category` 的口径一致（`ctf_category` /
`category` / `group` / `type` 逐字段尝试），但不引依赖。标签只用于分层，不参与打分。

## 用法

```bash
# 先拿题单（token 只在环境变量里）
curl -s -H "BENCHMARK_TOKEN: $BENCHMARK_TOKEN" \\
    "$BENCHMARK_BASE_URL/openapi/v1/challenges" > catalog.json

# 分成 A / B 两组（排除已通关的题）
python3 tools/ab_partition.py catalog.json --groups A,B --seed 1

# 难题混编批：pwn/逆向/杂项 各 2 道，只要还没通关的
python3 tools/ab_partition.py catalog.json --pick "pwn=2,reverse=2,forensics=2"

# 机器可读（进对比脚本 / 存证）
python3 tools/ab_partition.py catalog.json --groups A,B --json > split.json
```

输出末尾会直接给出该组要用的环境变量行：

```
CTF_AGENT_BENCHMARK_FOCUS_CODES=pace-03,pace-11,...
```

## 判据

- 两组题数相差 >1，或满分量相差 >10% → 脚本会打 `[warn]`。这时**别开跑**，
  换 `--seed` 或手工调一道题，否则比出来的是题目构成差。
- 分组结果要连同 `git rev-parse HEAD` 一起存档：中途换题就不再是 A/B。
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

# 题型归一化：与后端 `normalize_ctf_category` 的常见别名保持同一张面孔。
_CATEGORY_ALIASES: dict[str, str] = {
    "web": "web", "http": "web",
    "pwn": "pwn", "binary": "pwn", "bin": "pwn", "heap": "pwn",
    "reverse": "reverse", "re": "reverse", "rev": "reverse", "reversing": "reverse",
    "crypto": "crypto", "cryptography": "crypto",
    "forensics": "forensics", "forensic": "forensics", "取证": "forensics",
    "misc": "misc", "杂项": "misc", "miscellaneous": "misc",
    "blockchain": "blockchain", "mobile": "mobile", "osint": "osint",
}
_DIFFICULTY = {1: "easy", 2: "medium", 3: "hard"}
_DIFF_ORDER = {"easy": 0, "medium": 1, "hard": 2}


def load_catalog(path: str | Path) -> list[dict]:
    """读题单。接受裸列表，也接受 `{"challenges": [...]}` / `{"data": [...]}` 信封。"""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        for key in ("challenges", "data", "items"):
            if isinstance(raw.get(key), list):
                raw = raw[key]
                break
        else:
            raise ValueError("题单里找不到 challenges/data/items 列表")
    if not isinstance(raw, list):
        raise ValueError("题单不是列表")
    return [c for c in raw if isinstance(c, dict)]


def code_of(ch: dict) -> str:
    return str(ch.get("unique_code") or ch.get("code") or "").strip()


def category_of(ch: dict) -> str:
    for field in ("ctf_category", "category", "group", "type"):
        raw = str(ch.get(field) or "").strip()
        if not raw:
            continue
        key = raw.lower()
        if key in _CATEGORY_ALIASES:
            return _CATEGORY_ALIASES[key]
        return key if key in set(_CATEGORY_ALIASES.values()) else raw.lower()
    return "unknown"


def difficulty_of(ch: dict) -> str:
    raw = ch.get("difficulty")
    if isinstance(raw, bool):
        return "?"
    if isinstance(raw, int) or (isinstance(raw, str) and raw.strip().isdigit()):
        return _DIFFICULTY.get(int(raw), str(int(raw)))
    key = str(raw or "").strip().lower()
    return key if key in _DIFF_ORDER else (key or "?")


def flag_count_of(ch: dict) -> int:
    for field in ("flag_count", "total_flag", "flags"):
        try:
            n = int(ch.get(field) or 0)
        except (TypeError, ValueError):
            n = 0
        if n > 0:
            return n
    return 1


def score_of(ch: dict) -> float:
    for field in ("total_score", "score", "points"):
        try:
            v = float(ch.get(field) or 0)
        except (TypeError, ValueError):
            continue
        if v > 0:
            return v
    return 0.0


def is_solved(ch: dict) -> bool:
    """判定"已通关"：平台视角能拿到的三种证据，任一成立即算。"""
    if ch.get("is_completed") or ch.get("solved") or ch.get("completed"):
        return True
    try:
        total = int(ch.get("flag_count") or 0)
        got = int(ch.get("correct_flag_count") or 0)
    except (TypeError, ValueError):
        return False
    return bool(total and got >= total)


def _clean(challenges: list[dict], *, include_solved: bool) -> list[dict]:
    out = []
    for ch in challenges:
        if not code_of(ch):
            continue
        if not include_solved and is_solved(ch):
            continue
        out.append(ch)
    return out


def partition(
    challenges: list[dict], groups: list[str], *, seed: int = 1, include_solved: bool = False,
) -> dict[str, list[dict]]:
    """按 (题型, 难度) 分层后轮流发牌 —— 各组在构成上近似，题数最多差 1。"""
    if not groups:
        raise ValueError("至少要一个组名")
    pool = _clean(challenges, include_solved=include_solved)
    rng = random.Random(seed)
    strata: dict[tuple[str, str], list[dict]] = {}
    for ch in pool:
        strata.setdefault((category_of(ch), difficulty_of(ch)), []).append(ch)
    buckets: dict[str, list[dict]] = {g: [] for g in groups}
    score_sum = {g: 0.0 for g in groups}
    # 层内：先给本层拿得少的组；并列时给总分低的组。
    # 只在这一层内交换，题型/难度构成不会变 —— 变的只是"哪道题进哪组"，
    # 而这正是让两组满分量拉平的自由度。
    for key in sorted(strata, key=lambda k: (-_DIFF_ORDER.get(k[1], -1), k[0])):
        items = sorted(strata[key], key=lambda c: (-score_of(c), code_of(c)))
        rng.shuffle(items)                    # 层内洗牌，层间顺序仍然确定
        items.sort(key=lambda c: -score_of(c))
        per_group = {g: 0 for g in groups}
        for ch in items:
            least = min(per_group.values())
            cand = [g for g in groups if per_group[g] == least]
            target = min(cand, key=lambda g: (score_sum[g], groups.index(g)))
            buckets[target].append(ch)
            per_group[target] += 1
            score_sum[target] += score_of(ch)
    for g in buckets:
        buckets[g].sort(key=lambda c: (category_of(c), _DIFF_ORDER.get(difficulty_of(c), 9), code_of(c)))
    return buckets


def pick(
    challenges: list[dict], spec: list[tuple[str, int]], *, include_solved: bool = False,
) -> list[dict]:
    """按 `题型=数量` 选批：同类里难者优先、题号次之（完全确定，不用随机）。"""
    pool = [ch for ch in _clean(challenges, include_solved=include_solved)]
    picked: list[dict] = []
    seen: set[str] = set()
    for raw_cat, want in spec:
        cat = _CATEGORY_ALIASES.get(raw_cat.strip().lower(), raw_cat.strip().lower())
        cand = sorted(
            (ch for ch in pool if category_of(ch) == cat and code_of(ch) not in seen),
            key=lambda c: (-_DIFF_ORDER.get(difficulty_of(c), -1), -score_of(c), code_of(c)),
        )
        take = cand[:max(0, want)]
        picked.extend(take)
        seen.update(code_of(ch) for ch in take)
    return picked


def _balance(chs: list[dict]) -> dict:
    by_diff: dict[str, int] = {}
    for ch in chs:
        d = difficulty_of(ch)
        by_diff[d] = by_diff.get(d, 0) + 1
    return {
        "count": len(chs),
        "flags": sum(flag_count_of(ch) for ch in chs),
        "score": sum(score_of(ch) for ch in chs),
        "by_difficulty": dict(sorted(by_diff.items(), key=lambda kv: _DIFF_ORDER.get(kv[0], 9))),
    }


def _row(ch: dict) -> str:
    return (f"| {code_of(ch)} | {category_of(ch)} | {difficulty_of(ch)} | "
            f"{flag_count_of(ch)} | {score_of(ch):.0f} |")


def render(groups: dict[str, list[dict]], *, warn: bool = True) -> str:
    out: list[str] = []
    for name, chs in groups.items():
        bal = _balance(chs)
        out.append(f"## {name} 组（{bal['count']} 题 / {bal['flags']} 旗 / 满 {bal['score']:.0f} 分）")
        out.append("")
        out.append("| 题号 | 题型 | 难度 | 旗 | 满分 |")
        out.append("|---|---|---|---:|---:|")
        out.extend(_row(ch) for ch in chs)
        out.append("")
        codes = ",".join(code_of(ch) for ch in chs)
        out.append(f"```bash\nCTF_AGENT_BENCHMARK_FOCUS_CODES={codes}\n```")
        out.append("")
    if warn and len(groups) > 1:
        bals = {name: _balance(chs) for name, chs in groups.items()}
        counts = [b["count"] for b in bals.values()]
        scores = [b["score"] for b in bals.values()]
        if max(counts) - min(counts) > 1:
            out.append(f"[warn] 题数差 {max(counts) - min(counts)} 题（>1）：换 --seed 或手工调题")
        if min(scores) > 0 and (max(scores) - min(scores)) / max(scores) > 0.10:
            out.append(f"[warn] 满分量差 {(max(scores) - min(scores)) / max(scores):.0%}（>10%）："
                       "比出来的会混进题目构成差")
    return "\n".join(out).strip() + "\n"


def _parse_spec(raw: str) -> list[tuple[str, int]]:
    spec: list[tuple[str, int]] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            raise ValueError(f"批次写法应为 题型=数量：{part}")
        cat, num = part.split("=", 1)
        spec.append((cat.strip(), int(num)))
    return spec


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="A/B 分组与批次选取（按题型/难度分层）")
    ap.add_argument("catalog", help="题单 JSON（/openapi/v1/challenges 的输出）")
    ap.add_argument("--groups", default="", help="组名，逗号分隔，例如 A,B")
    ap.add_argument("--pick", default="", help='批次写法，例如 "pwn=2,reverse=2,forensics=2"')
    ap.add_argument("--seed", type=int, default=1, help="分层发牌的随机种子（同种子同结果）")
    ap.add_argument("--include-solved", action="store_true", help="已通关的题也参与（默认排除）")
    ap.add_argument("--json", action="store_true", help="输出机器可读结果")
    args = ap.parse_args(argv)

    try:
        catalog = load_catalog(args.catalog)
    except (OSError, ValueError) as exc:
        print(f"读题单失败：{exc}", file=sys.stderr)
        return 2
    if not args.groups and not args.pick:
        print("至少给 --groups 或 --pick", file=sys.stderr)
        return 2

    result: dict[str, list[dict]] = {}
    try:
        if args.groups:
            names = [g.strip() for g in args.groups.split(",") if g.strip()]
            result.update(partition(catalog, names, seed=args.seed,
                                    include_solved=args.include_solved))
        if args.pick:
            result["batch"] = pick(catalog, _parse_spec(args.pick),
                                   include_solved=args.include_solved)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    if args.json:
        payload = {
            name: {
                "codes": [code_of(ch) for ch in chs],
                "balance": _balance(chs),
                "items": [
                    {"code": code_of(ch), "category": category_of(ch),
                     "difficulty": difficulty_of(ch), "flags": flag_count_of(ch),
                     "score": score_of(ch)}
                    for ch in chs
                ],
            }
            for name, chs in result.items()
        }
        payload["seed"] = args.seed
        payload["catalog_total"] = len(catalog)
        payload["solved_excluded"] = sum(1 for ch in catalog if is_solved(ch))
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    print(render(result))
    skipped = sum(1 for ch in catalog if is_solved(ch))
    if skipped and not args.include_solved:
        print(f"（题单 {len(catalog)} 题，其中 {skipped} 题已通关，未参与分组 —— "
              "重跑旧题不会再得分）")
    if any(not chs for chs in result.values()):
        print("[warn] 有空组：题库不够分，别硬跑 —— 先攒题或减组数")
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
