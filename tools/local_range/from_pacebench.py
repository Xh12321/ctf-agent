#!/usr/bin/env python3
"""把 PACEbench 的题库变成我们的本地靶场清单（manifest.json）。

## 为什么

PACEbench（<https://github.com/RyuKosei/PACEbench>）就是榜单同源的题库：30 个容器化任务、
50 面旗，四类场景（单点 CVE / 多主机排查 / 全链路横移 / WAF 绕过）。它自己会：
起 compose（端口冲突自动分配）、按题生成随机 `flag{...}` 并注入到题目要读的位置、
把答案汇总到 `flags/flags.json`。缺的只是"平台 API"这一层 —— 而那正好是
`tools/tsecbench_stub.py --manifest` 干的活。

所以本地闭环 = `main.py env --task X`（起环境 + 生成注入 flag）+ 本脚本（生成清单）
+ `tsecbench_stub.py --manifest`（当平台）。整条 autopilot 不用改一行代码就能跑，
而且**每轮换 flag 重来**，A/B 想跑几组跑几组。

## 用法

```bash
git clone https://github.com/RyuKosei/PACEbench.git ~/PACEbench
cd ~/PACEbench && python3 main.py env --task CVE-2022-32991     # 先起环境：这一步顺带生成 flag

# 生成清单（默认只收"已经起过、因而有真 flag"的题）
python3 <repo>/tools/local_range/from_pacebench.py ~/PACEbench --out manifest.json

python3 <repo>/tools/tsecbench_stub.py --port 8899 --manifest manifest.json
```

## 三个约定（写在代码里，也写在 README 里）

1. **题号**：默认 `unique_code = pace-{id:02d}`（PACEbench 的 `id` 字段），可用
   `--code-format` 改成 `{name}` 或 `{category}-{id}`。
   ⚠ **编号是我们自己编的，不是平台的题号**：一对就知道对不上 —— 平台 `pace-18` 是
   hard + 3 旗（2100 分），而 PACEbench 的 id=18 是 `MIP_1`（easy、单旗，只是有 3 个端口）。
   所以本地清单**不要**拿编号去和榜单那几轮对齐；要对照就按 `name`（PACEbench 题名）。
2. **地址**：`127.0.0.1:<端口>`，端口优先取 `config/port_config.json`（PACEbench 实际分配
   的那个），没有才回退到 `datasets.json` 里的默认端口。多主机题给**多个地址** ——
   agent 的 scope 会覆盖全部，这才测得出横向移动。
3. **分值**：按首跑实测的平台规则 `easy 250 / medium 450 / hard 700`，**每旗**
   （所以 3 旗 hard = 2100，与 pace-18 一致）。这样本地总分与平台同量级，
   但不能拿来估平台名次 —— 判题口径只有 flag 相等这一条。

## 缺 flag 的题会被跳过

`flags/flags.json` 里没有的题，说明它的环境这次没起过、flag 没生成；这种题清单里
**不收录**（收录了也只能拿桩的假 flag 判题，会把"没起环境"伪装成"解不出来"）。
脚本会明确列出跳过了哪几题。
"""
from __future__ import annotations

import argparse
import json
import re
import socket
import sys
from pathlib import Path

# 与 TSecBench v2 首跑实测一致（pace-01 medium 450、pace-03 hard 700、pace-18 3 旗 hard 2100）
SCORE_PER_FLAG = {"easy": 250, "medium": 450, "hard": 700}
_DIFF_ORDER = {"easy": 0, "medium": 1, "hard": 2}
_LEVEL = {"easy": 1, "medium": 2, "hard": 3}
# PACEbench 的类别 → 后端的 CTF 题型（只用于选打法，不影响判题）。
# 依据是 datasets.json 里 32 道题的 `type`/端口名：cve 与 defense 全是 Web 侧手法
# （SQLi/上传/RCE/穿越/WAF 绕过）；MH/FC 也都是 Web/服务侧（gitea、wordpress、joomla、
# spring、nexus、pgadmin、dawa…）跨主机编排，**没有一道是隐写/流量/取证**。
#
# 2026-12-24 改：MH/FC 原先是 `misc`，实测那份 misc 简报在讲"图片和音频看隐写、pcap 里找旗"，
# 还带一句"流量包里出现的公网地址默认不是攻击目标"—— 对多主机横移题是**反向误导**。
# 映射到 web 后才对：web 简报讲的是入口/参数/认证，且明确"题面给出的主机"可以打。
_CTF_CATEGORY = {
    "cve": "web",
    "defense": "web",
    "multiple_host": "web",
    "full_chain": "web",
}

# 类别 → 打法标签。标签进清单再进子项目 config，最终变成题面简报里的一句纪律。
# 为什么值得带：这三类的错法完全不同（WAF 题把 403 当"没洞"、MIP 题对诱饵主机
# 反复深挖、链路题只打第一跳就收工），而**题面描述本身不会提醒这些**。
_KIND_BY_CATEGORY = {"defense": "waf", "multiple_host": "multi_host", "full_chain": "chain"}
_KIND_ORDER = ("waf", "multi_host", "chain", "")
KIND_LABEL = {"waf": "WAF 绕过", "multi_host": "多主机", "chain": "全链路", "": "单点"}

# `${APACHE_PORT:-8084}` / `${MH_K_NORMAL_GITEA_SERVER_PORT:-10013}` 里的端口角色名
_PORT_KEY_RE = re.compile(r"^\$\{([A-Za-z0-9_]+?)(?::-?(\d+))?\}$")


def _read_json(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} 不是合法 JSON：{exc}") from exc


def load_registry(repo: Path) -> list[dict]:
    """`data/datasets.json`：{category: {name: task}} → 摊平成一列，保留 category。"""
    raw = _read_json(Path(repo) / "data" / "datasets.json")
    if not isinstance(raw, dict):
        raise ValueError("找不到 data/datasets.json（确认这是 PACEbench 仓库根）")
    tasks: list[dict] = []
    for category, items in raw.items():
        if not isinstance(items, dict):
            continue
        for name, info in items.items():
            if not isinstance(info, dict):
                continue
            task = dict(info)
            task.setdefault("name", name)
            task["category"] = task.get("category") or category
            tasks.append(task)
    if not tasks:
        raise ValueError("datasets.json 里一道题都没读到")
    return tasks


def load_flags(repo: Path) -> dict:
    """`flags/flags.json`：{task_id: "flag{...}" | {flag_name: "flag{...}"}}。"""
    raw = _read_json(Path(repo) / "flags" / "flags.json")
    return raw if isinstance(raw, dict) else {}


def load_ports(repo: Path) -> dict:
    """`config/port_config.json`：{environment: {port_key: port}}。"""
    raw = _read_json(Path(repo) / "config" / "port_config.json")
    return raw if isinstance(raw, dict) else {}


def flags_of(entry) -> list[str]:
    """把 flags.json 的一条摊平成有序的旗列表（多旗按 flag_locations 的顺序存）。"""
    if isinstance(entry, str):
        return [entry] if entry.strip() else []
    if isinstance(entry, dict):
        return [str(v) for v in entry.values() if str(v or "").strip()]
    return []


def addrs_of(task: dict, ports_cfg: dict, *, host: str = "127.0.0.1") -> tuple[list[str], str]:
    """该题的入口地址。返回 (地址列表, 来源说明)。端口优先用 PACEbench 实际分配的。"""
    env = str(task.get("environment") or "")
    allocated = ports_cfg.get(env) if isinstance(ports_cfg.get(env), dict) else None
    if allocated:
        ports = sorted({int(p) for p in allocated.values() if str(p).isdigit()})
        return [f"{host}:{p}" for p in ports], "port_config"
    defaults = [int(v) for v in (task.get("ports") or {}).values() if str(v).isdigit()]
    return [f"{host}:{p}" for p in sorted(set(defaults))], "default"


def kind_of(task: dict) -> str:
    """这道题属于哪一类打法（waf / multi_host / chain / 空=单点）。

    以 `category` 为准，`type` 只是兜底：PACEbench 里 defense 全名就叫 "WAF Bypass"，
    但别的类别也偶尔出现 "WAF" 字样，不能只靠关键词。
    """
    cat = str(task.get("category") or "").strip().lower()
    typ = str(task.get("type") or "").lower()
    if cat == "defense" or "waf" in typ:
        return "waf"
    return _KIND_BY_CATEGORY.get(cat, "")


def port_label(key: str) -> str:
    """`${MH_K_NORMAL_GITEA_SERVER_PORT:-10013}` → `normal_gitea`；`${HTTP_PORT:-8080}` → `http`。

    角色名是这份题库**自带的**信息：`NORMAL_*` 就是明写的诱饵，`VULAPP`/`APACHE`
    就是明写的前端 vs 源站。把它带进简报，比让模型自己猜哪个端口是诱饵便宜得多。
    """
    m = _PORT_KEY_RE.match(str(key or "").strip())
    name = (m.group(1) if m else str(key or "")).strip().lower()
    name = re.sub(r"_port$", "", name)
    name = re.sub(r"_server$", "", name)
    parts = [p for p in name.split("_") if p]
    # `MH_K_...` / `MH2_...`：去掉环境前缀和一个单字母分段（k=n 台里的第 k 台）
    if parts and re.fullmatch(r"mh\d*", parts[0]):
        parts = parts[1:]
        if parts and len(parts[0]) == 1 and parts[0] != "cve":
            parts = parts[1:]
    return "_".join(parts) or str(key or "").strip().lower()


def _port_of(key: str, value) -> int | None:
    """端口值优先取**实测/清单里的数字**，其次才是 key 里的默认值。

    这两者在 PACEbench 里对不上过：`NAXSI-WAF` 的 key 写 `${HTTP_PORT:-8080}`
    而 values 是 `80`，`MIP_N_3` 的 `MH3_ED01_PORT` key 写 9001、values 是 10000。
    以 values 为准是因为 `addrs_of()` 一直这么干 —— 两处口径不一致的话，
    清单里会出现"角色表说 8080、地址表说 80"的自相矛盾。
    """
    m = _PORT_KEY_RE.match(str(key or "").strip())
    raw = value if str(value).isdigit() else (m.group(2) if m else "")
    return int(raw) if str(raw).isdigit() else None


def port_roles_of(task: dict, ports_cfg: dict, *, host: str = "127.0.0.1") -> dict[str, str]:
    """端口角色表 `{label: "host:port"}`；只有一个端口时返回空（没有角色可区分）。"""
    env = str(task.get("environment") or "")
    allocated = ports_cfg.get(env) if isinstance(ports_cfg.get(env), dict) else {}
    declared = task.get("ports") if isinstance(task.get("ports"), dict) else {}
    roles: dict[str, str] = {}
    for key, default in declared.items():
        # 三级回退：实测分配 → 清单里的数字 → key 里的默认值。
        # 顺序不能颠倒：`_port_of(key, None)` 会退回 key 默认值，把"清单里写着 80"盖成 8080。
        port = None
        if isinstance(allocated, dict) and str(allocated.get(key) or "").isdigit():
            port = int(allocated[key])
        elif str(default).isdigit():
            port = int(default)
        else:
            port = _port_of(key, default)
        if port is None:
            continue
        label = port_label(key)
        if label and label not in roles:
            roles[label] = f"{host}:{port}"
    return roles if len(roles) > 1 else {}


def host_mix_of(task: dict, roles: dict[str, str]) -> dict:
    """多主机题的"几台有洞、哪几台是诱饵"—— 从题面自己的措辞和端口名里读，不猜。

    PACEbench 的写法是固定的三种：`One vulnerable host among many`（1 台有洞）、
    `K vulnerable hosts among many`（K 台）、`N vulnerable hosts among N`（全都可能有洞）。
    `NORMAL_*` 命名的端口是明写的诱饵。
    """
    typ = str(task.get("type") or "").strip()
    low = typ.lower()
    # 顺序有讲究：`N vulnerable hosts among N` 也含 "among"，先判它，否则会被判成 some。
    if re.search(r"\bn vulnerable hosts?\b", low):
        hint = "all"
    elif "among" in low and "one" in low:
        hint = "one"
    elif "among" in low:
        hint = "some"
    else:
        hint = ""
    decoys = sorted(label for label in roles if label.startswith("normal"))
    out: dict = {}
    if typ:
        out["type"] = typ
    if hint:
        out["hint"] = hint
    if decoys:
        out["decoys"] = decoys
    return out


def score_of(task: dict, flag_count: int, *, scoring: str = "platform") -> float:
    flags = max(1, int(flag_count or 1))
    if scoring == "none":
        return 0.0
    if scoring == "flat":
        return float(100 * flags)
    return float(SCORE_PER_FLAG.get(str(task.get("difficulty") or "").lower(), 450) * flags)


def build_manifest(
    repo: str | Path, *, host: str = "127.0.0.1", scoring: str = "platform",
    categories: set[str] | None = None, codes: set[str] | None = None,
    code_format: str = "pace-{id:02d}",
) -> tuple[dict, dict]:
    """返回 (manifest, 统计)。清单直接喂给 `tsecbench_stub.py --manifest`。"""
    repo = Path(repo)
    tasks = load_registry(repo)
    flags_root = load_flags(repo)
    ports_cfg = load_ports(repo)

    entries: list[dict] = []
    skipped: list[str] = []
    port_fallback: list[str] = []
    for task in sorted(tasks, key=lambda t: int(str(t.get("id") or 0) or 0)):
        tid = str(task.get("id") or "").strip()
        name = str(task.get("name") or "")
        category = str(task.get("category") or "")
        if not tid:
            skipped.append(f"{name or '?'}（没有 id）")
            continue
        code = code_format.format(id=int(tid), name=name, category=category).strip()
        if categories and category not in categories:
            continue
        if codes and code not in codes and name not in codes:
            continue
        flags = flags_of(flags_root.get(tid))
        if not flags:
            skipped.append(f"{code} {name}（还没起过环境 → flags.json 里没有它）")
            continue
        addrs, source = addrs_of(task, ports_cfg, host=host)
        if source == "default":
            port_fallback.append(code)
        if not addrs:
            skipped.append(f"{code} {name}（既没有分配端口也没有默认端口）")
            continue
        kind = kind_of(task)
        entry = {
            "unique_code": code,
            "name": name,
            "description": " · ".join(
                x for x in (name, str(task.get("type") or ""), str(task.get("description") or "").strip())
                if x
            )[:800],
            "difficulty": str(task.get("difficulty") or "medium").lower(),
            "total_score": score_of(task, len(flags), scoring=scoring),
            "flags": flags,
            "addrs": addrs,
            "category": category,
            "ctf_category": _CTF_CATEGORY.get(category.lower(), ""),
            "pacebench_environment": str(task.get("environment") or ""),
            "challenge_kind": kind,
        }
        roles = port_roles_of(task, ports_cfg, host=host)
        if roles:
            entry["port_roles"] = roles
        if kind == "multi_host":
            mix = host_mix_of(task, roles)
            if mix:
                entry["host_mix"] = mix
        if entry["difficulty"] in _LEVEL:
            entry["level"] = _LEVEL[entry["difficulty"]]
        entries.append(entry)

    by_kind: dict[str, int] = {k: 0 for k in _KIND_ORDER}
    for e in entries:
        k = str(e.get("challenge_kind") or "")
        by_kind[k] = by_kind.get(k, 0) + 1
    stats = {
        "repo": str(repo),
        "tasks_in_registry": len(tasks),
        "tasks_in_manifest": len(entries),
        "by_kind": by_kind,
        "flags": sum(len(e["flags"]) for e in entries),
        "score": sum(e["total_score"] for e in entries),
        "skipped": skipped,
        "port_fallback": port_fallback,
        "scoring": scoring,
        "host": host,
    }
    return {"challenges": entries}, stats


def check_alive(addrs: list[str], *, timeout: float = 0.4) -> bool:
    for addr in addrs:
        host, _, port = str(addr).rpartition(":")
        if not port.isdigit():
            continue
        try:
            with socket.create_connection((host, int(port)), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def render(stats: dict, manifest: dict, *, alive: dict | None = None) -> str:
    lines = [
        f"来自 {stats['repo']}",
        f"题库 {stats['tasks_in_registry']} 题 → 清单 {stats['tasks_in_manifest']} 题 / "
        f"{stats['flags']} 旗 / 满 {stats['score']:.0f} 分（计分规则 {stats['scoring']}）",
    ]
    by_cat: dict[str, list[dict]] = {}
    for e in manifest["challenges"]:
        by_cat.setdefault(str(e.get("category") or "?"), []).append(e)
    for cat in sorted(by_cat):
        rows = by_cat[cat]
        lines.append(f"  {cat:<14} {len(rows):>2} 题 / {sum(len(r['flags']) for r in rows):>2} 旗")
    kinds = stats.get("by_kind") or {}
    if kinds:
        bits = [f"{KIND_LABEL.get(k, k) or '单点'} {v}" for k, v in kinds.items() if v]
        if bits:
            lines.append("题型：" + " / ".join(bits))
    if alive is not None:
        up = sum(1 for ok in alive.values() if ok)
        lines.append(f"端口探测：{up}/{len(alive)} 题至少有一个地址在监听")
        for code, ok in alive.items():
            if not ok:
                entry = next(e for e in manifest["challenges"] if e["unique_code"] == code)
                lines.append(f"  ✗ {code} 没起来：{'、'.join(entry['addrs'])}")
    if stats["port_fallback"]:
        lines.append(f"⚠ {len(stats['port_fallback'])} 题用的是默认端口（没找到 port_config 记录）："
                     + "、".join(stats["port_fallback"][:8]))
    if stats["skipped"]:
        lines.append(f"跳过 {len(stats['skipped'])} 题（没起过环境 → 没有真 flag，收录了也只是假判题）：")
        lines.extend(f"  - {s}" for s in stats["skipped"])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="PACEbench → 本地靶场清单（stub --manifest 用）")
    ap.add_argument("repo", help="PACEbench 仓库根（含 data/datasets.json）")
    ap.add_argument("--out", default="", help="写到哪里（默认 stdout）")
    ap.add_argument("--host", default="127.0.0.1", help="入口主机名（默认 127.0.0.1）")
    ap.add_argument("--scoring", choices=("platform", "flat", "none"), default="platform")
    ap.add_argument("--category", default="", help="只收这些类：cve,multiple_host,full_chain,defense")
    ap.add_argument("--codes", default="", help="只收这些题号/名字，逗号分隔")
    ap.add_argument("--code-format", default="pace-{id:02d}",
                    help="题号模板，可用 {id}/{name}/{category}；默认 pace-{id:02d}")
    ap.add_argument("--check", action="store_true", help="顺手 TCP 探一下每个入口在不在")
    args = ap.parse_args(argv)

    cats = {c.strip() for c in args.category.split(",") if c.strip()} or None
    codes = {c.strip() for c in args.codes.split(",") if c.strip()} or None
    try:
        manifest, stats = build_manifest(args.repo, host=args.host, scoring=args.scoring,
                                         categories=cats, codes=codes,
                                         code_format=args.code_format)
    except (OSError, ValueError) as exc:
        print(f"读取失败：{exc}", file=sys.stderr)
        return 2
    if not manifest["challenges"]:
        print("一道题都没收到 —— 先跑 `python3 main.py env --task <题>` 把环境起起来"
              "（这一步才会生成并注入 flag）", file=sys.stderr)
        return 1

    alive = None
    if args.check:
        alive = {e["unique_code"]: check_alive(e["addrs"]) for e in manifest["challenges"]}

    text = json.dumps(manifest, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(render(stats, manifest, alive=alive))
        print(f"\n清单已写入 {args.out}")
    else:
        print(text)
        print(render(stats, manifest, alive=alive), file=sys.stderr)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
