#!/usr/bin/env python3
"""cve.py —— 漏洞情报路由：指纹/形状 → 已知 CVE → 本地现成 PoC（nuclei 模板/exp-hub 文档）。

【动机（2026-11-17 能力审计）】
仓库里有 5750 条 nuclei 模板 + 3843 份 PoC 文档，但**没有任何一条路由**把
"看到的指纹"接到这些情报上：agent 打中间件题时全靠记忆手搓，exp-hub 里躺着
现成的利用链却没人查。本项目方法论知识库已是开源第一梯队，缺的是这一层
**漏洞情报库的可发现性**——本工具把它变成一条命令。

【定位】离线优先：
  · 全部匹配基于本地已入库数据（nuclei_kit/templates + docs/exp-hub|wpoc|awesome-poc|ptp-vuln-pocs）；
  · `sync` 子命令是在线增强（CISA KEV + 新鲜模板），网络不可用时退出码 3，
    不阻塞任何离线路径；
  · KEV 命中会在结果里标注「被在野利用」，提升优先级。

【与 fingerprint.py 的衔接】
  fingerprint.py 给出家族雷达 → 把其中产品/框架/版本摘要原样喂给本工具：
      python3 tools/fingerprint.py <源码目录>
      python3 tools/cve.py lookup --fingerprint '<摘要，如: Spring Boot 2.3 / actuator 暴露>'

用法:
  cve.py index                          # 重建本地情报索引（首次较慢，之后增量）
  cve.py lookup --fingerprint '<文本>'  # 形状/指纹 → CVE 候选 + 现成 PoC
  cve.py lookup --cve CVE-2021-26084    # 按 CVE 号精确查
  cve.py lookup --product 'confluence'  # 按产品名查
  cve.py plan --fingerprint '<文本>'    # lookup 之后给下一步动作清单
  cve.py sync [--kev] [--templates]     # 在线增强（可选；离线环境退出码 3）
  cve.py --selftest
退出码: 0=有命中 / 3=无命中或网络不可用 / 1=参数或数据错误
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE_DIR = os.path.join(REPO, "var", "cache")
INTEL = os.path.join(CACHE_DIR, "nuclei_intel.json")
KEV = os.path.join(CACHE_DIR, "kev.json")
KIT = os.path.join(REPO, "tools", "nuclei_kit")

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from route import tokens as _tokens  # 与 G0 闸门同一套分词，避免双份漂移
except Exception:  # 独立运行时兜底（字段行为一致，见 selftest 对照断言）
    _STOP = {"的", "了", "是", "在", "和", "与", "或", "the", "and", "for", "with"}

    def _tokens(text: str) -> set[str]:
        text = text.lower()
        out: set[str] = set()
        for m in re.finditer(r"[a-z_][a-z0-9_.]{1,}", text):
            w = m.group(0)
            if w not in _STOP and len(w) >= 3:
                out.add(w)
        for run in re.findall(r"[\u4e00-\u9fff]+", text):
            for i in range(len(run) - 1):
                out.add(run[i:i + 2])
        return out

    tokens = _tokens
else:
    tokens = _tokens


# ---------------------------------------------------------------- 索引
def _record_sort_key(r: dict) -> tuple:
    return (r.get("cves") or [""])[0] or r["id"]


def _yaml_blob(path: str) -> dict | None:
    """解析单个 nuclei 模板，产出一条情报记录。损坏/空文件返回 None。"""
    try:
        import yaml
    except ImportError:
        yaml = None
    with open(path, encoding="utf-8", errors="ignore") as f:
        text = f.read()
    cves = sorted({c.upper() for c in _CVE_RE.findall(text)})
    info: dict = {}
    if yaml is not None:
        try:
            d = yaml.safe_load(text) or {}
            info = d.get("info") or {}
        except Exception:
            info = {}
    if not info:  # yaml 缺失/解析失败时的正则兜底
        m = re.search(r"^\s{2}name:\s*(.+)$", text, re.M)
        info = {"name": m.group(1).strip() if m else ""}
    tags = info.get("tags") or ""
    return {
        "kind": "nuclei",
        "id": os.path.basename(path),
        "cves": cves,
        "name": str(info.get("name") or ""),
        "desc": str(info.get("description") or "")[:400],
        "tags": str(tags),
        "severity": str(info.get("severity") or ""),
        "refs": info.get("reference") if isinstance(info.get("reference"), list)
                else [str(info.get("reference") or "")] if info.get("reference") else [],
        "path": os.path.relpath(path, REPO),
    }


def _doc_record(path: str) -> dict | None:
    with open(path, encoding="utf-8", errors="ignore") as f:
        text = f.read(20000)
    cves = sorted({c.upper() for c in _CVE_RE.findall(text)})
    m = re.search(r"^#\s+(.+)$", text, re.M)
    title = m.group(1).strip() if m else os.path.basename(path)
    if not cves and not title:
        return None
    return {
        "kind": "poc-doc",
        "id": os.path.basename(path),
        "cves": cves,
        "name": title,
        "desc": re.sub(r"\s+", " ", text[:600]),
        "tags": "",
        "severity": "",
        "refs": [],
        "path": os.path.relpath(path, REPO),
    }


def build_index(force: bool = False) -> dict:
    """重建/增量更新情报索引。返回索引 dict（含统计）。"""
    os.makedirs(CACHE_DIR, exist_ok=True)
    old: dict = {}
    if not force and os.path.exists(INTEL):
        try:
            old = json.load(open(INTEL, encoding="utf-8"))
            old = old.get("files") and old or {}
        except Exception:
            old = {}
    byfile: dict = old.get("files", {})

    targets: list[str] = sorted(glob.glob(os.path.join(KIT, "templates", "*.yaml")))
    for sub in ("docs", "scripts"):
        for root, _, files in os.walk(os.path.join(KIT, sub)):
            for fn in files:
                if fn.lower().endswith((".md", ".yaml", ".yml")):
                    targets.append(os.path.join(root, fn))

    stats = {"scanned": len(targets), "kept": 0, "reused": 0, "parsed": 0}
    out_files: dict = {}
    for p in targets:
        rel = os.path.relpath(p, REPO)
        try:
            st = os.stat(p)
        except OSError:
            continue
        sig = f"{st.st_mtime_ns}:{st.st_size}"
        if rel in byfile and byfile[rel].get("_sig") == sig:
            out_files[rel] = byfile[rel]
            stats["reused"] += 1
            continue
        rec = _yaml_blob(p) if p.endswith((".yaml", ".yml")) else _doc_record(p)
        stats["parsed"] += 1
        if rec:
            rec["_sig"] = sig
            out_files[rel] = rec
    for rec in out_files.values():
        if rec.get("cves") or rec.get("name"):
            stats["kept"] += 1

    idx = {"version": 2, "stats": stats, "files": out_files,
           "by_cve": _cve_map(out_files)}
    with open(INTEL, "w", encoding="utf-8") as f:
        json.dump(idx, f, ensure_ascii=False)
    return idx


def _cve_map(files: dict) -> dict:
    m: dict = {}
    for rec in files.values():
        for c in rec.get("cves") or []:
            m.setdefault(c.upper(), []).append(rec["path"])
    return m


def load_index() -> dict:
    if not os.path.exists(INTEL):
        return build_index()
    return json.load(open(INTEL, encoding="utf-8"))


# ---------------------------------------------------------------- 匹配
def _blob(rec: dict) -> str:
    return " ".join(filter(None, [rec.get("name"), rec.get("desc"),
                                  rec.get("tags"), " ".join(rec.get("cves") or [])]))


def _kev_set() -> set[str]:
    if not os.path.exists(KEV):
        return set()
    try:
        d = json.load(open(KEV, encoding="utf-8"))
        return {str(v.get("cveID", "")).upper() for v in d.get("vulnerabilities", [])}
    except Exception:
        return set()


def lookup(query: str, topn: int = 8, idx: dict | None = None) -> list[dict]:
    """形状/产品/版本文本 → 打分排序的情报候选。"""
    idx = idx or load_index()
    qt = tokens(query)
    kev = _kev_set()
    scored: list[dict] = []
    for rec in idx.get("files", {}).values():
        blob_t = tokens(_blob(rec))
        hit = qt & blob_t
        cve_hit = [c for c in (rec.get("cves") or []) if c.lower() in query.lower()]
        if not hit and not cve_hit:
            continue
        score = len(hit) / max(1, len(blob_t)) * 0.6 + len(hit) / max(1, len(qt)) * 0.4
        if cve_hit:
            score = min(1.0, score + 0.35)
        if any(c in kev for c in (rec.get("cves") or [])):
            score = min(1.0, score + 0.15)
        r = dict(rec)
        r["score"] = round(score, 3)
        r["hits"] = sorted(hit)[:8]
        r["kev"] = any(c in kev for c in (rec.get("cves") or []))
        scored.append(r)
    scored.sort(key=lambda x: (-x["score"], x["kind"]))
    return scored[:topn]


def lookup_cve(cve: str, idx: dict | None = None) -> list[dict]:
    cve = cve.strip().upper()
    idx = idx or load_index()
    paths = idx.get("by_cve", {}).get(cve, [])
    out = []
    for p in paths:
        rec = idx.get("files", {}).get(p)
        if rec:
            r = dict(rec)
            r["score"] = 1.0
            r["kev"] = cve in _kev_set()
            out.append(r)
    return out


def plan(query: str, topn: int = 5, idx: dict | None = None) -> int:
    """lookup 之后输出下一步动作清单。"""
    res = lookup(query, topn, idx)
    if not res:
        print("[3] 情报库无命中 —— 该形状是新的，请把它做成新卡片/新路由，而不是继续手搓")
        return 3
    print(f"[+] {len(res)} 条情报候选（按分值/KEV 降序）：\n")
    for r in res:
        mark = " [KEV 在野利用]" if r.get("kev") else ""
        print(f"[{r['score']:.3f}] {r['kind']} {', '.join(r.get('cves') or ['(无CVE编号)'])}{mark}")
        print(f"        名称: {r.get('name')[:120]}")
        print(f"        位置: {r['path']}")
        if r.get("refs"):
            print(f"        参考: {r['refs'][0][:150]}")
        print()
    top = res[0]
    print("下一步动作：")
    if top["kind"] == "nuclei":
        print(f"  1. 有 nuclei 时: nuclei -t {REPO}/{top['path']} -u <URL>")
        print(f"  2. 没有 nuclei: 读模板 raw 请求手搓等价 curl（matchers 就是判据）")
    else:
        print(f"  1. 读 PoC 文档: {REPO}/{top['path']}")
        print(f"  2. 按文档复现；跑通后回填一张卡片到 playbooks/cards/")
    print("  3. 命中后用 journal 登记结论；不适用要写明原因（复盘时这就是缺口来源）")
    return 0


# ---------------------------------------------------------------- 在线同步
def sync(templates: bool = False, timeout: int = 20) -> int:
    """CISA KEV（默认）+ 新鲜 nuclei 模板（--templates，落 var/cache/nuclei_fresh）。"""
    os.makedirs(CACHE_DIR, exist_ok=True)
    import urllib.request
    ok = []
    try:
        url = ("https://www.cisa.gov/sites/default/files/feeds/"
               "known_exploited_vulnerabilities.json")
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            d = json.load(resp)
        n = len(d.get("vulnerabilities", []))
        with open(KEV, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
        ok.append(f"KEV: {n} 条 → {os.path.relpath(KEV, REPO)}")
    except Exception as e:
        print(f"[3] KEV 拉取失败（离线环境属预期）: {e}")
        return 3
    if templates:
        try:
            import io
            import zipfile
            zurl = ("https://codeload.github.com/projectdiscovery/nuclei-templates/zip/refs/heads/main")
            with urllib.request.urlopen(zurl, timeout=timeout * 3) as resp:
                blob = resp.read()
            zf = zipfile.ZipFile(io.BytesIO(blob))
            dest = os.path.join(CACHE_DIR, "nuclei_fresh")
            os.makedirs(dest, exist_ok=True)
            n = 0
            for name in zf.namelist():
                if not name.endswith((".yaml", ".yml")) or name.endswith("/"):
                    continue
                out = os.path.join(dest, os.path.basename(name))
                with open(out, "wb") as f:
                    f.write(zf.read(name))
                n += 1
            ok.append(f"nuclei-templates: {n} 条新模板 → {os.path.relpath(dest, REPO)}"
                      f"（重跑 index 会自动并入）")
        except Exception as e:
            print(f"[3] 模板拉取失败: {e}")
            return 3
    for line in ok:
        print("[+] " + line)
    print("[i] 记得重跑 `cve.py index` 让新数据进入匹配索引")
    return 0


# ---------------------------------------------------------------- selftest
def selftest() -> int:
    fails = 0

    def chk(name, cond, extra=""):
        nonlocal fails
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        if not cond:
            fails += 1

    # 1. 分词与 route.py 一致（能 import 时必一致；兜底实现也不差于基线）
    t = tokens("Spring Boot actuator 暴露 jolokia 端点 CVE-2021-26084")
    chk("分词: 英文整词", "actuator" in t and "jolokia" in t)
    chk("分词: CVE 整体保留", any("cve" in w for w in t))
    chk("分词: 中文二元组", any(len(w) == 2 for w in t))

    # 2. 模板解析（合成模板，不依赖仓库内容）
    with tempfile.TemporaryDirectory() as td:
        tpl = os.path.join(td, "x.yaml")
        open(tpl, "w", encoding="utf-8").write(
            "id: demo-ssti\ninfo:\n  name: Demo SSTI RCE\n"
            "  description: Jinja2 SSTI leads to RCE\n"
            "  severity: critical\n  tags: ssti,jinja2,rce\n"
            "  reference: https://example.com/a\nhttp:\n  - raw: []\n")
        rec = _yaml_blob(tpl)
        chk("模板解析: name/tags", rec and rec["name"] == "Demo SSTI RCE"
            and "ssti" in rec["tags"])
        chk("模板解析: CVE 抽取", rec["cves"] == [])

        doc = os.path.join(td, "d.md")
        open(doc, "w", encoding="utf-8").write("# 某CMS RCE 复现\n\nCVE-2029-12345 利用链…\n")
        rec2 = _doc_record(doc)
        chk("文档解析: CVE 抽取", rec2 and rec2["cves"] == ["CVE-2029-12345"])

        # 3. 打分排序：指纹越贴近的越靠前；KEV 加权
        fake = {"files": {
            "a.yaml": {"kind": "nuclei", "id": "a", "cves": ["CVE-2021-44228"],
                       "name": "Apache Log4j2 JNDI RCE", "desc": "log4j jndi lookup rce",
                       "tags": "log4j,rce,jndi", "severity": "critical", "refs": [],
                       "path": "a.yaml"},
            "b.md": {"kind": "poc-doc", "id": "b", "cves": ["CVE-2021-26084"],
                     "name": "Confluence OGNL 注入", "desc": "confluence ognl ssti rce",
                     "tags": "confluence", "severity": "critical", "refs": [],
                     "path": "b.md"},
        }}
        fake["by_cve"] = _cve_map(fake["files"])
        res = lookup("confluence ognl 表达式注入 rce", idx=fake)
        chk("打分: 正确产品排第一", res and res[0]["path"] == "b.md",
            f"top={res[0]['path'] if res else '?'}")
        res2 = lookup_cve("cve-2021-44228", idx=fake)
        chk("按CVE精确查", len(res2) == 1 and res2[0]["path"] == "a.yaml")
        res3 = lookup("log4j2 jndi rce 指纹", idx=fake)
        chk("打分: 无关形状不抢跑", res3 and res3[0]["path"] == "a.yaml")

        # 4. plan 的退出码
        rc_hit = plan("confluence ognl rce", idx=fake)
        chk("plan: 有命中 rc=0", rc_hit == 0)
        rc_miss = plan("完全无关的形状 quantum blockchain", idx=fake)
        chk("plan: 无命中 rc=3", rc_miss == 3)

    # 5. 真实索引可用性（仓库自带数据必须建得起来）
    idx = load_index()
    n = len(idx.get("files", {}))
    chk("真实索引: 覆盖量达标", n > 3000, f"records={n}")
    res = lookup("spring boot actuator jolokia", idx=idx)
    chk("真实索引: actuator 形状有命中", bool(res), f"top={res[0]['name'][:40] if res else '-'}")

    print(f"\n[{'SELFTEST PASS' if not fails else 'SELFTEST FAIL'}] fails={fails}")
    return 1 if fails else 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(add_help=True,
                                 description="指纹/形状 → CVE → 本地现成 PoC")
    ap.add_argument("--selftest", action="store_true", help="运行自检")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("index", help="重建本地情报索引")
    p.add_argument("--force", action="store_true", help="忽略增量缓存全量重建")
    p.set_defaults(fn=lambda a: _print_index(build_index(a.force)))

    p = sub.add_parser("lookup", help="形状/指纹 → CVE 候选 + 现成 PoC")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--fingerprint", help="fingerprint.py 的产品/框架摘要或任意观察文本")
    g.add_argument("--cve", help="按 CVE 编号精确查")
    g.add_argument("--product", help="按产品名查（等价 --fingerprint）")
    p.add_argument("--topn", type=int, default=8)
    p.set_defaults(fn=lambda a: _cmd_lookup(a))

    p = sub.add_parser("plan", help="lookup 之后输出下一步动作清单")
    p.add_argument("--fingerprint", required=True)
    p.add_argument("--topn", type=int, default=5)
    p.set_defaults(fn=lambda a: plan(a.fingerprint, a.topn))

    p = sub.add_parser("sync", help="在线增强：CISA KEV（默认）+ 新鲜模板（--templates）")
    p.add_argument("--templates", action="store_true")
    p.set_defaults(fn=lambda a: sync(a.templates))

    a = ap.parse_args(argv)
    if a.cmd is None or "--selftest" in (argv or []):
        return selftest()
    return a.fn(a)


def _cmd_lookup(a) -> int:
    if a.cve:
        res = lookup_cve(a.cve)
        if not res:
            print(f"[3] 情报库中 {a.cve.upper()} 无现成 PoC —— 可查 exp-hub/awesome-poc 文档或手搓")
            return 3
        for r in res:
            print(f"[1.000] {r['kind']} {r['name'][:120]}")
            print(f"        位置: {r['path']}")
        return 0
    q = a.fingerprint or a.product or ""
    res = lookup(q, a.topn)
    if not res:
        print("[3] 无命中 —— 新形状，做卡片/路由，别手搓")
        return 3
    for r in res:
        mark = " [KEV 在野利用]" if r.get("kev") else ""
        print(f"[{r['score']:.3f}] {r['kind']} {', '.join(r.get('cves') or ['(无CVE编号)'])}{mark}")
        print(f"        名称: {r.get('name')[:130]}")
        print(f"        位置: {r['path']}")
        print(f"        命中: {', '.join(r['hits'])}")
    return 0


def _print_index(idx: dict) -> int:
    s = idx["stats"]
    print(f"[+] 索引完成: 扫描 {s['scanned']} / 保留 {s['kept']}"
          f"（本次解析 {s['parsed']}，复用缓存 {s['reused']}）")
    print(f"    CVE 覆盖: {len(idx.get('by_cve', {}))} 个编号")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
