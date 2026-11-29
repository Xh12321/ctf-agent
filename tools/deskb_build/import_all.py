"""Des-CTF-Knowledge → ctf-agent 全量导入器

分层设计（关键：保证做题速度不受影响）：

  层 1  核心（启动即加载，~1.7 MB）
        techniques.json / atoms.json / traps.json / payload.md
        → 参与每次检索，0.26 秒量级

  层 2  参考（按需加载，~5.7 MB）
        docs/       12 篇技术文章 + .idx.md 章节索引
        scripts/    110 个解题脚本 + 脚本索引
        meta/       SKILL.md / AI-SEARCH-INDEX.md / README / DATA-QUALITY
        → 仅 `deskb.py doc` / `deskb.py script` 时读

  层 3  原文（按需扫，~33 MB）
        wp/         1049 篇 WP 全文 + 质量分
        wp_index.json  1049 条 frontmatter 索引（3.8 MB，可直接 grep 不读正文）
        → 仅 `deskb.py wp` 时按索引定位，需 `--read` 才读正文
"""
import json
import os
import re
import shutil
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))

DOC_FILES = [
    "SQL.md", "SQL.idx.md",
    "命令执行.md", "命令执行.idx.md",
    "文件上传漏洞.md", "文件上传漏洞.idx.md",
    "文件包含.md", "文件包含.idx.md",
    "SSRF漏洞.md", "SSRF漏洞.idx.md",
    "PHP反序列化漏洞总结.md", "PHP反序列化漏洞总结.idx.md",
    "php代码审计.md", "php代码审计.idx.md",
    "JWT.md", "JWT.idx.md",
    "SSTI.md", "SSTI.idx.md",
    "图片隐写.md", "图片隐写.idx.md",
    "音频隐写.md", "音频隐写.idx.md",
    "压缩包总结.md", "压缩包总结.idx.md",
    "PAYLOAD-CHEATSHEET.md",
]
META_FILES = ["SKILL.md", "AI-SEARCH-INDEX.md", "README.md", "DATA-QUALITY.md",
              "CONTRIBUTING-DATA.md", "CHANGELOG.md"]

IMG_RE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
FENCE_RE = re.compile(r"^```", re.M)


def quality_of(text: str) -> tuple[int, list[str]]:
    """质量打分（与 check_quality.py 同口径）。"""
    issues = []
    score = 100
    if len(FENCE_RE.findall(text)) % 2:
        score -= 25
        issues.append("代码围栏不配对")
    blocks = re.findall(r"```[^\n]*\n(.*?)```", text, re.S)
    long_lines = sum(1 for b in blocks for ln in b.split("\n") if len(ln) > 300)
    if blocks:
        ratio = long_lines / max(1, len(blocks))
        if ratio > 0.5:
            score -= 40
            issues.append("代码换行疑似压平")
        elif ratio > 0.2:
            score -= 20
            issues.append("部分代码行长异常")
    imgs = len(IMG_RE.findall(text))
    if imgs:
        score -= min(20, imgs * 2)
        issues.append(f"{imgs}处图片引用失效")
    if len(text) < 800:
        score -= 30
        issues.append("正文过短")
    return max(0, score), issues


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else ""
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "data")
    if not src or not os.path.isdir(src):
        print("用法: import_all.py <Des-CTF-Knowledge 根目录> [输出目录]")
        return 1
    os.makedirs(out, exist_ok=True)

    # ---------- 层 1：核心结构化数据 ----------
    t = json.load(open(os.path.join(src, "techniques/techniques.json"), encoding="utf-8"))
    cards = t.get("techniques", [])
    _write(os.path.join(out, "techniques.json"),
           {"coverage": t.get("coverage", {}), "techniques": cards})

    a = json.load(open(os.path.join(src, "techniques/atoms.json"), encoding="utf-8"))
    atoms = a.get("atoms", [])
    _write(os.path.join(out, "atoms.json"), {"atoms": atoms})

    tr = json.load(open(os.path.join(src, "traps/traps.json"), encoding="utf-8"))
    _write(os.path.join(out, "traps.json"), {
        "generated_from": tr.get("generated_from"),
        "total_attempts": tr.get("total_attempts"),
        "by_stage": tr.get("by_stage"),
        "signals": tr.get("signals", []),
    })

    p = os.path.join(src, "PAYLOAD-CHEATSHEET.md")
    if os.path.exists(p):
        shutil.copyfile(p, os.path.join(out, "payload.md"))

    # ---------- 层 2：技术文章 / 脚本 / 元信息 ----------
    docdir = os.path.join(out, "docs")
    os.makedirs(docdir, exist_ok=True)
    ndoc = 0
    for f in DOC_FILES:
        fp = os.path.join(src, f)
        if os.path.exists(fp):
            shutil.copyfile(fp, os.path.join(docdir, f))
            ndoc += 1

    metadir = os.path.join(out, "meta")
    os.makedirs(metadir, exist_ok=True)
    nmeta = 0
    for f in META_FILES:
        fp = os.path.join(src, f)
        if os.path.exists(fp):
            shutil.copyfile(fp, os.path.join(metadir, f))
            nmeta += 1

    # 脚本：只收 py/js/sh，跳过二进制（pdf/jpg/enc）
    scr_src = os.path.join(src, "CTF常用脚本及工具")
    scr_dir = os.path.join(out, "scripts")
    nscr = 0
    if os.path.isdir(scr_src):
        for r, _ds, fs in os.walk(scr_src):
            for f in fs:
                if not f.endswith((".py", ".js", ".sh", ".md", ".txt")):
                    continue
                sp = os.path.join(r, f)
                rel = os.path.relpath(sp, scr_src)
                dp = os.path.join(scr_dir, rel)
                os.makedirs(os.path.dirname(dp), exist_ok=True)
                shutil.copyfile(sp, dp)
                nscr += 1

    # ---------- 层 3：WP 全文 + 索引 ----------
    art = os.path.join(src, "CTF大赛WP集合", "articles")
    wpdir = os.path.join(out, "wp")
    os.makedirs(wpdir, exist_ok=True)
    index = {}
    nwp = 0
    if os.path.isdir(art):
        try:
            import yaml
        except ImportError:
            yaml = None
        for f in sorted(os.listdir(art)):
            if not f.endswith(".md"):
                continue
            sp = os.path.join(art, f)
            raw = open(sp, "rb").read()
            txt = raw.decode("utf-8", "replace")
            sc, iss = quality_of(txt)
            # 复制原文
            shutil.copyfile(sp, os.path.join(wpdir, f))
            nwp += 1
            # 解析 frontmatter 建索引
            fm = {}
            if yaml and raw.startswith(b"---\n"):
                e = raw.find(b"\n---\n", 4)
                if e > 0:
                    try:
                        fm = yaml.safe_load(raw[4:e + 1].decode("utf-8", "replace")) or {}
                    except Exception:
                        fm = {}
            index[f] = {
                "title": str(fm.get("title") or "")[:200],
                "contest": str(fm.get("contest_normalized") or fm.get("contest") or "")[:120],
                "year": str(fm.get("contest_year") or fm.get("year") or "")[:8],
                "category": str(fm.get("category") or "")[:40],
                "subcategory": str(fm.get("subcategory_guess") or fm.get("subcategory") or "")[:60],
                "one_liner": str(fm.get("one_liner") or "")[:300],
                "attack_chain": [str(x)[:200] for x in (fm.get("attack_chain") or [])][:12],
                "lesson": str(fm.get("lesson") or "")[:400],
                "quality": sc,
                "issues": iss,
                "bytes": len(raw),
            }
    _write(os.path.join(out, "wp_index.json"), index)

    # ---------- 汇总 ----------
    def sz(p):
        if os.path.isfile(p):
            return os.path.getsize(p)
        return sum(os.path.getsize(os.path.join(r, f))
                   for r, _d, fs in os.walk(p) for f in fs)

    rows = [
        ("层1 核心", [
            ("techniques.json", sz(os.path.join(out, "techniques.json"))),
            ("atoms.json", sz(os.path.join(out, "atoms.json"))),
            ("traps.json", sz(os.path.join(out, "traps.json"))),
            ("payload.md", sz(os.path.join(out, "payload.md"))),
        ]),
        ("层2 参考", [
            (f"docs/ ({ndoc} 文件)", sz(docdir)),
            (f"scripts/ ({nscr} 文件)", sz(scr_dir)),
            (f"meta/ ({nmeta} 文件)", sz(metadir)),
        ]),
        ("层3 原文", [
            (f"wp/ ({nwp} 篇)", sz(wpdir)),
            ("wp_index.json", sz(os.path.join(out, "wp_index.json"))),
        ]),
    ]
    total = 0
    for layer, items in rows:
        sub = sum(v for _k, v in items)
        total += sub
        print(f"\n{layer}  ({sub/1024/1024:.2f} MB)")
        for k, v in items:
            print(f"    {k:26} {v/1024:9.1f} KB")
    print(f"\n{'合计':<12} {total/1024/1024:.2f} MB")
    print(f"{'卡片/原子/陷阱':<12} {len(cards)} / {len(atoms)} / "
          f"{len(tr.get('signals', []))} 组")
    good = sum(1 for v in index.values() if v["quality"] >= 85)
    print(f"{'WP 质量':<12} 良好 {good} / 一般 {len(index)-good}")
    return 0


def _write(p, obj):
    with open(p, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, separators=(",", ":"))


if __name__ == "__main__":
    sys.exit(main())
