"""检测 WP 正文质量：代码块是否被压平、图片是否丢失

Des 的 SKILL.md 声称「100% 图片被移除、57% 代码块换行被压平」。
这里用可量化指标验证，并按质量分级，供 deskb 检索时降权。
"""
import json
import os
import re
import sys

SRC = sys.argv[1] if len(sys.argv) > 1 else ""
if not SRC or not os.path.isdir(SRC):
    print("用法: check_quality.py <Des-CTF-Knowledge 根目录>")
    sys.exit(1)

ART = os.path.join(SRC, "CTF大赛WP集合", "articles")
IMG_RE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
FENCE_RE = re.compile(r"^```", re.M)


def analyze(path):
    """返回 (质量分, 问题列表)。分数 0-100，越高越好。"""
    txt = open(path, encoding="utf-8", errors="replace").read()
    issues = []
    score = 100

    # 1) 代码块配对（围栏数应为偶数）
    fences = len(FENCE_RE.findall(txt))
    if fences % 2:
        score -= 25
        issues.append("代码围栏不配对")

    # 2) 代码块内换行压平检测：找 ```...``` 内的超长单行
    blocks = re.findall(r"```[^\n]*\n(.*?)```", txt, re.S)
    long_lines = 0
    total_blocks = len(blocks)
    for b in blocks:
        for ln in b.split("\n"):
            if len(ln) > 300:
                long_lines += 1
    if total_blocks:
        ratio = long_lines / max(1, total_blocks)
        if ratio > 0.5:
            score -= 40
            issues.append(f"代码换行疑似压平({long_lines} 超长行)")
        elif ratio > 0.2:
            score -= 20
            issues.append(f"部分代码行长异常({long_lines})")

    # 3) 图片引用（指向已删除文件）
    imgs = len(IMG_RE.findall(txt))
    if imgs:
        score -= min(20, imgs * 2)
        issues.append(f"{imgs} 处图片引用失效")

    # 4) 正文长度过短（内容被截断）
    if len(txt) < 800:
        score -= 30
        issues.append("正文过短(<800 字符)")

    return max(0, score), issues


if not os.path.isdir(ART):
    print(f"WP 目录不存在: {ART}")
    sys.exit(1)

files = sorted(f for f in os.listdir(ART) if f.endswith(".md"))
print(f"检测 {len(files)} 篇 WP …\n")

results = []
for f in files:
    s, iss = analyze(os.path.join(ART, f))
    results.append({"file": f, "score": s, "issues": iss})

good = [r for r in results if r["score"] >= 85]
mid = [r for r in results if 60 <= r["score"] < 85]
bad = [r for r in results if r["score"] < 60]

print(f"质量分布：")
print(f"  良好 (>=85): {len(good):4} 篇  {len(good)/len(results)*100:5.1f}%")
print(f"  一般 (60-84): {len(mid):4} 篇  {len(mid)/len(results)*100:5.1f}%")
print(f"  较差 (<60):   {len(bad):4} 篇  {len(bad)/len(results)*100:5.1f}%")

from collections import Counter
alliss = Counter()
for r in results:
    for i in r["issues"]:
        key = re.sub(r"[\(（].*", "", i).strip()
        alliss[key] += 1
print(f"\n问题类型统计：")
for k, v in alliss.most_common():
    print(f"  {k:24} {v:4} 篇")

print(f"\n较差样例（前 5）：")
for r in bad[:5]:
    print(f"  [{r['score']:3}] {r['file'][:52]:54} {'; '.join(r['issues'])}")

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wp_quality.json")
with open(out, "w", encoding="utf-8") as f:
    json.dump({r["file"]: {"score": r["score"], "issues": r["issues"]} for r in results},
              f, ensure_ascii=False, indent=0)
print(f"\n已写入质量表: {out}")
