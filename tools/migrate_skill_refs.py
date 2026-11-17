#!/usr/bin/env python3
"""把 skills/*/references/*.md 迁移成 deskb 专题笔记（docs/），并生成 idx 索引。

动机（2026-11-17 架构收敛）：上游 2.0 删掉 skills/ 间接层，把纪律内联进系统提示。
但本仓库 skills/ 下的 references 不是纪律条文，而是**知识资产**（pydash 路径语义、
SSTI 15 引擎矩阵、WAF payload 矩阵…），prompts.py 里 0 覆盖。
直接删 = 能力空洞。正确做法：知识进 deskb 检索通道（与 1049 篇 WP / 67 张卡同一入口），
纪律进系统提示。本脚本只做搬迁，不改内容。
"""
from __future__ import annotations

import os
import re
import shutil

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILLS = os.path.join(REPO, "skills")
DOCS = os.path.join(REPO, "tools", "deskb_data", "docs")


def topic_name(skill: str, fname: str) -> str:
    stem = fname[:-3]
    mapping = {
        "battle-recipes": "CTF实战配方",
        "cipher-attacks": "密码原语攻击路线",
        "cipher-triage": "密码黑盒分诊",
        "client-reversing": "客户端逆向",
        "numeric-abuse": "数值滥用checklist",
        "ssti-matrix": "SSTI指纹与payload矩阵",
        "auth-gateway-runtime": "认证网关与运行时",
        "blind-rce-exfil": "无回显RCE外带",
        "noshell-exec-semantics": "无shell执行语义",
        "route-encoding-bypass": "路由编码绕过",
        "version-cve-reflex": "版本指纹到CVE",
        "encoding-bypass-payloads": "WAF编码绕过payload",
        "http-protocol-bypass": "WAF协议层绕过",
        "parameter-bypass": "WAF参数层绕过",
        "payload-mutation": "Payload变形",
    }
    return mapping.get(stem, stem)


def main() -> int:
    os.makedirs(DOCS, exist_ok=True)
    moved = []
    for skill in sorted(os.listdir(SKILLS)):
        refdir = os.path.join(SKILLS, skill, "references")
        if not os.path.isdir(refdir):
            continue
        for fn in sorted(os.listdir(refdir)):
            if not fn.endswith(".md"):
                continue
            src = os.path.join(refdir, fn)
            topic = topic_name(skill, fn)
            dst = os.path.join(DOCS, topic + ".md")
            body = open(src, encoding="utf-8").read()
            header = (
                f"> 来源: skills/{skill}/references/{fn}（2026-11-17 迁入 deskb 知识通道）\n"
                f"> 检索: `deskb.py doc {topic}`\n\n"
            )
            with open(dst, "w", encoding="utf-8") as f:
                f.write(header + body)
            moved.append((f"{skill}/{fn}", topic))
    for src, topic in moved:
        print(f"  {src:52} → docs/{topic}.md")
    print(f"\n[OK] 迁移 {len(moved)} 篇专题笔记")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
