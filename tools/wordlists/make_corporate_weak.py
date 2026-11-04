#!/usr/bin/env python3
"""make_corporate_weak —— 生成企业/内网主题弱口令模式词表。

定位:字典储备是时间问题,不是技术问题。企业 CTF/内网弱口令高度模式化:
  {主题词}@{年份}、{词}#{词}!{年份}、{词}@123、leet+特殊符+年份、
  经典变体(P@ssword 单 s 这类会漏在通用表外的形态)。
本脚本按模式展开生成,输出 corporate_weak.txt(提交入仓库的可复现词表;
改词表请改本脚本再重新生成,不要手编)。

用法: python3 make_corporate_weak.py [-o corporate_weak.txt]
"""
from __future__ import annotations

import argparse
import itertools

# 主题词库:角色/系统/OA 厂商/安全词(现实世界词汇,非题目特定)
ROLES = ["admin", "administrator", "root", "system", "sysadmin", "manager",
         "operator", "user", "test", "guest", "super", "boss",
         "devops", "monitor", "ops", "sre", "audit", "backup", "service"]
OAS = ["oa", "office", "weaver", "ecology", "landray", "seeyon", "tongda",
       "eoffice", "dingding", "feishu", "portal"]
SEC = ["secure", "security", "pass", "password", "passwd", "login",
       "auth", "key", "secret", "private", "internal", "corp", "company",
       "prod", "production", "server", "data", "vpn", "mail", "hr", "it"]
YEARS = [str(y) for y in range(2018, 2027)]
TAILS = ["", "!", "@", "#", "123", "123456", "@123", "@123456", "2023", "2024"]
SEPS = ["@", "#", "!", ".", "_", "-", ""]

CLASSICS = [
    # 通用经典弱口令(含常见"漏网"变体:单 s、大小写、加尾巴)
    "P@ssword", "p@ssword", "P@ssword1", "P@ssword123", "P@ssword@123",
    "Passw0rd", "Passw0rd!", "password1", "password123", "Password123",
    "Password@123", "password@123", "admin123", "admin123456", "Admin123",
    "Admin@123", "Admin@123456", "admin@123", "admin@123456",
    "administrator123", "Administrator@123", "root123", "Root@123",
    "Aa@123456", "Aa123456", "aA123456!", "1qaz@WSX", "1qaz2wsx",
    "qwer1234", "Qwer@1234", "abcd1234", "Abcd@1234", "abc123456",
    "123456a", "123456aA", "12345678a", "P@ssw0rd", "P@ssw0rd!",
    "test123", "Test@123", "user123", "User@123", "system123",
    "System@123", "admin888", "admin666", "letmein123", "welcome123",
    "Welcome@123", "changeme123", "Changeme@123", "init123", "Init@123",
    # 2024-11 增补(系统通用弱口令 base 的常见漏网形态)
    "1QAZ2wsx", "123qwe!@#", "123qweA", "Qwerty123", "Qwerty@123",
    "Passw0rd@123", "P@ssword2023", "P@ssword2024", "Admin2023", "Admin2024",
    "Admin!@#123", "Root!@#123", "Ops@123456", "Devops@123", "Monitor@123",
    "Zhang@123", "zhang123456", "Jump@123", "jump123", "!@#$%^",
    # 字母+重复/顺延数字的懒人形态(低权限账号高发)
    "a1111111", "a123456", "a1234567", "a000000", "q111111", "q1111111",
    "q123456", "z1111111", "z123456", "w123456", "x123456", "c123456",
    "p123456", "o123456", "i123456", "u123456", "y123456", "t123456",
    "e123456", "r123456", "d123456", "f123456", "g123456", "h123456",
    "j123456", "k123456", "l123456", "m123456", "n123456", "b123456",
    "v123456", "s123456", "aa123456", "aa111111", "abc12345678",
]


def variants(word: str):
    return {word, word.capitalize(), word.upper()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--out", default="corporate_weak.txt")
    ap.add_argument("--themes", help="运行时收割的主题词(逗号分隔:站名/公司名/产品词),并入模式展开")
    args = ap.parse_args()

    theme_words = [w.strip().lower() for w in (args.themes or "").split(",") if w.strip()]
    pool = sorted(set().union(*(variants(w) for w in ROLES + OAS + SEC + theme_words)))
    out = set(CLASSICS)

    # 模式1:{词}{分隔符}{年份}[{尾巴}]
    for w, s, y in itertools.product(pool, SEPS, YEARS):
        for tail in ("", "!", "@"):
            cand = f"{w}{s}{y}{tail}"
            if len(cand) >= 8:
                out.add(cand)

    # 模式2:{词}{分隔符}{短数字}
    for w, s in itertools.product(pool, SEPS):
        for num in ("123", "1234", "123456", "888", "666", "000", "111"):
            out.add(f"{w}{s}{num}")

    # 模式3:{词1}#{词2}!{年份}(复合形态,如 prod#Secure!2023)
    for w1, w2 in itertools.product(
            ["prod", "Prod", "admin", "Admin", "sys", "Sys", "oa", "OA",
             "corp", "Corp", "core", "Core"],
            ["secure", "Secure", "SECURE", "safe", "Safe", "pass", "Pass"]):
        for y in ("", "2022", "2023", "2024", "2025"):
            out.add(f"{w1}#{w2}!{y}")
            out.add(f"{w1}@{w2}!{y}")

    words = sorted(out)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write("\n".join(words) + "\n")
    print(f"生成 {len(words)} 条 -> {args.out}")
    # 自检:确保已知经典形态在内
    for must in ["P@ssword", "Weaver@2023", "Prod#Secure!2023", "Admin@123",
                 "weaver@2023", "prod#Secure!2023"]:
        assert must in words, f"缺 {must}"
    print("自检 PASS(P@ssword / Weaver@2023 / Prod#Secure!2023 等经典形态全覆盖)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
