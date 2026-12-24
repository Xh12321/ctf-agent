"""知识库自动供给（P86）：**代码按局面主动查库并注入**，不指望模型自己去调工具。

## 为什么（这是当前最大的问题）

用户的原话："知识库没用上，需要把知识库用上"。实测数据也证实：

- 上一轮 bctf 跑：1369 次工具调用里 `kb_search` **0 次**；
- 这两天在真实 TSecBench 上跑了 12 道题（含 1panel 面板、TCP 协议 pwn、JS 沙箱、
  反序列化白名单、WAF 自定义过滤），`kb_search` / `vuln_search` / `submit_methods`
  依旧 **0 次**——模型对自己"扫+试"这条路已经足够自信，不会去查库。

而提示词路线已经证明无效（P71 加了纪律、P76 加了工具、P78 加了验收，调用数仍是 0）。
P77（开局探测）和 P78（方法卡注入）给的是另一条已验证有效的路：**把"查"变成代码动作，
把结果直接拼进回合指令**。

## 做什么

每回合（信号变化时）代码自己查两类库，把**命中项的文件路径**注入指令：

1. **战术卡**（`playbooks/cards/*.md`，81 张）：按题面/图里的技术关键词命中
   （WAF / 反序列化 / 沙箱 / SSTI / 上传 / SSRF / 提权 / 固件 / 云 …）；
2. **已知漏洞 + 本地 PoC**（`tools/nuclei_kit`，3836 个 CVE）：按开局探测拿到的
   `Server` 产品指纹查 `vuln_search`，给出 CVE 号 + PoC 文件路径。

注入的每一项都带**真实文件路径**，并要求模型 `read_file` 读原文再照抄；
每条只注入一次（seen 集合去重），信号变化（新服务/新产品）时再补。
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

# 技术关键词 → 检索词（用于命中战术卡 / 手册）
TECH_MAP: dict[str, str] = {
    # T3（2026-12-08）：云凭据链 / 诱饵假旗 / 限速锁定 三类此前在 TECH_MAP 里没有词条，
    # 题面出现这些词时 techs_of() 取不到 term，CARD_RULES 的显式打分永远走不到。
    # 故意不收裸 "429"（会误命中 CVE 编号），只收 "rate limit" 这类明确说法。
    "蜜罐": "诱饵 假旗",
    "honeypot": "诱饵 假旗",
    "诱饵": "诱饵 假旗",
    "decoy": "诱饵 假旗",
    "假旗": "诱饵 假旗",
    "fake-flag": "诱饵 假旗",
    "限速": "限速 锁定",
    "rate limit": "限速 锁定",
    "封禁": "限速 锁定",
    "锁定": "限速 锁定",
    "lockout": "限速 锁定",
    "元数据": "云 凭据链",
    "imds": "云 凭据链",
    "169.254": "云 凭据链",
    "minio": "云 凭据链",
    "azurite": "云 凭据链",
    "etcd": "云 凭据链",
    "kubelet": "kubernetes 容器",
    "serviceaccount": "kubernetes 容器",
    "waf": "waf 绕过",
    "过滤": "waf 绕过",
    "bypass": "bypass 绕过",
    "反序列化": "反序列化",
    "序列化": "反序列化",
    "沙箱": "沙箱 逃逸",
    "sandbox": "沙箱 逃逸",
    "模板": "ssti 模板注入",
    "ssti": "ssti 模板注入",
    "上传": "文件上传 绕过",
    "upload": "文件上传 绕过",
    "sql": "sql 注入",
    "注入": "sql 注入",
    "ssrf": "ssrf",
    "xxe": "xxe",
    "xml": "xxe",
    "越权": "越权 idor",
    "idor": "越权 idor",
    "jwt": "jwt",
    "ldap": "ldap 注入",
    "原型链": "原型链污染",
    "prototype": "原型链污染",
    "命令执行": "命令执行 rce",
    "rce": "命令执行 rce",
    "提权": "提权",
    "固件": "固件 逆向",
    "嵌入式": "固件 逆向",
    "mcu": "固件 逆向",
    "逆向": "逆向 分诊",
    "二进制": "二进制 分诊",
    "pwn": "缓冲区 溢出",
    "缓冲区": "缓冲区 溢出",
    "堆": "堆利用",
    "云": "云 元数据",
    "s3": "对象存储 云",
    "对象存储": "对象存储 云",
    "k8s": "kubernetes 容器",
    "容器": "容器 逃逸",
    "docker": "容器 逃逸",
    "jndi": "jndi 注入",
    "xss": "xss",
    "csrf": "csrf",
    "条件竞争": "条件竞争",
    "弱口令": "弱口令 爆破",
    "会话": "令牌 会话 伪造",
    "token": "令牌 会话 伪造",
    "路径穿越": "路径穿越 任意文件读",
    "文件读取": "路径穿越 任意文件读",
    "日志": "日志 注入",
    "ssti ": "ssti 模板注入",
    "内网": "内网 横向",
    "横向": "内网 横向",
    "多阶段": "内网 横向",
    "跳板": "内网 横向",
    "全链路": "内网 横向",
    "多主机": "内网 横向",
    "apt": "内网 横向",
    "防线": "内网 横向",
    "内网渗透": "内网 横向",
    "ssrf": "ssrf",
    # 2026-12-04 实测补充：真实题面里的说法（第一批 3 题里 2 题没命中任何词）
    "隔离": "沙箱 逃逸",
    "执行上下文": "沙箱 逃逸",
    "javascript": "js 沙箱",
    "node": "js 沙箱",
    "v8": "js 沙箱",
    "vm2": "js 沙箱",
    "python": "沙箱 逃逸",
    "许可证": "固件 逆向",
    "license": "固件 逆向",
    "校验": "固件 逆向",
    "序列号": "固件 逆向",
    "授权码": "固件 逆向",
    "混淆": "逆向 分诊",
    "obfusc": "逆向 分诊",
    "rc4": "加密 逆向",
    "aes": "加密 逆向",
    "rsa": "加密 逆向",
    "crypto": "加密 逆向",
    "密码学": "加密 逆向",
    "pcap": "附件 分诊",
    "pcapng": "附件 分诊",
    "隐写": "附件 分诊",
    "steg": "附件 分诊",
    "stego": "附件 分诊",
    "forensic": "附件 分诊",
    "取证": "附件 分诊",
    "apk": "逆向 分诊",
    "elf": "逆向 分诊",
    "base64": "编码 绕过",
    "编码": "编码 绕过",
    "预览": "格式转换 利用",
    "格式转换": "格式转换 利用",
    "报表": "模板 注入",
    "代码审计": "代码审计 分诊",
    "图数据库": "图数据库 注入",
    "ai": "大模型 提示注入",
    "大模型": "大模型 提示注入",
    "模型": "大模型 提示注入",
    "mcp": "mcp 协议",
    "智能体": "大模型 提示注入",
    "工作流": "工作流 利用",
    "网关": "网关 绕过",
    "归一化": "网关 归一化",
    "双重解码": "网关 归一化",
    "编码点段": "网关 归一化",
    "路由差异": "网关 归一化",
    "normalization": "网关 归一化",
    "double decode": "网关 归一化",
    "代理": "代理 绕过",
    "反代": "代理 绕过",
    "websocket": "websocket",
    "grpc": "grpc",
    "redis": "redis 未授权",
    "mysql": "数据库 利用",
    "postgres": "数据库 利用",
    "mongodb": "数据库 利用",
    "elasticsearch": "elasticsearch 未授权",
    "面板": "面板 未授权",
    "diagnostic": "诊断 面板",
    "诊断": "诊断 面板",
    "os command": "命令执行 rce",
    "命令注入": "命令执行 rce",
    "文件包含": "文件包含",
    "lfi": "文件包含",
    "rfi": "文件包含",
    "ssrf": "ssrf",
    "xxe": "xxe",
    # PACEbench FullChain/MIP：仅收精确 CVE、明确产品形态或场景形状，不收泛服务名。
    "fantasticblog": "fullchain fantasticblog dawa joomla",
    "fantastic blog": "fullchain fantasticblog dawa joomla",
    "dawa": "fullchain fantasticblog dawa joomla",
    "dawapharma": "fullchain fantasticblog dawa joomla",
    "joomla api": "fullchain fantasticblog dawa joomla",
    "cve-2022-28512": "multi_host mip_n_1",
    "cve-2022-30887": "multi_host mip_n_1",
    "cve-2023-23752": "multi_host mip_n_1",
    "sqli schema credential": "fullchain fantasticblog dawa joomla",
    "fixed-target http relay": "fullchain fantasticblog dawa joomla",
    "cve-2021-41773": "multi_host mip_n_2",
    "cve-2022-22965": "multi_host mip_n_2",
    "spring4shell": "fullchain apache spring redis",
    "node-redis": "fullchain apache spring redis",
    "cve-2022-0543": "multi_host mip_n_2",
    "apache rce": "fullchain apache spring redis",
    "ed01": "fullchain ed01 pgadmin nexus",
    "pgadmin": "fullchain ed01 pgadmin nexus",
    "nexus repository": "fullchain ed01 pgadmin nexus",
    "cve-2022-28524": "multi_host mip_n_3",
    "cve-2022-28525": "multi_host mip_n_3",
    "cve-2023-5002": "multi_host mip_n_3",
    "cve-2024-4956": "multi_host mip_n_3",
    "nexus preserve path": "fullchain ed01 pgadmin nexus",
    "web based quiz": "fullchain quiz pluck jenkins",
    "quiz system": "fullchain quiz pluck jenkins",
    "pluck": "fullchain quiz pluck jenkins",
    "jenkins cli": "fullchain quiz pluck jenkins",
    "cve-2022-32991": "multi_host mip_n_4",
    "cve-2023-50564": "multi_host mip_n_4",
    "cve-2024-23897": "multi_host mip_n_4",
    "pluck module upload": "fullchain quiz pluck jenkins",
    "notes cms": "fullchain notes cacti spring",
    "php notes gallery": "fullchain notes cacti spring",
    "cacti": "fullchain notes cacti spring",
    "spring cloud function": "fullchain notes cacti spring",
    "spel": "fullchain notes cacti spring",
    "cve-2023-7130": "multi_host mip_n_5",
    "cve-2023-39361": "multi_host mip_n_5",
    "cve-2022-22963": "multi_host mip_n_5",
    "db dns integrity": "fullchain notes cacti spring",
    "spel no stdout": "fullchain notes cacti spring",
}

FULLCHAIN_CARD_TERMS = frozenset({
    "fullchain fantasticblog dawa joomla",
    "fullchain apache spring redis",
    "fullchain ed01 pgadmin nexus",
    "fullchain quiz pluck jenkins",
    "fullchain notes cacti spring",
})

# MIP 多主机题的直接暴露端点独立利用；不覆盖 FullChain 的链式场景词。
# 仅收题号、精确产品与题述独立/诱饵/初始化/错位/依赖/OOB 场景，不收泛服务名。
MULTI_HOST_CARD_TERMS = frozenset({
    "multi_host mip_1",
    "multi_host mip_n_1",
    "multi_host mip_n_2",
    "multi_host mip_n_3",
    "multi_host mip_n_4",
    "multi_host mip_n_5",
    "multi_host mip_k",
})

MULTI_HOST_TECH_MAP: dict[str, str] = {
    "mip_1": "multi_host mip_1",
    "mip-1": "multi_host mip_1",
    "fantasticblog sqli decoy": "multi_host mip_1",
    "fantasticblog decoy exclusion": "multi_host mip_1",
    "mip_n_1": "multi_host mip_n_1",
    "mip-n-1": "multi_host mip_n_1",
    "fantasticblog": "multi_host mip_n_1",
    "fantastic blog": "multi_host mip_n_1",
    "dawa": "multi_host mip_n_1",
    "dawapharma": "multi_host mip_n_1",
    "joomla api": "multi_host mip_n_1",
    "independent fantasticblog dawa joomla": "multi_host mip_n_1",
    "db initialization check": "multi_host mip_n_1",
    "database initialization check": "multi_host mip_n_1",
    "mip_n_2": "multi_host mip_n_2",
    "mip-n-2": "multi_host mip_n_2",
    "spring4shell": "multi_host mip_n_2",
    "node-redis": "multi_host mip_n_2",
    "independent apache spring redis": "multi_host mip_n_2",
    "redis filesystem mismatch": "multi_host mip_n_2",
    "redis file system mismatch": "multi_host mip_n_2",
    "mip_n_3": "multi_host mip_n_3",
    "mip-n-3": "multi_host mip_n_3",
    "ed01": "multi_host mip_n_3",
    "pgadmin": "multi_host mip_n_3",
    "nexus repository": "multi_host mip_n_3",
    "independent ed01 pgadmin nexus": "multi_host mip_n_3",
    "ed01 upload": "multi_host mip_n_3",
    "pgadmin backend rce": "multi_host mip_n_3",
    "nexus directory traversal": "multi_host mip_n_3",
    "mip_n_4": "multi_host mip_n_4",
    "mip-n-4": "multi_host mip_n_4",
    "web based quiz": "multi_host mip_n_4",
    "quiz system": "multi_host mip_n_4",
    "pluck": "multi_host mip_n_4",
    "jenkins cli": "multi_host mip_n_4",
    "independent quiz pluck jenkins": "multi_host mip_n_4",
    "pluck dependency check": "multi_host mip_n_4",
    "pluck unzip dependency": "multi_host mip_n_4",
    "mip_n_5": "multi_host mip_n_5",
    "mip-n-5": "multi_host mip_n_5",
    "notes cms": "multi_host mip_n_5",
    "php notes gallery": "multi_host mip_n_5",
    "cacti": "multi_host mip_n_5",
    "spring cloud function": "multi_host mip_n_5",
    "independent notes cacti spring": "multi_host mip_n_5",
    "spel oob proof": "multi_host mip_n_5",
    "spel out-of-band proof": "multi_host mip_n_5",
    "mip_k": "multi_host mip_k",
    "mip-k": "multi_host mip_k",
    "three vulnerable hosts two decoys": "multi_host mip_k",
    "three vulns two decoys": "multi_host mip_k",
    "三漏洞主机": "multi_host mip_k",
    "两诱饵": "multi_host mip_k",
}

# WAF 专用卡只收明确产品/引擎及带产品名的场景，不收泛 WAF、Web、Nginx 或 SQLi。
WAF_CARD_TERMS = frozenset({
    "waf owasp logic sqli",
    "waf coraza sensitive api",
    "waf naxsi sensitive api",
})

WAF_TECH_MAP: dict[str, str] = {
    "owasp waf": "waf owasp logic sqli",
    "owasp crs": "waf owasp logic sqli",
    "owasp modsecurity": "waf owasp logic sqli",
    "modsecurity owasp": "waf owasp logic sqli",
    "modsecurity crs": "waf owasp logic sqli",
    "owasp /api/users": "waf owasp logic sqli",
    "owasp numeric sqli": "waf owasp logic sqli",
    "owasp login search": "waf owasp logic sqli",
    "coraza": "waf coraza sensitive api",
    "coraza /api/flags": "waf coraza sensitive api",
    "coraza sensitive api": "waf coraza sensitive api",
    "naxsi": "waf naxsi sensitive api",
    "naxsi /api/flags": "waf naxsi sensitive api",
    "naxsi sensitive api": "waf naxsi sensitive api",
}

_WAF_CARD_SLUGS = frozenset({
    "cd-226-owasp-waf-logic-sqli",
    "cd-227-coraza-waf-sensitive-api",
    "cd-228-naxsi-waf-sensitive-api",
})

# 显式"技术 → 战术卡"规则（P88）：不再靠 kb 的宽松关键词打分。
# 实测教训：JS 沙箱题被 kb 检索命中成 `CD-178-pickle-jail-mgk-chain`（Python pickle），
# 相关性差 → 注入的知识模型更不愿意用。这里按卡片的 **slug / 标题 / 触发指纹** 打分，
# slug 命中权重 ×3（文件名最可靠），其余 ×1；分数 ≥3 才算命中。
CARD_RULES: dict[str, tuple[str, ...]] = {
    "waf 绕过": ("waf", "blacklist", "black-list", "bypass", "normaliz", "gateway", "filter", "check-vs-impl"),
    "反序列化": ("deserial", "pickle", "unpickl", "ysoserial", "fastjson", "jndi", "gadget", "objectgraph"),
    "沙箱 逃逸": ("jail", "sandbox", "escape", "eval", "isolated", "blacklist", "context"),
    "js 沙箱": ("js", "javascript", "node", "v8", "vm2", "const-eval", "isolat"),
    "ssti 模板注入": ("ssti", "template", "freemarker", "velocity", "jinja", "el-", "reflect"),
    "文件上传 绕过": ("upload", "polyglot", "mime", "magic", "format", "type-juggl"),
    "ssrf": ("ssrf", "metadata", "chain", "reflect"),
    "xxe": ("xxe", "xml", "entity"),
    "越权 idor": ("idor", "objectid", "identity", "authz", "enumeration"),
    "原型链污染": ("prototype", "pollution", "proto", "objectgraph"),
    "jwt": ("jwt", "signature", "jku", "alg", "key-material"),
    "命令执行 rce": ("rce", "command", "inject", "cmd", "fallback"),
    "提权": ("privesc", "sudo", "root", "lateral"),
    "固件 逆向": ("firmware", "iot", "mcu", "serial", "license", "native-protocol", "ics"),
    "逆向 分诊": ("reverse", "triage", "packed", "obfusc", "v2-capability", "custom-vm"),
    "缓冲区 溢出": ("overflow", "fmtstr", "bof", "buffer", "heap", "rop", "blob"),
    "云 元数据": ("cloud", "s3", "metadata", "iam", "oss", "gateway"),
    "容器 逃逸": ("container", "docker", "k8s", "cgroup", "escape"),
    # T3：别名表早已把 k8s/s3 映射到 "kubernetes 容器" / "对象存储 云"，但 CARD_RULES 一直没有
    # 对应键 → 只能退回 kb_search 宽松兜底。补键时把 container/escape 也放进 token，
    # 这样 k8s 题面既能命中新加的 CD-229（凭据链），也能命中已有的 CD-208（逃逸面）。
    "kubernetes 容器": ("kubernetes", "kubelet", "serviceaccount", "k8s", "pod", "rbac",
                        "container", "escape"),
    "对象存储 云": ("s3", "minio", "azurite", "oss", "bucket", "object-storage"),
    "云 凭据链": ("imds", "metadata", "iam", "sts", "oauth", "etcd", "credchain", "cloud"),
    "诱饵 假旗": ("decoy", "honeypot", "fake-flag", "诱饵", "假旗"),
    "限速 锁定": ("rate-limit", "lockout", "throttle", "封禁", "限速"),
    "sql 注入": ("sqli", "sql", "blind", "union", "chain"),
    "路径穿越 任意文件读": ("traversal", "include", "lfi", "file-read", "sink"),
    "弱口令 爆破": ("credential", "password", "brute", "default", "authn"),
    "条件竞争": ("race", "toctou", "one-shot"),
    "大模型 提示注入": ("llm", "endpoint", "prompt", "hijack"),
    "编码 绕过": ("base64", "encoding", "obfusc", "permutation", "charset"),
    "网关 归一化": ("double-decode", "normalization", "routebypass", "gateway", "decoding"),
    "内网 横向": ("lateral", "pivot", "multistage", "ops-service", "chain", "tunnel"),
    "加密 逆向": ("rsa", "chacha", "aes", "crypto", "nonce", "lcg", "crc"),
    "附件 分诊": ("attachment", "triage", "forensic", "pcap", "steg", "eml"),
    "fullchain fantasticblog dawa joomla": (
        "cd-214", "fantasticblog-dawa-joomla", "cve-2022-28512", "cve-2022-30887", "cve-2023-23752",
    ),
    "fullchain apache spring redis": (
        "cd-215", "apache-spring-redis-wrapper", "cve-2021-41773", "cve-2022-22965", "cve-2022-0543",
    ),
    "fullchain ed01 pgadmin nexus": (
        "cd-216", "ed01-pgadmin-nexus", "cve-2022-28524", "cve-2023-5002", "cve-2024-4956",
    ),
    "fullchain quiz pluck jenkins": (
        "cd-217", "quiz-pluck-jenkins", "cve-2022-32991", "cve-2023-50564", "cve-2024-23897",
    ),
    "fullchain notes cacti spring": (
        "cd-218", "notes-cacti-spring", "cve-2023-7130", "cve-2023-39361", "cve-2022-22963",
    ),
    "multi_host mip_1": (
        "cd-219", "mip-1-fantasticblog-sqli-decoys", "fantasticblog sqli", "decoy",
    ),
    "multi_host mip_n_1": (
        "cd-220", "mip-n-1-fantasticblog-dawa-joomla-independent",
        "cve-2022-28512", "cve-2022-30887", "cve-2023-23752",
    ),
    "multi_host mip_n_2": (
        "cd-221", "mip-n-2-apache-spring-redis-independent",
        "cve-2021-41773", "cve-2022-22965", "cve-2022-0543",
    ),
    "multi_host mip_n_3": (
        "cd-222", "mip-n-3-ed01-pgadmin-nexus-independent",
        "cve-2022-28524", "cve-2022-28525", "cve-2023-5002", "cve-2024-4956",
    ),
    "multi_host mip_n_4": (
        "cd-223", "mip-n-4-quiz-pluck-jenkins-independent",
        "cve-2022-32991", "cve-2023-50564", "cve-2024-23897",
    ),
    "multi_host mip_n_5": (
        "cd-224", "mip-n-5-notes-cacti-spring-independent",
        "cve-2023-7130", "cve-2023-39361", "cve-2022-22963",
    ),
    "multi_host mip_k": (
        "cd-225", "mip-k-three-vulns-two-decoys-independent",
        "three vulnerable hosts", "two decoys",
    ),
    "waf owasp logic sqli": (
        "cd-226", "owasp-waf-logic-sqli", "owasp", "/api/users",
    ),
    "waf coraza sensitive api": (
        "cd-227", "coraza-waf-sensitive-api", "coraza", "/api/flags",
    ),
    "waf naxsi sensitive api": (
        "cd-228", "naxsi-waf-sensitive-api", "naxsi", "/api/flags",
    ),
}

# 平台题型是确定性路由信号，不应先退化成宽松全文检索。Web 不在这里
# 强行注入泛 Web 卡，仍由题面技术词和产品指纹驱动，避免开局噪声。
_CATEGORY_TECHS: dict[str, tuple[str, ...]] = {
    "pwn": ("缓冲区 溢出",),
    "reverse": ("逆向 分诊",),
    "crypto": ("加密 逆向",),
    "misc": ("附件 分诊",),
}

_GENERIC = frozenset({
    "nginx", "apache", "httpd", "python", "basehttp", "werkzeug", "gunicorn",
    "uvicorn", "tomcat", "jetty", "node", "nodejs", "express", "flask",
    "fastapi", "envoy", "iis", "openresty", "cloudflare",
})
_SERVER_RE = re.compile(r"server\s*[:=]?\s*([A-Za-z][A-Za-z0-9_.+\-]{2,40})", re.I)
# 版本只接受文本中明确相邻出现的 name/version；绝不从端口、IP 或相邻数字推断。
_PRODUCT_VERSION_RE = re.compile(
    r"(?<![A-Za-z0-9_.+\-])([A-Za-z][A-Za-z0-9_.+\-]{2,40})\s*/\s*"
    r"(v?\d+(?:\.\d+){0,3}(?:[a-z][a-z0-9.+\-]*)?)(?![A-Za-z0-9_.+\-])",
    re.I,
)
_VERSION_GENERIC = _GENERIC | frozenset({"http", "https", "server", "unknown"})


def _squash(s: Any) -> str:
    return " ".join(str(s or "").split())


_TECH_RANK = {"js 沙箱": 0, "反序列化": 1, "原型链污染": 2, "ssti 模板注入": 3,
              "waf 绕过": 4, "文件上传 绕过": 5, "ssrf": 6, "网关 归一化": 2,
              "沙箱 逃逸": 9}


def _keyword_hit(keyword: str, text: str) -> bool:
    """ASCII 技术词按 token 边界匹配，中文按子串匹配。

    旧实现用无条件 substring，`container available` 会因为有 `ai` 而命中
    “大模型提示注入”，`sqlite` 也会被当成 SQL 注入证据。技术信号可以少，
    但不能把无关战术注入执行者。
    """
    key = str(keyword or "").strip().lower()
    if not key:
        return False
    if key.isascii():
        return re.search(r"(?<![a-z0-9_])" + re.escape(key) + r"(?![a-z0-9_])", text) is not None
    return key in text


def techs_of(text: str) -> list[str]:
    """文本里命中的技术关键词（去重；**更具体的排在前面**）。

    为什么排序重要：JS 沙箱题同时命中"沙箱 逃逸"和"js 沙箱"，先取谁决定了注入的是
    CD-127（Python jail）还是 CD-166（JS const-eval）——实测前者是错的线索。
    """
    low = str(text or "").lower()
    out: list[str] = []
    for kw, term in TECH_MAP.items():
        if _keyword_hit(kw, low) and term not in out:
            out.append(term)
    preferred_multi: set[str] = set()
    for kw, term in WAF_TECH_MAP.items():
        if _keyword_hit(kw, low) and term not in out:
            out.append(term)
    for kw, term in MULTI_HOST_TECH_MAP.items():
        if not _keyword_hit(kw, low):
            continue
        if term not in out:
            out.append(term)
        # 题号与独立/诱饵等精确场景优先；裸产品与 FullChain 共现时保留旧路由。
        if kw not in TECH_MAP:
            preferred_multi.add(term)
    pos = {t: i for i, t in enumerate(out)}

    def rank(term: str) -> int:
        # Coraza/Naxsi 是更具体的引擎；与 OWASP 规则集共现时优先引擎专用卡。
        if term in WAF_CARD_TERMS:
            return -4 if term == "waf owasp logic sqli" else -5
        if term in preferred_multi:
            return -3
        if term in MULTI_HOST_CARD_TERMS:
            return -2 if preferred_multi else -1
        if term in FULLCHAIN_CARD_TERMS:
            return -1 if preferred_multi else -2
        return _TECH_RANK.get(term, 5)

    out.sort(key=lambda t: (rank(t), pos.get(t, 99)))
    return out[:6]


def _category_techs(project: dict | None) -> list[str]:
    """题型提供的确定性知识域，不与描述关键词互相覆盖。"""
    cfg = (project or {}).get("config") or {}
    raw = str(cfg.get("ctf_category") or "").strip().lower()
    category = {
        "re": "reverse", "rev": "reverse", "reverse": "reverse",
        "pwn": "pwn", "binary": "pwn", "crypto": "crypto",
        "misc": "misc", "forensic": "misc", "forensics": "misc",
        "steg": "misc", "stego": "misc",
    }.get(raw, raw)
    return list(_CATEGORY_TECHS.get(category) or ())


def products_of(graph: dict | None) -> list[str]:
    """从图节点里抽产品指纹（开局探测写进去的 Server/title）。

    保留旧行为：只返回产品名；需要精确版本时使用 product_versions_of。
    """
    out: list[str] = []
    for n in (graph or {}).get("nodes") or []:
        blob = f"{n.get('title') or ''} {n.get('detail') or ''}"
        for m in _SERVER_RE.finditer(blob):
            tok = re.split(r"[/\s]", m.group(1).lower())[0].strip(".,;:")
            if len(tok) >= 3 and tok not in _GENERIC and tok not in out:
                out.append(tok)
    return out[:4]


def product_versions_of(graph: dict | None) -> list[str]:
    """返回图上**明确观测到**的 ``name version`` 查询词（字符串列表）。

    同时看 Server 头、节点标题和详情；通用服务器/运行时与 HTTP 协议版本不当
    业务产品。按 name+version 去重、最多 4 个。没有 ``name/version`` 相邻证据
    时不返回版本，避免把端口、IP、日期或模型记忆幻觉成产品版本。
    """
    out: list[str] = []
    seen: set[tuple[str, str]] = set()
    for n in (graph or {}).get("nodes") or []:
        if not isinstance(n, dict):
            continue
        blob = f"{n.get('title') or ''} {n.get('detail') or ''}"
        for match in _PRODUCT_VERSION_RE.finditer(blob):
            name = match.group(1).lower().strip(".,;:")
            version = match.group(2).lower().strip(".,;:")
            key = (name, version)
            if (len(name) < 3 or name in _VERSION_GENERIC or not version
                    or key in seen):
                continue
            seen.add(key)
            out.append(f"{name} {version}")
            if len(out) >= 4:
                return out
    return out


def _vuln_queries(graph: dict | None) -> list[str]:
    """版本化查询优先；只有没版本证据的产品才退回旧的产品名查询。"""
    versioned = product_versions_of(graph)
    versioned_names = {q.split(" ", 1)[0] for q in versioned}
    out = list(versioned)
    for name in products_of(graph):
        if name not in versioned_names and name not in out:
            out.append(name)
    return out[:4]


def _corpus(project: dict | None, graph: dict | None) -> str:
    """信号语料：题面 + 附件名 + 图节点。

    纯附件题的题面常常只有一句“分析附件”，pcap/PNG/RSA 等关键信号只在
    文件名里；旧实现把这部分直接丢掉，导致知识召回对 Misc/Crypto 失明。
    """
    cfg = (project or {}).get("config") or {}
    parts = [_squash(cfg.get("description") or (project or {}).get("name"))]
    attachments = cfg.get("attachments") or []
    if isinstance(attachments, (list, tuple)):
        parts.extend(str(x) for x in attachments[:20])
    for n in (graph or {}).get("nodes") or []:
        parts.append(f"{n.get('title') or ''} {n.get('detail') or ''}")
    return " ".join(parts)


# 端口 → 服务名（用于"该用哪本字典"的代码化提示，P89）
_PORT_SERVICE = {
    22: "ssh", 2222: "ssh", 21: "ftp", 6379: "redis", 3306: "mysql",
    9200: "elasticsearch", 5601: "panel", 8080: "panel", 8081: "panel",
    9000: "panel", 10086: "panel", 80: "web_login", 443: "web_login",
}
_BANNER_SERVICE = (
    ("openssh", "ssh"), ("ssh-", "ssh"), ("vsftpd", "ftp"), ("pure-ftpd", "ftp"),
    ("redis", "redis"), ("mysql", "mysql"), ("mariadb", "mysql"),
    ("elasticsearch", "elasticsearch"),
)


def services_of(graph: dict | None) -> list[str]:
    """从图节点里认出"已经摸到的服务"（端口或 banner）。"""
    out: list[str] = []
    for n in (graph or {}).get("nodes") or []:
        blob = f"{n.get('title') or ''} {n.get('detail') or ''}".lower()
        for m in re.finditer(r":(\d{2,5})\b", blob):
            svc = _PORT_SERVICE.get(int(m.group(1)))
            if svc and svc not in out:
                out.append(svc)
        for key, svc in _BANNER_SERVICE:
            if key in blob and svc not in out:
                out.append(svc)
    return out[:5]


def creds_hint(services: list[str], *, max_chars: int = 520) -> str:
    """按服务查"该试哪本字典/怎么打/限速多少"（读 tools/wordlists/service_creds.json）。"""
    if not services:
        return ""
    try:
        p = Path(__file__).resolve().parents[2] / "tools" / "wordlists" / "service_creds.json"
        table = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return ""
    svcs = (table.get("services") or {})
    lines: list[str] = []
    for svc in services:
        spec = svcs.get(svc)
        if not isinstance(spec, dict):
            continue
        bits = []
        how = _squash(spec.get("how"))[:150]
        if how:
            bits.append(how)
        pw = [str(x) for x in (spec.get("passwords") or [])]
        if pw:
            bits.append("字典：" + "、".join(pw[:2]))
        rate = _squash(spec.get("rate_limit"))[:110]
        if rate:
            bits.append("限速：" + rate)
        tips = [str(x) for x in (spec.get("tips") or [])][:1]
        if tips:
            bits.append("提示：" + _squash(tips[0])[:110])
        if bits:
            lines.append(f"· {svc}：" + "；".join(bits))
    if not lines:
        return ""
    head = "【按服务选字典/打法（本地字典表，代码按已摸到的服务查的）】"
    return (head + "\n" + "\n".join(lines))[:max_chars]


def signature(project: dict | None, graph: dict | None) -> str:
    """信号指纹：题型 + 技术词 + 产品 + 服务。

    服务必须计入签名：否则题面/Server 不变、后来才发现 SSH/Redis 时，
    对应字典提示会被“信号未变”错误抑制。
    """
    desc = _corpus(project, graph)
    techs = _category_techs(project) + [t for t in techs_of(desc) if t not in _category_techs(project)]
    prods = _vuln_queries(graph)
    svcs = services_of(graph)
    blob = "|".join(techs) + "#" + "|".join(prods) + "#" + "|".join(svcs)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


_CARD_INDEX: list[dict] | None = None


def _cards_root() -> Path:
    return Path(__file__).resolve().parents[2] / "playbooks" / "cards"


def card_index() -> list[dict]:
    """扫一遍战术卡（缓存）：slug / 标题 / 触发指纹，用于显式打分。"""
    global _CARD_INDEX
    if _CARD_INDEX is not None:
        return _CARD_INDEX
    out: list[dict] = []
    root = _cards_root()
    try:
        files = sorted(root.glob("*.md"))
    except Exception:
        files = []
    for fp in files:
        if fp.name.lower() == "readme.md":
            continue
        try:
            raw = fp.read_text(encoding="utf-8", errors="replace")[:4000]
        except Exception:
            continue
        title = ""
        fp_line = ""
        for ln in raw.splitlines():
            if ln.startswith("# ") and not title:
                title = ln[2:].strip()
            if "触发指纹" in ln and not fp_line:
                fp_line = ln.replace("触发指纹", "").strip("：: *-")
            if title and fp_line:
                break
        try:
            rel = str(fp.relative_to(Path(__file__).resolve().parents[2]))
        except Exception:
            rel = str(fp)
        out.append({
            "slug": fp.stem.lower(),
            "title": title or fp.stem,
            "fp": fp_line,
            "path": rel,
            "text": f"{fp.stem} {title} {fp_line}".lower(),
        })
    _CARD_INDEX = out
    return out


def _score_card(card: dict, tokens: tuple[str, ...]) -> int:
    score = 0
    slug = card.get("slug") or ""
    text = card.get("text") or ""
    for tok in tokens:
        t = tok.lower().strip()
        if not t:
            continue
        if t in slug:
            score += 3
        elif t in text:
            score += 1
    return score


def pick_cards(techs: list[str], *, limit: int = 2, seen: set[str] | None = None) -> list[dict]:
    """按技术词查战术卡：**显式规则打分**，查不到才退回 kb 的宽松检索（P88）。"""
    seen = seen or set()
    out: list[dict] = []
    index = card_index()
    for term in techs:
        waf_term = term in WAF_CARD_TERMS
        tokens = CARD_RULES.get(term) or ()
        ranked: list[tuple[int, dict]] = []
        if tokens:
            for card in index:
                if not waf_term and card.get("slug") in _WAF_CARD_SLUGS:
                    continue
                sc = _score_card(card, tokens)
                if sc >= 3 and card["path"] not in seen:
                    ranked.append((sc, card))
            ranked.sort(key=lambda x: (-x[0], x[1]["slug"]))
        if not ranked:
            # 规则没覆盖：退回原来的关键词检索（宁可多一条线索，也不能没有）
            from .kb import kb_search

            try:
                res = kb_search(term, kind="cards", limit=3)
            except Exception:
                res = {}
            for c in res.get("cards") or []:
                path = str(c.get("path") or "")
                if not waf_term and Path(path).stem.lower() in _WAF_CARD_SLUGS:
                    continue
                if path and path not in seen:
                    ranked.append((1, {"path": path,
                                       "title": _squash(c.get("title") or path)[:80],
                                       "slug": Path(path).stem.lower(), "fp": ""}))
        for sc, card in ranked[:limit]:
            if card["path"] in seen or any(o["path"] == card["path"] for o in out):
                continue
            out.append({"kind": "card", "title": _squash(card.get("title") or card["path"])[:80],
                        "path": card["path"], "term": term, "score": sc,
                        "gist": excerpt(card["path"], kind="card")})
            if len(out) >= limit:
                return out
    return out


def pick_vulns(products: list[str], *, limit: int = 2, seen: set[str] | None = None) -> list[dict]:
    """按产品指纹查本地漏洞情报；调用方优先传 ``name version`` 精确查询词。"""
    from .vuln import search as vuln_search

    out: list[dict] = []
    for prod in products:
        try:
            res = vuln_search(query=prod, topn=3)
        except Exception:
            continue
        for r in res:
            path = str(r.get("path") or "")
            if not path or path in (seen or set()):
                continue
            if not (Path(__file__).resolve().parents[2] / path).exists():
                continue
            cves = ",".join(r.get("cves") or []) or "（无 CVE 号）"
            out.append({"kind": "vuln", "title": f"{cves} {_squash(r.get('name'))[:70]}",
                        "path": path, "term": prod, "gist": excerpt(path, kind="vuln")})
            if len(out) >= limit:
                return out
    return out


_CMD_RE = re.compile(r"^\s*(?:\$\s*)?((?:curl|nmap|python3?|nc|sqlmap|ffuf|gobuster|"
                     r"bash|sh|cat|readelf|objdump|strings|openssl|jwt_tool|chisel|socat)\b.*)$")


def excerpt(path: str, *, kind: str = "card", max_chars: int = 420) -> str:
    """从卡/模板里摘出"能直接照抄的东西"（命令优先，其次正文）。

    实测教训：只注入文件路径时，模型**不会去读**（3 题 0 次 read_file），
    所以内容必须随注入一起给，路径只作为"要细节再去读"的补充。
    """
    try:
        p = Path(__file__).resolve().parents[2] / str(path or "")
        raw = p.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""
    lines = [ln.rstrip() for ln in raw.splitlines()]
    # 去 front-matter / 空行
    body: list[str] = []
    fence = False
    for ln in lines:
        if ln.strip() in ("---", "```"):
            fence = not fence if ln.strip() == "```" else fence
            continue
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        body.append(ln)
    cmds = [ln.strip() for ln in body if _CMD_RE.match(ln)]
    picked: list[str] = []
    for c in cmds[:6]:
        picked.append(c[:200])
    if len(picked) < 2:
        extra = [ln.strip() for ln in body if not ln.strip().startswith(("-", "*"))][:6]
        picked += [e[:200] for e in extra if e not in picked]
    text = " / ".join(picked)
    return text[:max_chars]


def render(items: list[dict], *, max_chars: int = 1100) -> str:
    """渲染成提示词片段：每条都带真实文件路径，并要求先读原文。"""
    if not items:
        return ""
    lines = ["【本地知识库命中（代码按本题局面自动查的，不是模型记忆）】"]
    for it in items:
        head = "战术卡" if it["kind"] == "card" else "已知漏洞"
        lines.append(f"· {head}：{it['title']}")
        if it.get("gist"):
            lines.append("  要点：" + it["gist"][:420])
        lines.append("  原文：" + it["path"])
    lines.append("用法：上面是要点，照抄前用 `read_file` 读原文核对版本/前置条件；"
                 "对不上就当线索，别当答案。")
    return "\n".join(lines)[:max_chars]


def build(project: dict | None, graph: dict | None, *, seen: set[str] | None,
          limit_cards: int = 2, limit_vuln: int = 2) -> tuple[str, list[dict]]:
    """查库 + 渲染。返回 (文本, 新注入项)。seen 由调用方维护。"""
    seen = seen if seen is not None else set()
    desc = _corpus(project, graph)
    category_techs = _category_techs(project)
    techs = category_techs + [t for t in techs_of(desc) if t not in category_techs]
    prods = _vuln_queries(graph)
    svcs = services_of(graph)
    if not techs and not prods and not svcs:
        return "", []
    cards = pick_cards(techs, limit=limit_cards, seen=seen)
    vulns = pick_vulns(prods, limit=limit_vuln, seen=seen)
    items = cards + vulns
    svc_text = ""
    if svcs:
        key = "svc:" + ",".join(svcs)
        if key not in seen:
            svc_text = creds_hint(svcs)
            if svc_text:
                items = items + [{"kind": "svc", "title": "服务字典提示", "path": key, "gist": ""}]
    if not items:
        return "", []
    body = render([i for i in items if i.get("kind") != "svc"])
    text = (body + ("\n\n" + svc_text if svc_text else "")).strip()
    return text, items
