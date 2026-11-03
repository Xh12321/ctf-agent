#!/usr/bin/env python3
"""fingerprint.py — 开题指纹 → 攻击家族雷达（比 kbfind 更快一步）

根因(实战 run-43340):7 道靠外部知识的题里 6 道的突破口不是"挖得更深",
而是"认出这是什么"——
  · g-37 只要认出 `python_jwt==3.3.3` 就该直接命中 CVE-2022-39227,不必搜;
  · g-28 只要提取到 sink `buildConstraintViolationWithTemplate` 就该定性 EL 注入;
  · g-24 只要认出 mmh3 就该联想到通用多碰撞(Aumasson–Bernstein);
  · g-03 只要认出"前置缓存丢弃 Forwarded/Transfer-Encoding"就该想到缓存投毒。
现有 kbfind 是"关键词→行"的全文检索,需要人先想到关键词。
本工具反过来:**扫目录/文件 → 自动算指纹 → 直接给攻击族 + 对应 playbook 章节**。

用法:
  fingerprint.py <目录或文件> [...]        # 扫描并给攻击族建议
  fingerprint.py --json <dir>
  fingerprint.py --explain sha512-toch ...  # 看单条规则的判据与骨架
  fingerprint.py --rules                    # 列出全部规则
  fingerprint.py --selftest

退出码:0=有命中,1=无命中(可直接接 `|| kbfind ...`)
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Rule:
    rid: str
    family: str          # 攻击家族
    pb: str              # playbook 入口
    why: str             # 判据（人话）
    skeleton: str        # 可执行骨架提示
    files: tuple = ()    # 只看这些文件名模式（空=所有文本文件）
    pats: tuple = ()     # 任一命中
    all_pats: tuple = () # 全部命中（更严格）
    ext: tuple = ()      # 只看这些扩展名
    weight: int = 10


RULES: list[Rule] = [
    # ---------- 依赖版本 → CVE ----------
    Rule("pyjwt-333", "JWT 混淆/签名复用", "web.md §JWT",
         "依赖 python_jwt==3.3.x（<3.3.4 存在 CVE-2022-39227）",
         "用原签名 + 伪造 claims 重打包：'{\"  '+hdr+'.'+fake+'.\":\"\",\"protected\":\"'+hdr+'\",\"payload\":\"'+orig+'\",\"signature\":\"'+sig+'\"}'",
         pats=(r"python_jwt\s*==\s*3\.3\.[0-3]\b",), weight=30),
    Rule("jwt-jwk-header", "JWT jwk 注入", "web.md §JWT",
         "验证器接受 token 自带 jwk/jku/x5u",
         "先试 header 塞 jwk；若报 'header not implemented' 则该门关闭，转向算法混淆/弱密钥",
         pats=(r"\bjwks?\b", r"jku", r"x5c"), weight=8),
    Rule("spring-el", "表达式注入(EL/SpEL/OGNL)", "web.md §2 表达式注入决策树",
         "Hibernate Validator buildConstraintViolationWithTemplate 或 SpelExpressionParser 且模板含用户输入",
         "反射链绕过字符黑名单：数字用 [null,..].size()；字符用 Character.toChars 反射；回显用 Arrays.toString(stream.readAllBytes())",
         pats=(r"buildConstraintViolationWithTemplate", r"SpelExpressionParser",
               r"Ognl\.getValue", r"ExpressionParser"), weight=25),
    Rule("thymeleaf-ssti", "模板注入", "web.md §SSTI",
         "Thymeleaf/Jinja2/Twig 模板渲染不可信输入",
         "先打 7*7 判引擎，再走引擎专用 payload 表（15 引擎表在 web.md）",
         pats=(r"th:utext", r"render_template_string", r"Template\(.*\)\.render",
               r"Twig\\Environment"), weight=15),
    Rule("pickle-load", "反序列化(pickle)", "pyjail.md",
         "pickle.loads/Unpickler 处理外部数据；自定义 Unpickler 常见",
         "审计未被 die() 的 opcode：BINPERSID→persistent_load、NEXT_BUFFER、BUILD 直写 __dict__、MEMOIZE；组合成 trampoline",
         pats=(r"pickle\.loads", r"_Unpickler", r"Unpickler\(", r"__reduce__"), weight=25),
    Rule("cache-poison", "缓存投毒/请求走私", "web.md §缓存",
         "存在前置缓存且它丢弃 Forwarded/Transfer-Encoding，key=method+path",
         "构造 cache-key 与后端解析不一致的 request line：GET /victim/path /../../../post/<id>",
         pats=(r"cacheKey", r"should_cache", r"headersToRemove", r"proxy_cache",
               r"Transfer-Encoding"), weight=20),
    Rule("bloom-mmh3", "布隆过滤器碰撞", "crypto.md §哈希碰撞",
         "mmh3.hash(item, seed) + 大 m + 可插入/可检查",
         "用 Aumasson–Bernstein 通用(与 seed 无关)多碰撞：16B 对加倍成 32B；add A → check B",
         pats=(r"mmh3", r"MurmurHash", r"BloomFilter"), weight=25),
    Rule("csidh-chk", "参数注入(校验/实现不一致)", "crypto.md §参数注入",
         "自研/移植 CSIDH，允许自定义 primes 且强度检查用 len()",
         "检查 list 长度 vs set() 去重的差：重复小素数 N 次过检查，p 却极小；再用 A 当对方公钥 + 小域穷举 PBKDF2",
         pats=(r"CSIDH", r"montgomery_curve", r"isogeny"), weight=25),
    Rule("len-vs-set", "校验/实现不一致", "crypto.md §校验差",
         "同一次校验里出现 len(...) 与 set(...)/去重后的容器",
         "清单扫描：list vs set、len 与去重后不一致、re.match 只校验前缀、int vs float(NaN/-inf)",
         all_pats=(r"len\(", r"set\("), weight=18),
    Rule("popcount-bag", "背包→线性代数", "crypto.md / lattice.md §维表",
         "自定义 happiness/popcount(x & key) 型加密",
         "先证 happiness(x)==popcount(x)（等价性检验），再多次采样解超定 GF(2)/整数线性组",
         pats=(r"happiness", r"popcount", r"bit_count", r"\.bit_length\(\)"), weight=20),
    Rule("trunc-mac", "截断 MAC / 长度扩展", "crypto.md §MAC",
         "CBC-MAC 变体，按长度分支返回不同位段",
         "补齐 MSB/LSB 得完整中间块→猜中位→长度扩展 m3=m1||(m2[:16]^c1)||m2[16:]",
         pats=(r"MAC", r"cbc\.Cipher", r"verify_mac", r"VerifyMAC"), weight=12),
    Rule("spn-diff", "SPN 差分/积分", "crypto.md §SPN",
         "自研 SPN，随机/打印 S 盒，多轮",
         "DDT→Z3 搜差分特征(用乘积偏差而非和)→末轮半字节猜键；先估理论偏差再定样本量",
         pats=(r"gen_sbox", r"gen_pbox", r"round_keys", r"SBOX"), weight=22),
    Rule("ctr-custom", "CTR 流/自定义分组", "crypto.md §流",
         "自定义分组密码 + CTR，随机 nonce，ciphertext 比明文多 4 字节",
         "先做密钥/IV 派生假设网格(key=nonce 补齐/md5(nonce)/CTR=LE/BE)，再判是否需统计攻击",
         pats=(r"MODE_CTR", r"counter", r"AES\.new"), weight=12),
    Rule("ecs-mem", "ECS/引擎运行态扫描", "rev.md / radar.md",
         "flecs 等 ECS 引擎字串；程序不输出",
         "先 triage：strace 看 write 次数==0 即判定‘永不输出’→ 转静态；表+回调用 unicorn 微执行",
         pats=(r"flecs", r"ecs_progress", r"each_delegate"), weight=22),
    Rule("go-bin", "Go 二进制", "rev.md",
         "Go buildinfo / go1.x 字串 / pclntab",
         "gore.py 恢复符号；Go 优先 /proc 被动观测（ptrace 会被 SIGURG 打断）",
         pats=(r"Go BuildID", r"go1\.\d+", r"runtime\.main"), weight=10),
    Rule("flag-in-bin", "静态提取", "rev.md",
         "二进制内已含密文 + 纯算法可逆",
         "先找 win()/decrypt 调用点；key 常来自输入哈希（如 md5(moves)）",
         pats=(r"encrypted_data", r"decrypt\(", r"aes\.NewCipher"), weight=10),
    Rule("pcap-exfil", "取证：外传解码", "radar.md §文件",
         "pcap/pcapng + 配合脚本（脚本里常直接给 XOR 密钥）",
         "pcap_extract.py --field 拼流；先读脚本取密钥/编码方式，别猜",
         ext=(".pcap", ".pcapng"), weight=25),
    Rule("pyjail-banned", "沙箱逃逸(pyjail)", "pyjail.md",
         "自定义 __setattr__/__getattribute__/黑名单 + 只允许少量类",
         "先 jailprobe.py emit --expr 画能力地图；再看哪个 opcode/属性未被拦",
         pats=(r"banned", r"mgetattr", r"Smuggling contraband"), weight=20),
    # ---------- v2 回填：来自 g-33/g-16/g-06/g-19/g-22/g-05 的真实形态 ----------
    Rule("perm-group-dh", "置换/矩阵群上的 DH（不是数论题）", "crypto.md §4 / cards CD-110",
         "自定义 __mul__/__pow__ 快速幂 + 元素是 list(range(N)) 的排列",
         "循环分解求每个轮换的 DLP，再 CRT 合并；注意 hash(tuple) 跨进程不一致，必须同进程复算",
         pats=(r"def __pow__", r"def __mul__"), all_pats=(r"__mul__", r"__pow__"),
         weight=26),
    Rule("lcg-bitwise", "LCG 按比特加密/参数可拟合", "crypto.md §4 / cards CD-111",
         "LCG 类 + 每比特在两条流间选择，或输出按位与明文异或",
         "用已知明文低位拟合 (M,A,C) 模 2^k 逐层解，再由 seed=(c0-C)*A^-1 反推；别做 128bit 全参数格攻击",
         pats=(r"class LCG", r"self\.value\s*=\s*\(self\.value"), weight=24),
    Rule("partial-pem-key", "残缺私钥/部分位泄露", "cards CD-109 / tools/keyblob.py",
         "PEM/DER 大段空白或被切片泄露的密钥材料",
         "先 keyblob.py der <file> 做 ASN.1 自洽性扫描找偏移；再逐位重构 + p*q==n 自校验",
         pats=(r"str\(.*\.p\)\[::2\]", r"str\(.*\.q\)\[1::2\]",
               r"-----BEGIN RSA PRIVATE KEY-----"), weight=22),
    Rule("verilog-lock", "Verilog 钥匙-锁电路：逐级求逆", "cards CD-114",
         "top.v 里 key 经位运算链与常量比较，lock=1 放行",
         "从比较常量反向施加逆运算（XOR/取反/移位/拼接都可逆），正向仿真验证",
         ext=(".v", ".sv", ".vh"),
         pats=(r"\block\b", r"assign\s+lock", r"assign\b", r"==\s*\d+'[hdb]"), weight=22),
    Rule("chacha20-static", "ChaCha20 + 反调试：静态拿三件套", "cards CD-115",
         "二进制里出现 ChaCha20 常量或 sigaction/ptrace",
         "别运行：静态从 .data 初始化块取 key(32B)/nonce(12B)/密文，本地 pycryptodome 解",
         pats=(r"expand 32-byte k", r"chacha",), weight=20),
    Rule("rsa-fundamentals", "RSA 基础常识错用（单素数/e 异常/小因子）", "cards CD-108",
         "math.prod([getPrime(...) for _ in range(2**0)]) 之类只有一个素数的写法",
         "开题先量 n 的 bit_length 与素性，再量 e；φ(n)=n-1 可直接求 d",
         pats=(r"range\(2\*\*0\)", r"prod\(\[getPrime"), weight=20),
    Rule("custom-compression", "自制压缩/编码格式", "cards CD-124",
         "自研 crush/pack 程序 + .cz/.packed 输出",
         "先读输出文件的结构（桶/计数/下标），别逆向算法本体",
         pats=(r"crush", r"\.cz\b", r"compress",
               r"\bfopen\b.*\bwb\b", r"fwrite\("), weight=12),
    Rule("git-exposed", "部署带上了 .git", "cards CD-120",
         "静态站点存在 /.git/HEAD 或 .git/config",
         "git-dumper 拉全库 -> git fsck --lost-found 找 dangling commit 里的已删除文件",
         pats=(r"/\.git/HEAD", r"ref: refs/heads"), weight=18),
    Rule("eml-forensics", "钓鱼邮件 .eml 取证", "cards CD-122",
         "提供 .eml 附件或 MIME 多段正文",
         "email 模块解全部 part，先 base64 解码再试 rot13/反转/HTML 实体反转义",
         ext=(".eml", ".msg"), pats=(r"^From:", r"From:", r"Content-Type",
                                     r"multipart", r"boundary="), weight=14),
]

TEXT_EXT = {".py", ".go", ".java", ".js", ".ts", ".rb", ".php", ".sh", ".sage",
            ".v", ".sv", ".vh", ".eml",
            ".yml", ".yaml", ".toml", ".txt", ".md", ".cfg", ".ini", ".json",
            ".gradle", ".conf", ".c", ".cpp", ".rs", ".html", ".sql", ".mod"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "dist", "build", "target"}


def iter_text(root: Path):
    if root.is_file():
        yield root
        return
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() in TEXT_EXT or p.name in {
                "Dockerfile", "requirements.txt", "go.mod", "build.gradle",
                "package.json", "docker-compose.yml", "Makefile"}:
            yield p


def read(p: Path, limit: int = 400_000) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")[:limit]
    except Exception:
        return ""


def scan(targets: list[Path]) -> list[dict]:
    hits: list[dict] = []
    for root in targets:
        for p in iter_text(root):
            name = p.name
            ext = p.suffix.lower()
            blob = None
            for r in RULES:
                if r.ext and (ext in r.ext or any(name.startswith(e.lstrip(".")) for e in r.ext)):
                    # 扩展名规则：文件后缀对得上就算命中（有 pats 时还要内容确认一次）
                    if r.pats:
                        if blob is None:
                            blob = read(p)
                        if not any(re.search(x, blob, re.I) for x in r.pats):
                            continue
                    hits.append({"rule": r.rid, "family": r.family, "pb": r.pb,
                                 "where": str(p), "why": r.why,
                                 "skeleton": r.skeleton, "weight": r.weight})
                    continue
                if not r.pats and not r.all_pats:
                    continue
                if blob is None:
                    blob = read(p)
                ok = True
                if r.all_pats:
                    ok = all(re.search(x, blob, re.I) for x in r.all_pats)
                if ok and r.pats:
                    ok = any(re.search(x, blob, re.I) for x in r.pats)
                if ok and (r.all_pats or r.pats):
                    hits.append({"rule": r.rid, "family": r.family, "pb": r.pb,
                                 "where": str(p), "why": r.why,
                                 "skeleton": r.skeleton, "weight": r.weight})
    # 同规则多文件 → 合并
    merged: dict[str, dict] = {}
    for h in hits:
        k = h["rule"]
        if k in merged:
            merged[k]["where"] += f" , {Path(h['where']).name}"
        else:
            merged[k] = dict(h)
    return sorted(merged.values(), key=lambda x: -x["weight"])


def render(hits: list[dict]) -> str:
    if not hits:
        return ("[-] 无指纹命中 —— 直接读源码做攻击面分析，"
                "或 kbfind.py <关键词> 兜底")
    L = ["攻击家族雷达（按优先级）", "=" * 62]
    for i, h in enumerate(hits, 1):
        L.append(f"{i}. [{h['weight']:2d}] {h['family']}")
        L.append(f"   判据  : {h['why']}")
        L.append(f"   命中  : {h['where']}")
        L.append(f"   playbook: {h['pb']}")
        L.append(f"   骨架  : {h['skeleton']}")
        L.append("")
    L.append("纪律：命中 ≥2 条时，先做**能一次证伪多条**的最小实验，别按顺序硬试。")
    return "\n".join(L)


SELFTEST = {
    "requirements.txt": "uwsgi\nFlask\nrequests\npython_jwt==3.3.3\n",
    "CountryValidator.java": "constraintContext.buildConstraintViolationWithTemplate(message)\n",
    "rcache.go": 'cacheKey := method + " " + path\nheadersToRemove := [5]string{"Transfer-Encoding", "Expect", "Forwarded"}\n',
    "diffecient.py": "import mmh3\nclass BloomFilter:\n    def _add(self, item):\n        self.__digests.add(self.hash(item, i) % self.__m)\n",
    "chal.sage": "class CSIDH:\n    self.primes = set(primes)\n    security_level *= (2 * MAX_STEPS + 1)\n",
    "source.py": "def happiness(x):\n    return x - sum((x >> i) for i in range(1, x.bit_length()))\n",
}


V2_SELFTEST = {
    # g-33: 置换群上的 DH
    "perm.py": "class Permutation:\n"
               "    def __mul__(self, other):\n        return Permutation([])\n"
               "    def __pow__(self, power):\n        ctr = self\n"
               "        while power > 0:\n            power //= 2\n",
    # g-16: 双 LCG
    "enc.py": "class LCG:\n    def __next__(self):\n"
              "        self.value = (self.value * self.mult + self.add) % self.mod\n"
              "        return self.value\n",
    # g-06: 半位泄露
    "leak.py": "f.write(f'p = {str(cipher.key.p)[::2]}\\n')\n"
               "f.write(f'q = {str(cipher.key.q)[1::2]}')\n",
    # g-19: Verilog 钥匙-锁
    "top.v": "module top(input [63:0] key, output lock);\n"
             "  wire [63:0] t = {key[31:0], key[63:32]} ^ 64'hdead;\n"
             "  assign lock = (t == 64'h1234);\nendmodule\n",
    # g-05: 单素数 RSA
    "rsa.py": "n = math.prod([getPrime(1024) for _ in range(2**0)])\n"
              "e = 0x10001\nc = pow(m, e, n)\n",
}


def selftest() -> int:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for name, body in SELFTEST.items():
            (root / name).write_text(body, encoding="utf-8")
        hits = scan([root])
        fams = {h["rule"] for h in hits}
        need = {"pyjwt-333", "spring-el", "cache-poison", "bloom-mmh3",
                "csidh-chk", "popcount-bag"}
        missing = need - fams
        assert not missing, f"漏检: {missing}"
        # v2 新增规则的回归断言（来自 g-33/g-16/g-06/g-05 的真实形态）
        for name, body in V2_SELFTEST.items():
            (root / name).write_text(body, encoding="utf-8")
        hits2 = scan([root])
        fams2 = {h["rule"] for h in hits2}
        need2 = {"perm-group-dh", "lcg-bitwise", "partial-pem-key",
                 "verilog-lock", "rsa-fundamentals"}
        miss2 = need2 - fams2
        assert not miss2, f"v2 规则漏检: {miss2}"
        # 优先级：高分值规则应在前
        assert hits[0]["weight"] >= hits[-1]["weight"]
        txt = render(hits)
        assert "CVE-2022-39227" in txt or "3.3.4" in txt
        print(f"[+] selftest OK：v1 {len(hits)} 条命中共 6 条必备规则全命中；"
              f"v2 新增 5 条规则全命中（共 {len(RULES)} 条）")
        print(txt[:1200])
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="开题指纹 → 攻击家族雷达")
    ap.add_argument("targets", nargs="*")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--rules", action="store_true", help="列出全部规则")
    ap.add_argument("--explain", help="查看单条规则")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.rules:
        for r in RULES:
            print(f"{r.rid:16s} [{r.weight:2d}] {r.family:24s} → {r.pb}")
        return 0
    if a.explain:
        for r in RULES:
            if r.rid == a.explain:
                print(f"id     : {r.rid}\nfamily : {r.family}\n"
                      f"playbook: {r.pb}\n判据   : {r.why}\n骨架   : {r.skeleton}")
                return 0
        print(f"[!] 无此规则 {a.explain}", file=sys.stderr)
        return 1
    if not a.targets:
        ap.error("需要扫描目标路径")
    paths = [Path(t) for t in a.targets]
    bad = [p for p in paths if not p.exists()]
    if bad:
        print(f"[!] 不存在: {bad}", file=sys.stderr)
        return 1
    hits = scan(paths)
    print(json.dumps(hits, ensure_ascii=False, indent=2) if a.json else render(hits))
    return 0 if hits else 1


if __name__ == "__main__":
    sys.exit(main())
