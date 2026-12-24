"""仓库内真实存在的工具路径。

清单本身是 skill `pentest-kit`，由从者/角色工人在需要路径时调用。
不要把本模块的目录全文注入系统提示。环境不一定是某一发行版，
正文不写系统词表或扫描器的绝对路径。
"""
from __future__ import annotations

from ..config import REPO_ROOT

# 写入从者/子智能体提示的短指针：清单在 skill 里，禁止把目录塞进系统提示。
KIT_SKILL_HINT = (
    # 2026-11-19（P29）：明确告知 skill 已随本回合加载 —— 本场实测模型
    # 花 28 条 thought 去 `find /` 全盘搜 skill 路径（它以为要去磁盘找）。
    "需要仓库里已有的工具路径时，看 skill `pentest-kit`"
    "（**它已随本回合自动加载进你的上下文，不要去找文件、不要 find/ls 搜路径**）。"
    "该环境不一定是某一发行版。禁止假设 /usr/bin 或 /usr/share 下有扫描器或词表，禁止去读这些路径。"
    "未在该 skill 列出的文件当不存在。禁止 which / command -v / type / ls 词表目录 / 猜包名。"
    # 2026-11-19（P29）：静态 skill `waf-bypass-methodology` 在 P14 架构收敛时已删除
    # （内容迁进 deskb 专题笔记）。旧文案让模型去调一个不存在的 skill，
    # 本场实测 28 条 thought 在 find / 全盘搜 skill 路径。改成真实存在的 deskb。
    "利用 payload 被 WAF 或 403/406 拦截页拦住时，读 deskb 专题笔记："
    "`python3 {repo}/tools/deskb.py doc WAF编码绕过payload`（另有两篇："
    "`doc WAF协议层绕过`、`doc WAF参数层绕过`）；"
    "路径级 401/403 先走下面的 bypass-403。"
)

KIT_RULES = """# 本机工具纪律
- Pi 用内置 `read` 加载本文件；之后作业只用扩展工具 `run_cmd` / `http_request`，不要用内置 bash。
- 下面只列出仓库里真实存在的文件。禁止 `which` / `command -v` / `type`，禁止 `ls /usr/share`、ls seclists、猜包名。
- 未列出的文件当不存在。不要编造系统路径，也不要因为读不到词表就改去猜别的目录。
- HTTP 优先 `http_request`。没有词表文件时不要开目录爆破。
- CTF 与红队一律禁止超过 10 万行的词表：端口全表、账号密码、子目录、子域名、host 碰撞、哈希碰撞都算。禁止 rockyou（~1400 万）与 dirbuster medium（220560）。目录最大用中档 87664；子域/host 只用 dnsmap（17576）；口令最大 metasploit password.lst（88406）。
- 开局策略见系统提示的「执行纪律」与 `python3 {repo}/tools/deskb.py doc CTF实战配方`。
  本 skill 只给仓库内真实路径。
"""


def kit_wordlists(repo_root: str | None = None) -> str:
    """TSecBench 实测版（bctf-2026）：身份面送达后的数值化爆破阶梯。

    只有 tools/wordlists/lookup_device_defaults.py 真实存在时才输出本段。
    """
    from pathlib import Path

    root = Path(repo_root if repo_root is not None else REPO_ROOT)
    lookup = root / "tools" / "wordlists" / "lookup_device_defaults.py"
    if not lookup.is_file():
        return ""
    small = root / "tools" / "wordlists" / "unix_passwords.txt"
    small_cmd = f"-P {small}" if small.is_file() else "-P <本机小表 unix_passwords（585 行）>"
    return f"""# 账号密码（身份面送达后的爆破阶梯）
- 已出现用户名或口令泄露（ssh_users、username=、password=、凭证节点）：先交叉泄露账号×泄露口令。
- 能认出产品/组件时：先运行 `python3 {lookup} <产品名>`（按完整「影响产品」精确匹配；关键字命中多个产品时只列出产品名，不含口令。标准输出里不以 # 开头的行是口令，最多 20 条，写入工作区 `product_defaults.txt`，可含大小写/leet/数字/@ 变形；`# users=` 是该产品默认用户。产品名不确定时加 `--products` 只看产品名。不要打开 xlsx，不要整表展开）
- 产品默认口令档：`hydra -L <泄露用户名单> -P product_defaults.txt`（多用户只许这一档，且用户数×口令数≤2000）；笛卡尔积超 2000 时先确认①交叉字面量、②产品初始口令是否已喷过，未喷完不要开大表。
- 小表档：这两档都未中，再对每个泄露用户单独 `hydra -l <单个用户> {small_cmd}`（585 行）跑完。禁止 `-L /usr/share/metasploit-framework/data/wordlists/unix_users.txt` 配小表，禁止 unix_users × unix_passwords。泄露用户名保留原样大小写。未打完小表不得否证。禁止升中/大档与 rockyou。
- 没有泄露时：题面字面量或个位数默认口令试一次。本层 flag 已拿到且已有立足点 shell 时禁止再喷本层/入口；下一跳爆破必须经该壳（tools.php/webshell/壳上 sshpass），入口 SSRF 喷 21/22 不算走壳。
"""


def kit_web(repo_root: str) -> str:
    jsfinder = f"{repo_root}/tools/JSFinder/JSFinder.py"
    bypass = f"{repo_root}/tools/bypass-403/bypass-403.sh"
    return f"""# 仓库内工具
- JS 接口：`python3 {jsfinder} -u <url> -ou js_urls.txt -os js_subs.txt`
- 路径级 401/403：已确认后 `bash {bypass} http://<host> <path>`。载荷被 WAF/拦截页拦住时
  读 `python3 {repo_root}/tools/deskb.py doc WAF编码绕过payload`。
- HTTP：用 `http_request`。不要写死 curl、nmap、ffuf、sqlmap、nuclei 的系统路径。本仓库没有这些二进制，也没有系统词表。
- 经开放代理或 SSRF 打内层登录：先读表单 action，把同一方法与 body 转发到认证处理接口。外层打在代理外壳或站点根路径上，不等于内层收到账密。
"""


KIT_EXTRA_WEB = """# 不要假设的系统工具
- 目录、子域、指纹、口令爆破都依赖本机词表和二进制。这里没有列出路径，就不要去读，不要编造 /usr/share 或 /usr/bin。
- 红队禁止 nmap/masscan（原始套接字会漏真实 IP）。没有词表时用 `http_request` 看入口，不要换一个扫描器继续猜路径。
"""

KIT_EXTRA_LATERAL = """# 横向
- 禁止无跳板从本机直连内网，禁止打本机 docker 网桥。
- 立足点上常常没有 ssh 客户端：不要用 curl 的 sftp/libssh2 去讲 SSH。
- 正路：立足点上把 22 或 SOCKS 转到本机（webshell 反连或常驻转发），再用本机已有的 ssh 客户端打已 `report_pivot_capability` 的主机。不要假设 ssh、sshpass、socat、nc 装在固定系统路径。
- 必须是常驻转发（listen+fork 或反连保持）。一次性短超时脚本转发撑不住握手：banner 超时先修通道，不要改字典。
- 口令只用题面或图上已经出现的字面量，不要按厂商名合成。失败不要升字典。
"""

# TSecBench 实测版（pentest-kit）新增：立足后隧道分层纪律。
# 出处：2026-09-22 评测日志监督简报「横向收口」段（御主简报原文蒸馏）。
KIT_TUNNEL = """# 立足后隧道
- 隧道分层：壳上先 curl/wget 打邻机 HTTP、读本机可读文件；壳上已有 socat/nc 再考虑单端口 fork；只在立足点打不到邻机身份面时才建反向 SOCKS。
- 禁止自写 PHP/Perl/Python 中继，禁止 paramiko 打自写端口。
- SSH 握手要长连接：反向 SOCKS 或 socat fork 常驻。隧道 Banner 应在 2 秒内出现 `SSH-2.0-`。
- 经 SOCKS 取 banner/错口令多次超过 5s：不要再修转发喷密；把小表丢到立足点，用壳上工具对跳板 22 本地打完。
- 实例换址后常驻转发会断：先重建 0.0.0.0 监听再试身份。
"""


def kit_secrets(repo_root: str | None = None) -> str:
    """二进制藏密 + 战利品台账（通用能力段）。

    口令/密钥常以轻混淆藏在二进制本体：先扫混淆再谈字典。
    只有 tools/binsecrets/binsecrets.py 真实存在时才输出本段。
    """
    from pathlib import Path

    root = Path(repo_root if repo_root is not None else REPO_ROOT)
    bs = root / "tools" / "binsecrets" / "binsecrets.py"
    if not bs.is_file():
        return ""
    loot = root / "tools" / "loot" / "loot.py"
    lines = [
        "# 二进制藏密与战利品台账",
        f"- 单字节 XOR 藏密扫描（全 256 键，自动切除同字符填充，敏感/leet 形态前置）：`python3 {bs} xor <file>`",
        f"- 算法常量指纹（TEA/XTEA delta、djb2、FNV、CRC32、MD5/SHA 初始化向量、AES/SM4 S 盒、ChaCha 常量，LE/BE 都扫）：`python3 {bs} fp <file>`",
        f"- 凭据关键词邻近串（password/key/secret/user 附近 ±3 行，带偏移）：`python3 {bs} near <file>`",
    ]
    if loot.is_file():
        lines.append(
            f"- 战利品台账：开新题先查 `python3 {loot} list`（同组件/同风格题先试历史战利品）；"
            f"新解出口令/凭据立即 `python3 {loot} add --context <题面指纹> --kind <web|ssh|api|binary|cloud> --user <u> --secret <s>`；"
            f"主题候选 `python3 {loot} gen --theme <题面关键词>`（≤64 条，只用于访问码/门闩类单点校验，身份面网络喷洒仍走上方阶梯）"
        )
    return "\n".join(lines) + "\n"


def kit_cloud(repo_root: str | None = None) -> str:
    """云与身份平面（cloudprobe/jwtkit 真实存在时才输出本段）。

    对象存储三层枚举 + JWT/联邦一条龙；云题先读状态/配置面。
    """
    from pathlib import Path

    root = Path(repo_root if repo_root is not None else REPO_ROOT)
    cp = root / "tools" / "cloudprobe" / "cloudprobe.py"
    jt = root / "tools" / "cloudprobe" / "jwtkit.py"
    if not cp.is_file() and not jt.is_file():
        return ""
    lines = ["# 云与身份平面（对象存储 / JWT / 联邦）"]
    if cp.is_file():
        lines.append(
            f"- 对象存储三层枚举（S3 兼容/MinIO/Azure；匿名/SAS/SigV4）：`python3 {cp} s3buckets|s3ls|s3get|azls|azget`。桶内容（README/清单）优先于桶名盲猜；账户级 SAS（sp=rwdlac）先试跨容器。"
        )
    if jt.is_file():
        lines.append(
            f"- JWT 一条龙：`python3 {jt} decode|jwks|forge|crack`。报错驱动指纹（算法白名单/jku 路径约束）逐项试探；jku 可控时 oct JWKS + HS256 自签注入；弱 HMAC 密钥 crack。"
        )
    lines.append(
        "- 云题第一动作：读 status/config/dashboard/audit 接口再谈漏洞；拿到只读凭据先找配置态文件（tfstate/compose/runbook）再想提权。拼接型网关用 fuzz.py --encode-paths --query-suffix 做 query-smuggle。"
    )
    return "\n".join(lines) + "\n"


def kit_dirsearch(repo_root: str | None = None) -> str:
    """TSecBench 托管风格：vendor 的 dirsearch + 已装词表。

    只有 tools/dirsearch/dirsearch.py 真实存在时才输出本段（保持
    「只列仓库内真实文件」的纪律）。系统词表按存在性分档给命令；
    都不存在时只给默认词表命令（db/dicc.txt 随仓库自带，9689 行（含补充词汇））。
    """
    from pathlib import Path

    root = Path(repo_root if repo_root is not None else REPO_ROOT)
    binp = root / "tools" / "dirsearch" / "dirsearch.py"
    if not binp.is_file():
        return ""
    small = Path("/usr/share/wordlists/dirb/common.txt")
    medium = Path("/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt")
    lines = [
        "# 目录枚举（dirsearch，随仓库 vendor）",
        f"- 小档（默认词表 db/dicc.txt，9689 行，含 admin/info、debug/vars 等补充词汇）：`timeout 120 python3 {binp} -u http://<host>/ -e php,html,js,txt,bak -f --full-url -t 40 -q`",
    ]
    if medium.is_file():
        lines.append(
            f"- 中档（最大，87664 行）：`timeout 300 python3 {binp} -u http://<host>/ -e php,html,js,txt,bak -f --full-url -t 40 -w {medium}`"
        )
    if small.is_file():
        lines.append(
            f"- 备选小表：`timeout 90 python3 {binp} -u http://<host>/ -w {small}`"
        )
    lines.append("- 递归/深递归（-r/-R）算大圈技术，红队须简报允许圈才用；CTF 不升圈。")
    lines.append("- 必须带 timeout；输出优先 `-q` + `--simple-report=<file>`，不要整屏 ANSI。")
    return "\n".join(lines) + "\n"

KIT_BIN = """# 逆向
- 不假设 file、strings、objdump、gdb 的安装路径。需要时用仓库或题面已经给出的文件，用 `python3` 处理。
- 不要 which，不要写 /usr/bin。
- Python 解题库：`z3`、`Crypto`、`sympy`、`PIL`、`capstone`、`pwntools`、`gmpy2`、`fpylll`、`numpy`。镜像 PATH 已指向项目 venv；ROP/打包优先 pwntools，格攻击用 fpylll，不要再手工重复造轮子。可选库（如 angr）先导入验证，失败再降级。
"""

SKILL_FRONTMATTER = """---
name: pentest-kit
description: >
  Repo-local tool paths that actually exist (JSFinder, bypass-403).
  This environment is not assumed to be any one distro. Do not read
  /usr/bin or /usr/share wordlists. Call only after you already decided
  you need a listed file for an unknown surface. Encoding, crypto,
  protocol, or a hinted path is local python3 / openssl / http_request,
  not this skill. Never which / ls wordlists.
  Shared by CTF and red team. Not recon policy — that lives in the system
  prompt discipline and `tools/deskb.py doc CTF实战配方`.
---
"""


def commander_kit(repo_root: str | None = None, *, objective: str | None = None) -> str:
    """清单正文（无 YAML）。objective 忽略：目录对 CTF/红队共用，策略在 recon skill。"""
    del objective
    root = repo_root if repo_root is not None else str(REPO_ROOT)
    # 2026-11-19（P29）：把 {repo} 渲染成真实绝对路径 —— 留占位符会让模型去猜路径
    # （本场实测 28 条 thought 在 find / 搜 skill，部分就是被未渲染的占位符带偏）。
    def _r(t: str) -> str:
        return t.replace("{repo}", str(root))

    rules = _r(KIT_RULES)
    parts = [rules, kit_web(root), kit_dirsearch(root), kit_wordlists(root),
             kit_secrets(root), kit_cloud(root), _r(KIT_EXTRA_WEB),
             _r(KIT_EXTRA_LATERAL), _r(KIT_TUNNEL), _r(KIT_BIN)]
    return "\n".join(p for p in parts if p).strip() + "\n"


def kit_skill_hint(repo_root: str | None = None) -> str:
    """KIT_SKILL_HINT 带 {repo} 渲染版（提示词里用这个，别用裸常量）。"""
    root = repo_root if repo_root is not None else str(REPO_ROOT)
    return KIT_SKILL_HINT.replace("{repo}", str(root))


def skill_markdown(repo_root: str | None = None) -> str:
    """仓库 `skills/pentest-kit/SKILL.md` / 猎面工作区 `.agents/skills/pentest-kit/SKILL.md` 的完整内容。"""
    return SKILL_FRONTMATTER + "\n" + commander_kit(repo_root)


def recon_kit(repo_root: str | None = None, *, objective: str | None = None) -> str:
    del objective
    root = repo_root if repo_root is not None else str(REPO_ROOT)
    return "\n".join([KIT_RULES, kit_web(root), KIT_EXTRA_WEB]).strip() + "\n"


def reverse_kit(repo_root: str | None = None) -> str:
    root = repo_root if repo_root is not None else str(REPO_ROOT)
    return "\n".join([KIT_RULES, kit_secrets(root), KIT_BIN]).strip() + "\n"


def lateral_kit() -> str:
    creds = (
        "# 口令\n"
        "- 只用题面或图上已经出现的口令字面量。不要升到超大词表，不要假设系统词表路径存在。\n"
        "- 转发到本机后再用本机已有的 ssh 客户端。不要写死 /usr/bin。\n"
    )
    return "\n".join([KIT_RULES, KIT_EXTRA_LATERAL, creds]).strip() + "\n"
