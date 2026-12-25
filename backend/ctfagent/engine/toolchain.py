"""本机工具链体检：把「apt 静默缺件」变成开跑前就知道的事实（2026-12-24）。

## 问题是"静默"，不是"缺件"

`Dockerfile` 里两段循环装着六十来个包，每件都写成：

```sh
apt-get install -y --no-install-recommends "$p" || echo "[docker] skip $p"
```

这是**故意的**（源里没有某个包不该让整个镜像构建失败），代价是：

- 缺件只出现在构建日志里，跑起来之后**没有任何人知道**；
- 模型只能在最坏的时刻发现它 —— 打到一半 `gdb: command not found`，
  或者更糟：写了一发依赖 `checksec`/`patchelf` 的利用，跑到远端才知道本地没有；
- `command not found` 还会被当成题目线索（`env_integrity` 就是为此存在的），
  于是一道能被 `objdump` 解决的题，被记成"环境有问题"。

`tools/preflight.sh` 早就有一份清单，但它是**一个工具**：模型得先想起去跑它。
本模块把它变成**引擎行为**：启动时探一次、写进日志、写进系统提示、控制台可查。

## 设计取舍

- **包名 ≠ 命令名**是这里最容易踩的坑，也正是"静默"的来源：
  `netcat-traditional` → `nc`、`radare2` → `r2`、`openjdk-17-jdk-headless` → `java`、
  `zbar-tools` → `zbarimg`、`default-mysql-client` → `mysql`。表里逐条写死，
  并由测试对着 `Dockerfile` 的包清单做**漂移检查**（Dockerfile 加包，测试会红）。
- **三类结果分开**：`ok`（探得到）、`missing`（装了但探不到/根本没装）、
  `build_skipped`（构建期就被源跳过了）。后两者对模型的意义不同 ——
  前者可以 `pip install` 或换替代，后者连重装都没意义。
- **探测有缓存**（默认 300s）：`build_system_prompt` 每轮都会调，不该每轮扫 PATH。
  装完包想立刻生效就 `refresh()`。
- 探针可注入（`which` / `find_spec`），所以测试不依赖本机装了什么。
"""
from __future__ import annotations

import json
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path

# 构建期跳过记录的默认落点（Dockerfile 里写这个文件）。
DEFAULT_SKIP_FILE = "/opt/ctf-agent/toolchain_skips.txt"

_CACHE: dict = {"at": 0.0, "data": None, "ttl": 300.0}

# import 名 → pip 发行名。和 apt 的"包名 ≠ 命令名"是同一类坑：`pip install Crypto`
# 装不上，要 `pip install pycryptodome`。preflight.sh 里那张表与此一致。
PIP_DIST: dict[str, str] = {
    "pwn": "pwntools",
    "z3": "z3-solver",
    "Crypto": "pycryptodome",
    "elftools": "pyelftools",
    "bs4": "beautifulsoup4",
    "jwt": "PyJWT",
    "psycopg2": "psycopg2-binary",
}


@dataclass(frozen=True)
class Need:
    """一件被依赖的东西：探什么、属于哪面、哪个包装的、缺了会怎样。"""

    name: str            # 探针名：二进制名，或 *import* 名（kind="py"）
    group: str
    package: str = ""    # apt 包名（空 = 由 pip 提供或系统自带）
    why: str = ""
    kind: str = "bin"    # bin / py
    alt: str = ""        # 缺件时的替代路线（一句话）


# 基础层（Dockerfile 第一段 apt-get install 直接列出的）
_BASE: tuple[Need, ...] = (
    Need("python3", "基础", "python3"),
    Need("gcc", "基础", "gcc"),
    Need("g++", "基础", "g++"),
    Need("make", "基础", "make"),
    Need("curl", "基础", "curl"),
    Need("git", "基础", "git"),
    Need("jq", "基础", "jq"),
    Need("objdump", "基础", "binutils", "反汇编主力；缺 r2 时就是替代路线"),
    Need("readelf", "基础", "binutils"),
    Need("xxd", "基础", "xxd", "十六进制/偏移对齐"),
    Need("file", "基础", "file"),
    Need("unzip", "基础", "unzip"),
    Need("rg", "基础", "ripgrep", "包名 ≠ 命令名：ripgrep 装的是 rg"),
    Need("nasm", "基础", "nasm", "手写 shellcode"),
    Need("xz", "基础", "xz-utils", "包名 ≠ 命令名：xz-utils 装的是 xz"),
    Need("tmux", "基础", "tmux", "长采样后台化"),
    Need("wget", "基础", "wget"),
    Need("nmap", "基础", "nmap"),
    Need("socat", "基础", "socat", "反弹/转发；缺 nc 时的替代"),
    Need("ncat", "基础", "ncat", "nmap 版 nc：TLS/代理能力更强"),
    Need("netstat", "基础", "net-tools", "包名 ≠ 命令名：net-tools 装的是 netstat/ifconfig"),
    Need("nc", "基础", "netcat-traditional", "包名 ≠ 命令名：netcat-traditional 装的是 nc"),
    Need("openssl", "基础", "openssl"),
    Need("php", "基础", "php-cli", "本地复现 PHP 反序列化/绕过"),
    Need("ruby", "基础", "ruby"),
)

# 逆向 / pwn
_PWN: tuple[Need, ...] = (
    Need("gdb", "逆向/pwn", "gdb", "调试与崩溃定位"),
    Need("gdbserver", "逆向/pwn", "gdbserver"),
    Need("strace", "逆向/pwn", "strace"),
    Need("ltrace", "逆向/pwn", "ltrace"),
    Need("r2", "逆向/pwn", "radare2", "包名 ≠ 命令名：radare2 装的是 r2", alt="objdump -d / nm / strings / readelf；capstone 侧"),
    Need("patchelf", "逆向/pwn", "patchelf", "改 interp/rpath 跑他题给的 libc"),
    Need("checksec", "逆向/pwn", "checksec", "一眼看保护；缺了用 readelf -lW / -d 手判"),
    Need("upx", "逆向/pwn", "upx-ucl", "包名 ≠ 命令名：upx-ucl 装的是 upx"),
    Need("qemu-aarch64-static", "逆向/pwn", "qemu-user-static", "异构 ELF 直接跑", alt="libc6-arm64-cross + 静态链接重编"),
    Need("gdb-multiarch", "逆向/pwn", "gdb-multiarch", "异构架构调试"),
    Need("afl-fuzz", "逆向/pwn", "afl++", "模糊测试", alt="boofuzz（pip）"),
    Need("7z", "逆向/pwn", "p7zip-full", "包名 ≠ 命令名：p7zip-full 装的是 7z"),
    Need("pwn", "逆向/pwn", "", "pwntools：交互/ROP/ELF 解析", kind="py"),
    Need("capstone", "逆向/pwn", "", "反汇编引擎", kind="py"),
    Need("elftools", "逆向/pwn", "", "pyelftools", kind="py"),
    Need("z3", "逆向/pwn", "", "约束求解", kind="py"),
    Need("fpylll", "逆向/pwn", "", "格的 LLL/BKZ；需要 libfplll-dev + libgmp-dev", kind="py"),
)

# Web
_WEB: tuple[Need, ...] = (
    Need("sqlmap", "Web", "sqlmap"),
    Need("ffuf", "Web", "ffuf", "目录/参数 fuzz；比 gobuster 快"),
    Need("gobuster", "Web", "gobuster"),
    Need("feroxbuster", "Web", "feroxbuster"),
    Need("dirb", "Web", "dirb"),
    Need("wfuzz", "Web", "wfuzz"),
    Need("nikto", "Web", "nikto"),
    Need("sslscan", "Web", "sslscan", "TLS 配置/弱套件"),
    Need("cewl", "Web", "cewl", "从站点抽词做密码本"),
    Need("whatweb", "Web", "whatweb", "指纹"),
    Need("wafw00f", "Web", "wafw00f", "先确认 WAF 再决定要不要绕"),
    Need("nuclei", "Web", "nuclei", "模板化漏洞验证"),
    Need("chromium", "Web", "chromium", "headless 渲染/DOM XSS 验证", alt="playwright（pip，需浏览器）或纯 requests 读 DOM"),
    Need("pymysql", "Web", "pymysql", "直连 MySQL", kind="py"),
    Need("psycopg2", "Web", "psycopg2-binary", "直连 PostgreSQL", kind="py"),
    Need("redis", "Web", "redis", "redis-py：未授权/写 crontab", kind="py"),
    Need("requests", "Web", "", "HTTP 主力", kind="py"),
    Need("bs4", "Web", "", "HTML 解析", kind="py"),
)

# 密码 / 取证
_CRYPTO: tuple[Need, ...] = (
    Need("sage", "密码/取证", "", "格/CSIDH/椭圆题加速器", alt="tools/polygf2.py、tools/dlp.py、tools/cryptolab/*（仓库内纯 python 替代）"),
    Need("hashcat", "密码/取证", "hashcat"),
    Need("john", "密码/取证", "john"),
    Need("hydra", "密码/取证", "hydra"),
    Need("fcrackzip", "密码/取证", "fcrackzip"),
    Need("pdfcrack", "密码/取证", "pdfcrack"),
    Need("crunch", "密码/取证", "crunch"),
    Need("hashid", "密码/取证", "hashid", "先认 hash 类型再决定打不打"),
    Need("Crypto", "密码/取证", "", "pycryptodome（包名 python3-pycryptodome）", kind="py"),
    Need("sympy", "密码/取证", "", "数论/符号计算", kind="py"),
    Need("numpy", "密码/取证", "", "矩阵/格预处理", kind="py"),
    Need("tshark", "密码/取证", "tshark", "流量题第一件事"),
    Need("tcpdump", "密码/取证", "tcpdump"),
    Need("binwalk", "密码/取证", "binwalk", "固件/嵌套压缩"),
    Need("foremost", "密码/取证", "foremost", "文件雕刻"),
    Need("steghide", "密码/取证", "steghide"),
    Need("zbarimg", "密码/取证", "zbar-tools", "包名 ≠ 命令名：zbar-tools 装的是 zbarimg"),
    Need("qrencode", "密码/取证", "qrencode"),
    Need("pngcheck", "密码/取证", "pngcheck"),
    Need("exiftool", "密码/取证", "libimage-exiftool-perl", "包名 ≠ 命令名：libimage-exiftool-perl 装的是 exiftool"),
    Need("convert", "密码/取证", "imagemagick", "包名 ≠ 命令名：imagemagick 装的是 convert"),
    Need("pdftotext", "密码/取证", "poppler-utils"),
    Need("qpdf", "密码/取证", "qpdf"),
    Need("unrar", "密码/取证", "unrar-free"),
    Need("fls", "密码/取证", "sleuthkit", "镜像取证"),
    Need("testdisk", "密码/取证", "testdisk", "分区/镜像恢复"),
    Need("PIL", "密码/取证", "Pillow", "图片隐写/像素分析（pip: Pillow）", kind="py"),
    Need("ecdsa", "密码/取证", "ecdsa", "曲线签名/恢复（pip: ecdsa）", kind="py"),
    Need("apktool", "密码/取证", "apktool"),
    Need("java", "密码/取证", "openjdk-17-jdk-headless", "包名 ≠ 命令名：openjdk-17-jdk-headless 装的是 java"),
    Need("adb", "密码/取证", "adb"),
)

# 内网 / 横向
_AD: tuple[Need, ...] = (
    Need("smbclient", "内网", "smbclient"),
    Need("smbmap", "内网", "smbmap"),
    Need("enum4linux", "内网", "enum4linux"),
    Need("ldapsearch", "内网", "ldap-utils", "包名 ≠ 命令名：ldap-utils 装的是 ldapsearch"),
    Need("ldap3", "内网", "ldap3", "LDAP 编程", kind="py"),
    Need("kinit", "内网", "krb5-user", "包名 ≠ 命令名：krb5-user 装的是 kinit"),
    Need("snmpwalk", "内网", "snmp", "包名 ≠ 命令名：snmp 装的是 snmpwalk"),
    Need("onesixtyone", "内网", "onesixtyone"),
    Need("nbtscan", "内网", "nbtscan"),
    Need("arp-scan", "内网", "arp-scan"),
    Need("ssh", "内网", "openssh-client", "包名 ≠ 命令名：openssh-client 装的是 ssh"),
    Need("sshpass", "内网", "sshpass"),
    Need("proxychains4", "内网", "proxychains4", "多层跳板"),
    Need("telnet", "内网", "inetutils-telnet", "包名 ≠ 命令名：inetutils-telnet 装的是 telnet"),
    Need("mount.nfs", "内网", "nfs-common", "包名 ≠ 命令名：nfs-common 装的是 mount.nfs"),
    Need("mysql", "内网", "default-mysql-client", "包名 ≠ 命令名：default-mysql-client 装的是 mysql"),
    Need("psql", "内网", "postgresql-client", "包名 ≠ 命令名：postgresql-client 装的是 psql"),
    Need("redis-cli", "内网", "redis-tools", "包名 ≠ 命令名：redis-tools 装的是 redis-cli"),
    Need("sqlite3", "内网", "sqlite3"),
    Need("nmap", "内网", "nmap"),
    Need("masscan", "内网", "masscan"),
    Need("openvpn", "内网", "openvpn", "靶场 VPN"),
    Need("impacket", "内网", "impacket", "SMB/WinRM/Kerberos 协议族（pip: impacket）", kind="py"),
    Need("jwt", "内网", "PyJWT", "JWT 伪造（pip: PyJWT）", kind="py"),
    Need("volatility3", "内网", "volatility3", "内存镜像", kind="py"),
)

def _dedupe(needs: tuple[Need, ...]) -> tuple[Need, ...]:
    """同名探针只留第一条：表是分组手写的，`curl`/`nmap` 这种会在两组里都出现。"""
    seen: set[str] = set()
    out: list[Need] = []
    for need in needs:
        if need.name in seen:
            continue
        seen.add(need.name)
        out.append(need)
    return tuple(out)


EXPECTED: tuple[Need, ...] = _dedupe(_BASE + _PWN + _WEB + _CRYPTO + _AD)

# 「在不在」之外的第二个问题：「能不能用」。`which` 找到文件、但动态库坏了/权限不对的
# 那种缺件更阴 —— 报错长得不像缺件，看起来像"工具跑出错了"，于是被当成题目反馈。
#
# 只验**能安全、快速探版**的那批（`--version` 类，不联网、不初始化数据、不等 stdin）。
# 没进这张表的探针只做存在性检查：宁可少说，也不要因为某个工具 --version 退出码非 0
# 就误报"它坏了"。
VERIFY_ARGS: dict[str, tuple[str, ...]] = {
    "python3": ("--version",),
    "gcc": ("--version",),
    "make": ("--version",),
    "curl": ("--version",),
    "git": ("--version",),
    "jq": ("--version",),
    "openssl": ("version",),
    "php": ("-v",),
    "ruby": ("-v",),
    "gdb": ("--version",),
    "objdump": ("--version",),
    "readelf": ("--version",),
    "nmap": ("--version",),
    "sqlmap": ("--version",),
    "ffuf": ("-V",),
    "gobuster": ("version",),
    "whatweb": ("--version",),
    "tshark": ("-v",),
    "tcpdump": ("--version",),
    "binwalk": ("--help",),
    "hashcat": ("--version",),
    "steghide": ("--version",),
    "exiftool": ("-ver",),
    "sqlite3": ("--version",),
    "sshpass": ("-V",),
    "mysql": ("--version",),
    "psql": ("--version",),
    "redis-cli": ("--version",),
    "smbclient": ("--version",),
    "r2": ("-v",),
}

# 这些串说明「文件在，但加载/启动就失败了」——与"没有这个命令"是两码事。
_BROKEN_MARKERS: tuple[str, ...] = (
    "error while loading shared libraries",
    "cannot open shared object file",
    "symbol lookup error",
    "undefined symbol",
    "cannot execute binary file",
    "exec format error",
    "permission denied",
    "no such file or directory",
)

# 被验证过的坏件缓存（verify 是子进程级的重活，不能每轮做）
_VERIFY: dict = {"at": 0.0, "data": {}, "checked": []}

# 每件探针的现场（argv / 退出码 / 首行输出）。只留证词，不改判据 ——
# 之前"3 件跑不起来"只报名字不报原因，用户在真机上没法复现也没法修。
_PROBE_CAP = 160

# 这些包在 Dockerfile 里出现过，但**没有值得探的命令**（术语包/字体/编译依赖），
# 由漂移测试用来区分"我们漏了"和"本来就不该探"。
PKG_NO_BINARY: frozenset[str] = frozenset({
    # 术语包 / 字体 / 编译依赖：装上了也不产生值得探的命令
    "ncurses-term", "python3-pip", "libseccomp2", "locales-all", "libc6-arm64-cross",
    "exfatprogs", "dosfstools", "afflib-tools",
    "python3-impacket", "python3-pycryptodome", "python3-sympy", "python3-bs4", "python3-pil",
    "wordlists", "seclists", "dirbuster", "dnsutils", "dnsmap", "exploitdb",
    "theharvester", "medusa", "ncrack", "tesseract-ocr",
})


def _default_which() -> "callable":
    return shutil.which


def _default_find_spec() -> "callable":
    import importlib.util

    return importlib.util.find_spec


def skip_file_path() -> Path:
    """构建期跳过清单的落点（可用环境变量覆盖，便于测试/非镜像环境）。"""
    try:
        from ..config import settings

        raw = str(getattr(settings, "toolchain_skips_file", "") or "")
        if raw:
            return Path(raw)
    except Exception:
        pass
    return Path(DEFAULT_SKIP_FILE)


def read_build_skips(path: Path | None = None) -> set[str]:
    """读构建期被 apt/pip 跳过的包名。文件不存在 = 空集（不是错误）。"""
    p = path or skip_file_path()
    try:
        raw = p.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return set()
    out: set[str] = set()
    for line in raw.splitlines():
        token = line.strip()
        if not token or token.startswith("#"):
            continue
        out.add(token)
    return out


def inventory(*, which=None, find_spec=None, skips: set[str] | None = None) -> dict:
    """探一遍全表，返回三分类结果。纯探测，不写库、不发事件。"""
    which = which or _default_which()
    find_spec = find_spec or _default_find_spec()
    skipped = read_build_skips() if skips is None else set(skips)

    ok: list[str] = []
    missing: list[str] = []
    build_skipped: list[str] = []
    by_group: dict[str, list[str]] = {}
    detail: list[dict] = []

    for need in EXPECTED:
        if need.kind == "py":
            try:
                present = find_spec(need.name) is not None
            except Exception:
                present = False
        else:
            try:
                present = bool(which(need.name))
            except Exception:
                present = False
        state = "ok" if present else ("build_skipped" if need.package and need.package in skipped else "missing")
        if state == "ok":
            ok.append(need.name)
        elif state == "build_skipped":
            build_skipped.append(need.name)
        else:
            missing.append(need.name)
            by_group.setdefault(need.group, []).append(need.name)
        detail.append({
            "name": need.name, "group": need.group, "package": need.package,
            "kind": need.kind, "state": state, "why": need.why, "alt": need.alt,
        })

    return {
        "total": len(EXPECTED),
        "broken": dict(_VERIFY.get("data") or {}),
        "ok": ok,
        "missing": missing,
        "build_skipped": build_skipped,
        "missing_count": len(missing) + len(build_skipped),
        "by_group": by_group,
        "detail": detail,
        "skips_file": str(skip_file_path()),
    }


def cached_inventory() -> dict:
    """带 TTL 的 inventory：`build_system_prompt` 每轮都调，别每轮扫 PATH。"""
    now = time.monotonic()
    data = _CACHE.get("data")
    if data is not None and (now - float(_CACHE.get("at") or 0.0)) < float(_CACHE.get("ttl") or 300.0):
        return data
    data = inventory()
    _CACHE["data"] = data
    _CACHE["at"] = now
    return data


def _default_runner(argv: list[str], timeout: float):
    import subprocess

    return subprocess.run(
        argv, capture_output=True, text=True, timeout=timeout,
        stdin=subprocess.DEVNULL, check=False,
    )


def verify(
    *, runner=None, which=None, timeout: float = 1.5, only: set[str] | None = None,
) -> dict[str, str]:
    """跑一遍探版命令，找出「文件在、但跑不起来」的那批。返回 {名字: 原因}。

    这是子进程级的重活（最多 30 次 × 1.5s），**不要**在请求路径里同步调；
    启动时用 `background_verify()` 丢到线程里，结果进缓存。
    """
    which = which or _default_which()
    runner = runner or _default_runner
    started_at = time.monotonic()
    broken: dict[str, str] = {}
    checked: list[str] = []
    probes: dict[str, dict] = {}
    for name, args in VERIFY_ARGS.items():
        if only is not None and name not in only:
            continue
        path = which(name)
        if not path:
            continue                      # 没装的由 inventory 报，不在这里重复
        checked.append(name)
        try:
            result = runner([str(path), *args], timeout)
        except Exception as exc:          # 超时 / 无法 spawn
            broken[name] = f"探版失败（{type(exc).__name__}）"
            probes[name] = {"argv": [name, *args], "rc": None,
                            "out": f"{type(exc).__name__}: {exc}"[:_PROBE_CAP]}
            continue
        out = f"{getattr(result, 'stdout', '') or ''}{getattr(result, 'stderr', '') or ''}"
        low = out.lower()
        rc = int(getattr(result, "returncode", 0) or 0)
        probes[name] = {
            "argv": [name, *args], "rc": rc,
            "out": " ".join(out.split())[:_PROBE_CAP],
        }
        marker = next((m for m in _BROKEN_MARKERS if m in low), "")
        if marker:
            broken[name] = f"启动失败：{marker}"
            continue
        if rc != 0:
            broken[name] = f"探版退出码 {rc}"
    _VERIFY["probes"] = probes
    _VERIFY["data"] = broken
    _VERIFY["checked"] = checked
    _VERIFY["at"] = time.monotonic()
    _VERIFY["sec"] = round(time.monotonic() - started_at, 2)
    # 让下一次 cached_inventory 带上最新结果，但不丢"缺件"那部分
    if _CACHE.get("data") is not None:
        _CACHE["data"]["broken"] = dict(broken)
    return broken


async def background_verify(*, timeout: float = 1.5) -> dict[str, str]:
    """启动时用：丢到线程里验，不阻塞服务起来。"""
    import asyncio

    return await asyncio.to_thread(verify, timeout=timeout)


def snapshot(*, limit: int = 12) -> dict:
    """跑分开跑前的环境快照：事后归因"缺件拖累"要靠它。

    为什么要单独冻结一份：复盘时看到"这题 `r2` 缺了"，无法判断那是**开跑前就缺**
    （环境账，不怪模型）还是**跑到一半被删了**（真问题）。开跑前拍一张，两者就能区分。

    为什么进事件而不是 config：config 是整篇 read-modify-write，多个写入方（hunt 状态、
    benchmark 状态）会互相覆盖；这类"当时是什么样"的事实是 append-only 的，事件才对。
    """
    inv = cached_inventory()
    missing = list(inv.get("missing") or []) + list(inv.get("build_skipped") or [])
    broken = dict(inv.get("broken") or {})
    return {
        "at": time.time(),
        "total": int(inv.get("total") or 0),
        "missing_count": len(missing),
        "broken_count": len(broken),
        "missing": missing[:limit],
        "broken": dict(list(broken.items())[:limit]),
        "groups": sorted({g for g, names in (inv.get("by_group") or {}).items() if names}),
        "clean": not missing and not broken,
    }


def snapshot_line(snap: dict) -> str:
    """一句话把快照讲完（零缺件也明说 —— "干净"和"没探"要能区分）。"""
    if not snap:
        return "开跑环境：没有快照（这轮没探过工具链）"
    total = int(snap.get("total") or 0)
    missing = int(snap.get("missing_count") or 0)
    broken = int(snap.get("broken_count") or 0)
    if snap.get("clean"):
        return f"开跑环境：{total} 项探针全齐"
    names = list((snap.get("missing") or [])[:6])
    head = "、".join(names) + (f" 等 {missing} 件" if missing > len(names) else "")
    bit = f"{total} 项里缺 {missing} 件"
    if broken:
        bit += f"（另有 {broken} 件装了但跑不起来）"
    return f"开跑环境：{bit}" + (f"：{head}" if head else "")


def verify_line(broken: dict[str, str] | None = None, *, limit: int = 6) -> str:
    """验证完成后的一行日志。全好也明说 —— "验过且全好"和"没验"要能区分。"""
    data = dict(_VERIFY.get("data") or {}) if broken is None else dict(broken)
    checked = list(_VERIFY.get("checked") or [])
    skipped = len(VERIFY_ARGS) - len(checked)
    sec = _VERIFY.get("sec")
    base = f"验过 {len(checked)} 项" + (f"（{skipped} 项没装，见缺件）" if skipped else "")
    if sec:
        base += f" 用时 {sec}s"
    if not data:
        return f"工具链验证：{base}，全部正常"
    names = list(data.keys())
    head = "、".join(names[:limit])
    more = len(names) - min(len(names), limit)
    tail = f" 等 {len(names)} 件" if more > 0 else ""
    return f"工具链验证：{base}，其中装了但跑不起来 {len(names)} 件（{head}{tail}）"


def probe_report(*, only_broken: bool = False) -> list[str]:
    """`--verify -v` 用的现场清单：每件探针一行，坏件写明原因和首行输出。

    只打印证词，不下新结论 —— 让人能一眼看出"是工具坏了，还是我的探针问错了"。
    """
    broken = dict(_VERIFY.get("data") or {})
    probes = dict(_VERIFY.get("probes") or {})
    lines: list[str] = []
    for name in _VERIFY.get("checked") or []:
        reason = broken.get(name, "")
        if only_broken and not reason:
            continue
        info = probes.get(name) or {}
        argv = " ".join(str(x) for x in (info.get("argv") or [name]))
        rc = info.get("rc")
        rc_s = "—" if rc is None else str(rc)
        line = f"  {'✗' if reason else '✓'} {argv}  rc={rc_s}"
        first = str(info.get("out") or "").strip()
        if first:
            line += f"  | {first}"
        if reason:
            line += f"\n      → {reason}"
        lines.append(line)
    return lines


def refresh(ttl: float | None = None) -> dict:
    """装完包后立刻重探（不等 TTL）。"""
    if ttl is not None:
        _CACHE["ttl"] = float(ttl)
    _CACHE["data"] = None
    _CACHE["at"] = 0.0
    return cached_inventory()


def brief(*, limit: int = 10, data: dict | None = None) -> str:
    """拼成系统提示里的一段（≤ ~500 字）。全齐时返回空串 —— 一个字符都不多。"""
    inv = data if data is not None else cached_inventory()
    missing = list(inv.get("missing") or [])
    skipped = list(inv.get("build_skipped") or [])
    if not missing and not skipped and not (inv.get("broken") or {}):
        return ""

    def _fmt(names: list[str]) -> str:
        head = names[:limit]
        body = "、".join(f"`{n}`" for n in head)
        rest = len(names) - len(head)
        return body + (f" 等 {len(names)} 件" if rest > 0 else "")

    broken = dict(inv.get("broken") or {})

    lines = ["## 本机缺件（启动时实测，别再试）"]
    if broken:
        lines.append(f"- 装了但跑不起来（动态库/权限，别当工具出错）：{_fmt(list(broken))}")
    if skipped:
        lines.append(f"- 构建期就被源跳过（重装也没用）：{_fmt(skipped)}")
    if missing:
        lines.append(f"- 运行时探不到：{_fmt(missing)}")
    groups = "、".join(sorted({g for g, names in (inv.get("by_group") or {}).items() if names}))
    if groups:
        lines.append(f"- 受影响的面：{groups}。")
    lines.append(
        "- 遇到缺件：先找等价替代（`objdump`/`readelf` 代 `r2`、`socat` 代 `nc`、纯 python 代 `sage`、"
        "`psql`/`sqlite3` 代对应客户端），python 侧可以 `pip install`；"
        "**不要把 `command not found` 当成题目线索，也不要原样重试同一条命令**。"
    )
    lines.append("- 缺件清单可复查：`python3 -m backend.ctfagent.engine.toolchain`。")
    return "\n".join(lines) + "\n"


def install_hint(data: dict | None = None) -> str:
    """缺件的安装命令（apt 只列包名已知的；pip 只列 py 探针）。"""
    inv = data if data is not None else cached_inventory()
    missing = set(inv.get("missing") or [])
    apt: list[str] = []
    pip: list[str] = []
    for need in EXPECTED:
        if need.name not in missing:
            continue
        if need.kind == "py":
            pip.append(PIP_DIST.get(need.name) or need.package or need.name)
        elif need.package:
            apt.append(need.package)
    parts: list[str] = []
    if apt:
        parts.append("apt-get install -y " + " ".join(sorted(set(apt))))
    if pip:
        parts.append(f"{sys.executable} -m pip install " + " ".join(sorted(set(pip))))
    return "\n".join(parts)


def log_line(*, limit: int = 8) -> str:
    """启动日志用的一行。全齐时明确说齐 —— "缺 0 件"也是一种信息。"""
    inv = cached_inventory()
    missing = list(inv.get("missing") or []) + list(inv.get("build_skipped") or [])
    broken = dict(inv.get("broken") or {})
    if not missing:
        if broken:
            names = list(broken.keys())
            head = "、".join(names[:limit])
            more = len(names) - min(len(names), limit)
            tail = f" 等 {len(names)} 件" if more > 0 else ""
            return f"工具链探针全齐，但 {len(names)} 件装了却跑不起来：{head}{tail}"
        return f"工具链体检：{inv.get('total')} 项探针全齐"
    head = "、".join(missing[:limit])
    more = len(missing) - min(len(missing), limit)
    tail = f" 等 {len(missing)} 件" if more > 0 else ""
    suffix = f"（另有 {len(broken)} 件装了但跑不起来）" if broken else ""
    return f"工具链缺件 {len(missing)}/{inv.get('total')}：{head}{tail}{suffix}"


def main(argv: list[str] | None = None) -> int:
    """CLI：`python3 -m backend.ctfagent.engine.toolchain [--json] [--hint] [--verify]`。"""
    args = list(sys.argv[1:] if argv is None else argv)
    inv = inventory()
    if "--json" in args:
        print(json.dumps(inv, ensure_ascii=False, indent=2))
        return 0
    print(log_line())
    print()
    width = max((len(n.name) for n in EXPECTED), default=8)
    for row in inv["detail"]:
        mark = {"ok": "✓", "missing": "✗", "build_skipped": "⊘"}[row["state"]]
        why = f"  {row['why']}" if row["why"] else ""
        print(f"  {mark} {(row['name']).ljust(width)}  {row['group']}{why}")
    if "--verify" in args:
        verify()
        print()
        print(verify_line())
        verbose = any(a in {"-v", "--verbose", "--explain"} for a in args)
        if verbose:
            # 默认只列坏件：全好的时候 30 行证词只会把坏件淹掉。
            lines = probe_report(only_broken=not any(a in {"--all", "-a"} for a in args))
            if lines:
                print()
                print("  探针现场：")
                print("\n".join(lines))
    if "--hint" in args:
        hint = install_hint(inv)
        if hint:
            print()
            print(hint)
    return 0 if not inv["missing_count"] else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
