# ctf-agent — TSecBench 托管镜像
# 基础：Debian Bookworm + Python 3.12 + Node 22（Pi 要求 Node 较新）。
# 体积远小于 Kali 全量，仍预装常见 Web/Pwn/Crypto 工具。
# 启动后自行拉题开打。密钥不要写进镜像，在平台「运行时环境变量」填写：
#   DEEPSEEK_API_KEY       大模型 Key（必填；也可填 ANTHROPIC_AUTH_TOKEN）
#   BENCHMARK_TOKEN        平台自动注入
#   BENCHMARK_BASE_URL     平台自动注入
ARG PYTHON_IMAGE=docker.m.daocloud.io/library/python:3.12-slim-bookworm

FROM ${PYTHON_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_INDEX_URL=https://mirrors.aliyun.com/pypi/simple/ \
    PIP_TRUSTED_HOST=mirrors.aliyun.com \
    NPM_CONFIG_REGISTRY=https://registry.npmmirror.com \
    CTF_AGENT_HOSTED=1 \
    CTF_AGENT_HOST=0.0.0.0 \
    CTF_AGENT_PORT=2333 \
    CTF_AGENT_PI_BIN=pi \
    CTF_AGENT_PI_PROVIDER=deepseek \
    CTF_AGENT_PI_MODEL=deepseek-flash \
    CTF_AGENT_CLAUDE_MODEL=deepseek-flash \
    CTF_AGENT_CLAUDE_FALLBACK_MODEL=deepseek-flash \
    CTF_AGENT_SUPERVISOR_MODEL=deepseek-flash \
    CTF_AGENT_EVOLVE_MODEL=deepseek-flash \
    CTF_AGENT_REPORT_MODEL=deepseek-flash \
    CTF_AGENT_BENCHMARK_MAX_CONCURRENCY=3 \
    CTF_AGENT_MAX_CTF_CONCURRENCY=3 \
    CTF_AGENT_BENCHMARK_TOTAL_SLOTS=3 \
    CTF_AGENT_CLAUDE_SPAWN_MAX_CONCURRENT=32 \
    CTF_AGENT_PI_BASE_URL=http://api.deepseek.com.tsecbench.gw/v1 \
    CTF_AGENT_LLM_GATEWAY=1 \
    CTF_AGENT_PI_PER_PROJECT=4 \
    PI_TELEMETRY=0 \
    PI_SKIP_VERSION_CHECK=1 \
    PI_OFFLINE=1 \
    HOME=/root \
    PATH=/opt/ctf-agent/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN set -eux; \
    if [ -f /etc/apt/sources.list.d/debian.sources ]; then \
      sed -i 's|deb.debian.org|mirrors.aliyun.com|g; s|security.debian.org|mirrors.aliyun.com|g' /etc/apt/sources.list.d/debian.sources; \
    fi; \
    if [ -f /etc/apt/sources.list ]; then \
      sed -i 's|deb.debian.org|mirrors.aliyun.com|g; s|security.debian.org|mirrors.aliyun.com|g' /etc/apt/sources.list; \
    fi; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ca-certificates curl wget git jq vim-tiny less procps iproute2 iputils-ping \
      gcc g++ make nasm pkg-config libffi-dev libssl-dev \
      unzip p7zip-full xz-utils file bsdmainutils xxd binutils elfutils \
      strace ltrace tmux openssl \
      nmap \
      socat netcat-traditional \
      gdb \
      php-cli ruby \
      default-mysql-client redis-tools postgresql-client \
      smbclient \
      libimage-exiftool-perl; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/*; \
    NODE_VER=22.23.5; \
    curl -fsSL "https://npmmirror.com/mirrors/node/v${NODE_VER}/node-v${NODE_VER}-linux-x64.tar.xz" \
      | tar -xJ -C /usr/local --strip-components=1; \
    node --version; \
    npm --version

# 渗透工具：仓库里没有的包跳过，避免整层失败。
# 但"跳过"必须落盘：/opt/ctf-agent/toolchain_skips.txt 由 backend/ctfagent/engine/toolchain.py
# 在运行时读取，用来区分"源里没有（重装没意义）"和"装了但探不到"。以前只 echo 到构建日志，
# 跑起来以后没人知道 —— 这就是 apt 静默缺件。
RUN set -eux; \
    apt-get update; \
    for p in \
      ncat gdbserver sqlmap nikto gobuster dirb wfuzz hydra john \
      radare2 binwalk sslscan foremost steghide python3-impacket \
      python3-pycryptodome python3-sympy python3-bs4 python3-pil \
      ffuf feroxbuster masscan whatweb wafw00f hashid enum4linux tshark checksec \
    ; do \
      apt-get install -y --no-install-recommends "$p" \
        || { echo "$p" >> /opt/ctf-agent/toolchain_skips.txt; echo "[docker] skip $p"; }; \
    done; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/*

WORKDIR /opt/ctf-agent/backend

COPY backend/requirements.txt /opt/ctf-agent/backend/requirements.txt

# 解题工具依赖说明：cryptolab/csidh.py 用 sympy、keyforge.py 用 asn1crypto、
# dotnetmeta.py 用 dnfile/dncil。apt 的 python3-* 装进系统 Python，而 venv 设了
# include-system-site-packages=false，必须显式装进 venv；fpylll 还需 cysignals 才能导入。
RUN set -eux; \
    python3 -m venv /opt/ctf-agent/venv; \
    /opt/ctf-agent/venv/bin/pip install --upgrade pip; \
    grep -v -i weasyprint /opt/ctf-agent/backend/requirements.txt > /tmp/req.txt; \
    /opt/ctf-agent/venv/bin/pip install --no-cache-dir -r /tmp/req.txt; \
    /opt/ctf-agent/venv/bin/pip install --no-cache-dir pwntools pycryptodome gmpy2 z3-solver ropper capstone pyelftools fpylll numpy cysignals; \
    /opt/ctf-agent/venv/bin/pip install --no-cache-dir sympy asn1crypto dnfile dncil; \
    for p in PyJWT pymysql psycopg2-binary redis ldap3 ecdsa Pillow impacket volatility3; do \
      /opt/ctf-agent/venv/bin/pip install --no-cache-dir "$p" \
        || { echo "$p" >> /opt/ctf-agent/toolchain_skips.txt; echo "[pip] skip $p"; }; \
    done; \
    /opt/ctf-agent/venv/bin/python -c "import sympy, asn1crypto, dnfile, dncil, fpylll, pwn, z3, gmpy2, jwt, pymysql, psycopg2, redis, ldap3, ecdsa, PIL, impacket; print('[build] 解题库自检通过')"; \
    npm install -g @earendil-works/pi-coding-agent@1.6.0; \
    npm cache clean --force; \
    rm -rf /root/.npm /tmp/req.txt; \
    mkdir -p /opt/ctf-agent/backend/data/workspaces \
             /opt/ctf-agent/backend/data/loot \
             /opt/ctf-agent/backend/data/reports \
             /opt/ctf-agent/backend/data/logs; \
    command -v pi >/dev/null; \
    pi --version || true

# 实战补充工具（放在重量级层之后，避免改动使 apt/pip/npm 层失效）：
#   ncurses-term  —— 没有它 gdb/tmux/vim 在里面会报 setupterm 错
#   patchelf/qemu-user-static —— pwn 题改 ld、跑 ARM/MIPS 二进制
#   tcpdump —— 协议题抓包；radare2/upx Debian 源里没有（见 HOSTED.md 已知缺失）
# 2026-11-28 审计补齐：sqlite3 CLI、JDK（javap/JNDI/ysoserial 类）、ldap-utils、
#   APK 反编译（apktool/aapt）、取证（sleuthkit/testdisk/pngcheck）、条码/二维码
# P42 内网渗透：ssh 客户端（隧道/跳板/密钥）、sshpass、SNMP、NetBIOS、Kerberos、NFS、telnet
ENV TERM=xterm-256color
RUN set -eux; \
    if [ -f /etc/apt/sources.list.d/debian.sources ]; then \
      sed -i 's|deb.debian.org|mirrors.aliyun.com|g; s|security.debian.org|mirrors.aliyun.com|g' /etc/apt/sources.list.d/debian.sources; \
    fi; \
    apt-get update; \
    for p in ncurses-term patchelf upx-ucl qemu-user-static tcpdump net-tools \
             python3-pip libseccomp2 locales-all \
             sqlite3 openjdk-17-jdk-headless ldap-utils zbar-tools qrencode \
             pngcheck sleuthkit testdisk apktool libc6-arm64-cross \
             exfatprogs dosfstools \
             openssh-client sshpass snmp nbtscan onesixtyone proxychains4 \
             krb5-user nfs-common inetutils-telnet smbmap arp-scan \
             gdb-multiarch hashcat fcrackzip pdfcrack crunch cewl afflib-tools \
             imagemagick poppler-utils qpdf unrar-free ripgrep; do \
      apt-get install -y --no-install-recommends "$p" \
        || { echo "$p" >> /opt/ctf-agent/toolchain_skips.txt; echo "[docker] skip $p"; }; \
    done; \
    apt-get clean; rm -rf /var/lib/apt/lists/*; \
    ! command -v patchelf >/dev/null || patchelf --version; \
    ! command -v sqlite3 >/dev/null || sqlite3 --version; \
    ! command -v java >/dev/null || java -version 2>&1 | head -1; \
    command -v ssh && command -v sshpass && command -v snmpwalk && command -v nbtscan

# 2026-11-29 补：常见但此前缺的题型工具
#   hashcat/fcrackzip/pdfcrack/crunch/cewl —— 口令爆破与密码本
#   gdb-multiarch —— ARM/MIPS 调试
#   imagemagick/poppler-utils/qpdf —— 图片隐写与 PDF 文档题
#   afflib-tools —— E01 取证镜像
RUN set -eux; \
    for g in zsteg one_gadget seccomp-tools; do \
      gem install --no-document --source https://rubygems.org "$g" || echo "[gem] skip $g"; \
    done; \
    command -v zsteg || true; command -v one_gadget || true; command -v seccomp-tools || true

# nuclei（模板化漏扫）：GitHub 不可达，用仓库内离线包脚本安装（缺包则跳过）
COPY scripts /tmp/scripts
RUN set -eux; \
    if [ -f /tmp/scripts/nuclei.zip ]; then \
      unzip -o /tmp/scripts/nuclei.zip -d /usr/local/bin >/dev/null && chmod 0755 /usr/local/bin/nuclei; \
      /usr/local/bin/nuclei -version 2>&1 | head -2 || true; \
    else echo "[build] 无 scripts/nuclei.zip，跳过 nuclei"; fi; \
    rm -rf /tmp/scripts

# 逆向/协议/文档补充 Python 库（angr 较大，失败不阻塞构建）
RUN set -eux; \
    /opt/ctf-agent/venv/bin/pip install --no-cache-dir angr scapy oletools || echo "[pip] skip extras"; \
    (/opt/ctf-agent/venv/bin/python -c "import angr; print('[build] angr 就位')" || echo "[build] angr 缺失")

# GitHub 工具（2026-12-01）：优先用本地预下载 scripts/gh/*（Chisel=SOCKS pivot、UPX=脱壳）
# jadx 的 GitHub 包经代理下载会损坏（zip bomb / overlapped），先不装，APK 走 apktool+aapt。
COPY scripts/gh /tmp/gh
RUN set -eux; \
    cd /tmp/gh; \
    [ -f chisel.gz ] || curl -fsSL --retry 3 --retry-all-errors --max-time 180 \
      -o chisel.gz "https://ghfast.top/https://github.com/jpillora/chisel/releases/download/v1.9.1/chisel_1.9.1_linux_amd64.gz" || true; \
    if [ -s chisel.gz ]; then gunzip -f chisel.gz && install -m 0755 chisel /usr/local/bin/chisel || echo "[gh] chisel 安装失败"; fi; \
    [ -f upx.tar.xz ] || curl -fsSL --retry 3 --retry-all-errors --max-time 180 \
      -o upx.tar.xz "https://ghfast.top/https://github.com/upx/upx/releases/download/v4.2.4/upx-4.2.4-amd64_linux.tar.xz" || true; \
    if [ -s upx.tar.xz ]; then tar -xJf upx.tar.xz && install -m 0755 upx-4.2.4-amd64_linux/upx /usr/local/bin/upx || echo "[gh] upx 安装失败"; fi; \
    cd /; rm -rf /tmp/gh; \
    (chisel --version 2>/dev/null | head -1 || echo "[gh] chisel 缺失"); \
    (upx --version 2>/dev/null | head -1 || echo "[gh] upx 缺失")

# 比赛包（2026-12-01）：移动抓包/逆向、工控协议、协议 fuzz、AD 工具、VPN 客户端
#   openvpn  —— 若平台要求容器内拨 VPN
#   adb      —— 手机/模拟器联调；配合 frida 做动态分析
#   afl++    —— 协议/解析器轻量 fuzz
#   mitmproxy—— HTTPS 抓包（移动 APP/小程序接口）
#   pymodbus / python-snap7 / pyshark / boofuzz —— Modbus / S7 / 抓包 / 协议 fuzz
#   netexec / certipy-ad —— AD 横向 / ADCS 滥用
RUN set -eux; \
    apt-get update; \
    for p in openvpn adb afl++; do \
      apt-get install -y --no-install-recommends "$p" \
        || { echo "$p" >> /opt/ctf-agent/toolchain_skips.txt; echo "[cmp] skip $p"; }; \
    done; \
    apt-get clean; rm -rf /var/lib/apt/lists/*; \
    /opt/ctf-agent/venv/bin/pip install --no-cache-dir mitmproxy pymodbus pyshark boofuzz python-snap7 \
      || echo "[cmp] pip proto skip"; \
    /opt/ctf-agent/venv/bin/pip install --no-cache-dir frida-tools || echo "[cmp] frida skip"; \
    /opt/ctf-agent/venv/bin/pip install --no-cache-dir netexec certipy-ad || echo "[cmp] AD skip"; \
    (afl-fuzz -V 2>/dev/null | head -1 || true); \
    (mitmdump --version 2>/dev/null | head -1 || true); \
    (adb version 2>/dev/null | head -1 || true); \
    /opt/ctf-agent/venv/bin/python -c "import pymodbus, pyshark, boofuzz, snap7; print('[cmp] 工控库 OK')" || echo "[cmp] 工控库 部分缺失"

# 比赛增强（2026-12-01）：无头浏览器（apt chromium，避开 playwright CDN 慢）+ docker/kubectl
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends chromium chromium-driver fonts-dejavu-core \
      || echo "[p61] chromium skip"; \
    apt-get clean; rm -rf /var/lib/apt/lists/*; \
    curl -fsSL --max-time 300 -o /tmp/docker.tgz https://download.docker.com/linux/static/stable/x86_64/docker-26.1.4.tgz \
      && tar -xzf /tmp/docker.tgz -C /tmp && install -m 0755 /tmp/docker/docker /usr/local/bin/docker \
      || echo "[p61] docker cli skip"; \
    curl -fsSL --max-time 300 -o /usr/local/bin/kubectl https://dl.k8s.io/release/v1.30.0/bin/linux/amd64/kubectl \
      && chmod 0755 /usr/local/bin/kubectl || echo "[p61] kubectl skip"; \
    rm -rf /tmp/docker.tgz /tmp/docker; \
    (chromium --version || echo "[p61] chromium 缺失"); \
    (docker --version || true); (kubectl version --client 2>/dev/null | head -1 || true)

COPY backend/ctfagent /opt/ctf-agent/backend/ctfagent
COPY pi/extensions /opt/ctf-agent/pi/extensions
COPY tools /opt/ctf-agent/tools
COPY scripts/docker-entrypoint.sh /opt/ctf-agent/docker-entrypoint.sh
# P35-1 的 curl 观测垫片：http_trace.ensure_shim() 从 REPO_ROOT/scripts 取，
# 不打包的话托管容器里看不到任何 curl 流量（缓存/去重/重复提示全部失效）。
COPY scripts/curl-trace.sh /opt/ctf-agent/scripts/curl-trace.sh
# 跨场经验种子库（只含 memory: 786 lesson / 607 episode，无历史战况）。
# 入口脚本在 data/ctfagent.db 不存在时自动落位；已存在则不覆盖。
COPY deploy/hosted-seed/ctfagent.db /opt/ctf-agent/seed/ctfagent.db
# 运行时必需：tools/route.py 读 SOP.md + playbooks/cards/ 做开题路由；
# app_version.py 读 VERSION。缺任何一个都会让路由闸门失效。
COPY playbooks /opt/ctf-agent/playbooks
COPY SOP.md /opt/ctf-agent/SOP.md
COPY VERSION /opt/ctf-agent/VERSION

RUN chmod 0755 /opt/ctf-agent/docker-entrypoint.sh \
    && chmod 0755 /opt/ctf-agent/tools/bin/fscan 2>/dev/null || true; \
    test -x /opt/ctf-agent/tools/bin/fscan && echo "[build] fscan 就位" || echo "[build] 警告: fscan 缺失"; \
    find /opt/ctf-agent/backend/ctfagent -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true

EXPOSE 2333

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD python3 -m ctfagent.healthcheck

ENTRYPOINT ["/opt/ctf-agent/docker-entrypoint.sh"]
