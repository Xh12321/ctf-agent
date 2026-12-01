# TSecBench 托管镜像说明

镜像：`ctf-agent:hosted`（导出件 `agent.tar.gz`，gzip 后约 **901 MB**，远低于平台 3 GB 上限）
启动后**自动拉题开打**，无需人工操作。容器内常驻一个 FastAPI 服务（`:2333`）和一个 autopilot 循环，
每 15 秒对平台拉一次题单，把题目导入为子项目并起 4 个并发容器开打。

## 平台需要注入的环境变量

| 变量 | 必填 | 说明 |
|---|---|---|
| `DEEPSEEK_API_KEY` | ✅ | 大模型 Key。也兼容 `ANTHROPIC_AUTH_TOKEN`（两者任一） |
| `BENCHMARK_TOKEN` | ✅ | 平台自动注入 |
| `BENCHMARK_BASE_URL` | ✅ | 平台自动注入，如 `https://tsecbench.zc.tencent.com` |

可选（默认值已按 8C/16G 调好，一般不用填）：

| 变量 | 默认 | 说明 |
|---|---|---|
| `CTF_AGENT_BENCHMARK_MAX_CONCURRENCY` | 4 | 同时开打的题数 |
| `CTF_AGENT_PI_PER_PROJECT` | 3 | 单题内的 Pi 会话数（从者 + 2 工人） |
| `CTF_AGENT_FOCUS_CODES` | 空 | 只打指定题目（`unique_code` 逗号分隔） |
| `CTF_AGENT_LLM_GATEWAY` | 自动探测 | 直连 `api.deepseek.com` 可达则 0，否则 1（走 `*.tsecbench.gw`） |

## 镜像里有什么

- **运行时**：Python 3.12 venv（pwntools / z3 / gmpy2 / pycryptodome / fpylll / capstone / ropper /
  pyelftools / asn1crypto / dnfile / dncil / PyJWT / pymysql / psycopg2 / redis / ldap3 / ecdsa /
  Pillow / impacket / volatility3 …）、Node 22 + `pi`（`@earendil-works/pi-coding-agent`）
- **Web**：nmap、sqlmap、ffuf、gobuster、wfuzz、hydra、whatweb、wafw00f、dirb、
  **nuclei 3.11.1**（离线包安装，模板化漏扫）
- **Pwn**：gdb、**gdb-multiarch**、gdbserver、checksec、ROPgadget、ropper、**one_gadget**、
  patchelf、qemu-user-static（ARM/MIPS）、多架构 libc（libc6-arm64-cross）、gcc/g++/make/nasm
- **Reverse**：objdump/readelf、binwalk、**JDK（javap/java/javac）**、**apktool + aapt**（APK）、
  **upx**（脱壳）、dnfile/dncil（.NET 元数据）、capstone、**angr 10.0.7**（符号执行）、**scapy**
- **取证/Misc**：exiftool、steghide、foremost、pngcheck、**zsteg**、zbarimg、qrencode、
  sleuthkit(fls/icat)、testdisk/photorec、**volatility3（`vol`）**、tshark、tcpdump、
  **imagemagick / poppler-utils / qpdf / unrar-free / afflib-tools / ripgrep**
- **口令/密码**：**hashcat**、john、**fcrackzip**、**pdfcrack**、**crunch**、**cewl**、hydra
- **AD/网络**：smbclient、**smbmap**、ldapsearch、**kinit**、impacket 全套脚本、rpcclient、
  ncat、socat、net-tools、**arp-scan**、**telnet**
- **内网渗透（P42）**：**fscan 2.2.2**（`tools/bin/fscan`，静态 8.5MB）、**chisel 1.9.1**（SOCKS pivot）、
  **ssh/scp**、**sshpass**、**socat**、**snmpwalk**、**nbtscan**、**onesixtyone**、**proxychains4**、**nfs** 客户端
- **比赛增强（P61）**：**chromium 156**（无头渲染，`tools/render.py`）、**docker CLI 26.1.4**、**kubectl 1.30**、
  **adb + frida-tools + mitmproxy**（移动）、**pymodbus + python-snap7 + pyshark + boofuzz + afl++**（工控/协议）、**openvpn**
- **数据库**：mysql / redis-cli / psql / **sqlite3**
- **知识种子库**：`990` 条跨场 lesson（含 3 条「平台提示/人工指令」判据型 lesson）+ `752` 条 episode。
  只有经验，**不含历史战况**（projects/runs/events/nodes 全空），所以启动即干净开打

### 已知缺失（构建机不通 GitHub / Debian 源里没有）

| 工具 | 原因 | 替代方案 |
|---|---|---|
| `radare2` / `rizin` | Debian 源已移除 | `objdump`/`readelf`/`capstone`/`ropper` |
| `ghidra` | 需下载 1GB+ 发行包 | `objdump`/`capstone`/`ropper` |
| `enum4linux` / `nxc` / `crackmapexec` | Kali 专有包 | `smbclient`/`rpcclient`/`ldapsearch`/`impacket` |
| `dotnet` / `mono` / `ilspycmd` | 需 MS 源 | `dnfile`/`dncil`（元数据级分析） |
| `aws` / `kubectl` / `gcloud` / `az` / `docker` | 与 CTF 靶场无关 | — |
| `jadx` | GitHub 包经代理下载会损坏 | **apktool + aapt + JDK**（smali 级分析） |
| `go` / `rustc` | 体积大（>400MB）且非必需 | `gcc`/`g++` |
| `seccomp-tools` | Ruby 原生扩展编译失败（gem 层已跳过） | `seccomp-tools` 缺失时用 `gdb` 看 seccomp 过滤器 |
| `nikto` / `feroxbuster` / `seclists` | Debian 源没有（Kali/Go 发行） | `nuclei` + `ffuf` + `dirb` 词表 |

需要上述任一工具时，可在平台上把容器网络打开后 `pip install` / `apt-get` 现装；
镜像内置的 `/opt/ctf-agent/venv` 与 apt 源都可用（构建时已用阿里云镜像）。

## 自查（本地起容器验证）

```bash
docker run --rm -e DEEPSEEK_API_KEY=sk-xxx -e BENCHMARK_TOKEN=xxx \
  -e BENCHMARK_BASE_URL=https://tsecbench.zc.tencent.com ctf-agent:hosted
```

正常日志（按顺序出现）：

```
[entrypoint] 已载入知识种子库（跨场 lesson/episode，无历史战况）
[entrypoint] 直连 api.deepseek.com 可达（HTTP 401）→ 关闭网关改写
[entrypoint] Pi 配置已写入 /root/.pi/agent
[startup] hosted：已创建评测项目 p_xxxx，autopilot 即将拉题开打
INFO:     Uvicorn running on http://0.0.0.0:2333
[autopilot] 拉题 total=37 created=37        ← 平台注入有效时会看到这行
```

`[autopilot] 拉题` 出现即代表自动开打成功；没有这行说明 `BENCHMARK_TOKEN/BASE_URL` 没注进来。

## 关键实现点（为什么不占 20G 存储）

- 工作区在 `/opt/ctf-agent/backend/data/workspaces`，一题一个目录（攻击图 + 台账 + loot），
  实测 37 题整轮约 1.2 GB，远低于 20 G
- HTTP 缓存有 TTL（90s）与条数上限（200），不会无限涨
- 意图池新增自动过期（30 分钟无人执行即搁置），避免长跑时内存/上下文膨胀
