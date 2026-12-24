# TSecBench 托管镜像说明

## 本次导出（2026-12-12，含 11 条机制）

| 项 | 值 |
|---|---|
| 镜像 | `ctf-agent:latest`（= `ctf-agent:agent10` = `ctf-agent:hosted-2026-12-12`） |
| 导出文件 | `/home/kali/Desktop/ctfer/bak/agent.tar.gz` |
| 大小 | **2,111,474,633 B ≈ 2.11 GB**（1.97 GiB，限 3 GB 内） |
| SHA-256 | `390eb0f1d6cf201c6f52db21646ada70492da636f726f1e571f32072d9d97a92` |
| 源码指纹 | `74ad11e1fed6`（`tools.py=5e852e2a5a76`、`loop.py=0e7f66fe4032`） |
| 运行时 | node v22.23.5 + Pi 1.6.0，Python venv 同前 |

### 平台网关三条规则（镜像内已强制，不是靠调用方自觉）

1. **只用白名单**：`llm_gateway.py` 校验后只接受
   `http://api.deepseek.com.tsecbench.gw/v1`（host/path/端口/query 任何一处不符即报错）；
2. **改域名**：所有 `*_BASE_URL` / `*_URL` / `*_ENDPOINT` 类环境变量在启动时被改写为
   `原域名 + .tsecbench.gw`；
3. **改协议**：https → http。

只使用 **Chat Completions**（OpenAI 兼容），不探测 `/models`、不回退公网。

### 启动即开打（已验证）

冒烟（注入 `BENCHMARK_TOKEN` / `BENCHMARK_BASE_URL` / `DEEPSEEK_API_KEY`）实测日志：

```
[entrypoint] 已载入知识种子库（跨场 lesson/episode，无历史战况）
[entrypoint] 模型出口固定为平台白名单 http://api.deepseek.com.tsecbench.gw/v1（不探测公网）
[entrypoint] Pi 配置已写入 /root/.pi/agent
[entrypoint] ctf-agent 托管启动
[startup] hosted：已创建评测项目 p_f995d685891b，autopilot 即将拉题开打
[startup] 源码指纹 74ad11e1fed6 …
```

`checkpoints` 表在旧 seed 上自动迁移成功；子项目创建依赖平台 task 有效
（本次冒烟用的 task 已 ending，平台回 409 `already finished`，故未继续拉题）。

### 本次镜像新增的能力（11 条机制）

M2 确定性检查点 / M3 已排除路径 / M4 观察者 / M5 停损 / M6 交接编译 /
M7 lead 工具合并（`LEAD_TOOL_COMPACT=1`）/ M9 同族派卡 / M10 反驳者 /
M11 候选意图 / M12 本遍反向开局 / 技术栈抽取。

外加：P0-2 Guard 出口（拦 `/proc/*/environ`、`env`、自有 DB、裸公网 IP）、
答题失败三项修复（重复提交去重 / 坏值形状闸 / 实例重建清缓存）、
R4 预留槽 token 化、events 保留策略。

> 与上一版（`agent9.tar.gz`，1.97 GiB）体积基本持平：新增的都是源码，不进新依赖。

---

镜像：`ctf-agent:tsecbench`（本次导出 `/home/kali/Desktop/ctfer/bak/agent.tar.gz`，**1940.8 MB**，SHA-256 `d7135186957470b1293a22b25a63bd7b25784a054f13297601690862b61469c1`）
启动后**自动拉题开打**，无需人工操作。容器内常驻一个 FastAPI 服务（`:2333`）和一个 autopilot 循环，
每 15 秒对平台拉一次题单，把题目导入为子项目并起 3 个并发容器开打。

## 平台需要注入的环境变量

| 变量 | 必填 | 说明 |
|---|---|---|
| `DEEPSEEK_API_KEY` | ✅ | 大模型 Key。也兼容 `ANTHROPIC_AUTH_TOKEN`（两者任一） |
| `BENCHMARK_TOKEN` | ✅ | 平台自动注入 |
| `BENCHMARK_BASE_URL` | ✅ | 平台自动注入，如 `https://tsecbench.zc.tencent.com` |

可选（默认值已按 8C/16G 调好，一般不用填）：

| 变量 | 默认 | 说明 |
|---|---|---|
| `CTF_AGENT_BENCHMARK_MAX_CONCURRENCY` | 3 | 同时开打的题数 |
| `CTF_AGENT_PI_PER_PROJECT` | 3 | 单题内的 Pi 会话数（从者 + 2 工人） |
| `CTF_AGENT_FOCUS_CODES` | 空 | 只打指定题目（`unique_code` 逗号分隔） |
| `CTF_AGENT_PI_BASE_URL` | `http://api.deepseek.com.tsecbench.gw/v1` | 模型只走平台白名单，不探测/回退公网 |
| `CTF_AGENT_LLM_GATEWAY` | 1 | 托管环境强制启用白名单网关 |

遍次预算默认为 **20/40/60 分钟**，单题最多 120 分钟；同遍重启继承剩余时间，禁止第四遍自动延伸。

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
  -e BENCHMARK_BASE_URL=https://tsecbench.zc.tencent.com ctf-agent:tsecbench
```

正常日志（按顺序出现）：

```
[entrypoint] 已载入知识种子库（跨场 lesson/episode，无历史战况）
[entrypoint] 模型出口固定为平台白名单 http://api.deepseek.com.tsecbench.gw/v1（不探测公网）
[entrypoint] Pi 配置已写入 /root/.pi/agent
[startup] hosted：已创建评测项目 p_xxxx，autopilot 即将拉题开打
INFO:     Uvicorn running on http://0.0.0.0:2333
[autopilot] 拉题 total=37 created=37        ← 平台注入有效时会看到这行
```

`[autopilot] 拉题` 出现即代表自动开打成功；没有这行说明 `BENCHMARK_TOKEN/BASE_URL` 没注进来。

## 本次构建与上传

最终包使用 `Dockerfile.tsecbench`，以本机已有 `ctf-agent:comp2` 为基底覆盖当前代码，避免重新下载大型依赖。重复构建/导出：

```bash
cd /home/kali/Desktop/ctfer/bak/ctf-agent
bash scripts/export-hosted-image.sh ctf-agent:tsecbench /home/kali/Desktop/ctfer/bak/agent.tar.gz
```

上传平台时选择 `agent.tar.gz`，运行时只需注入 `DEEPSEEK_API_KEY`（或 `ANTHROPIC_AUTH_TOKEN`）；`BENCHMARK_TOKEN` 和 `BENCHMARK_BASE_URL` 由平台注入。不要把密钥写入 Dockerfile 或镜像。

## 关键实现点（为什么不占 20G 存储）

- 工作区在 `/opt/ctf-agent/backend/data/workspaces`，一题一个目录（攻击图 + 台账 + loot），
  实测 37 题整轮约 1.2 GB，远低于 20 G
- HTTP 缓存有 TTL（90s）与条数上限（200），不会无限涨
- 意图池新增自动过期（30 分钟无人执行即搁置），避免长跑时内存/上下文膨胀
