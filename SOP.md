# SOP —— 开题到收官的可执行流程（v2，战役量化驱动）

> 上一版 SOP 是"纪律条文"，靠人记。这一版把每一步都绑到一条**可执行命令**上，
> 因为 该轮数据说明：**我知道该停，但没停**。
> 证据：一轮战役 33/40 通关、16,400 分，但未解出的 7 题吞掉 266 min（占靶场总时长 46%）。

> **读数总入口**：`READINGS-INDEX-2026-12-24.md` —— 这一轮那十几行 `🛈 …读数`
> 各自的含义、去哪看、以及一条命令复跑（`bash tools/local_range/verify_readings.sh`，约 40 秒）。

## 0. 先看数据，再谈能力

```bash
tools/metrics.py <events.csv>
```

输出四件套：分数区间→耗时、未通关损失、最慢题、诊断。
**战役基线**（对照用）：

| 指标 | 数值 | 含义 |
|---|---|---|
| 通关/尝试 | 33/40 | 79% |
| 总分 | 16,400 | — |
| 已解靶场时长 | 315 min | 平均 9.6 min/题 |
| **未解靶场时长** | **266 min（46%）** | **最大单项损失** |
| 100-300 分档 | 10 题 / 0.5 min 人均 | 旧账秒杀，不代表能力 |
| 600-800 分档 | 8 题 / 21.3 min 人均 | 真攻坚区 |
| 900-1000 分档 | 3 题 / 23.1 min 人均 | 真攻坚区 |

**结论**：想再涨 2,000 分，边际收益最高的是「把 46% 的浪费拿回来」，
不是「把 21 min 的攻坚压到 15 min」。

## 0.1 能力索引（2026-11-09 新增，先看这个再看路由表）

```bash
python3 tools/capindex.py --check     # 校验 tools/CAPABILITIES.md 是否最新
python3 tools/capindex.py --missing   # 还没收录触发形状的工具清单
python3 tools/capindex.py --smoke     # 逐条跑子命令 --help，抓写错的路由（rc=1=必修）
```

`tools/CAPABILITIES.md` 是「**看到的形状 → 第一条命令**」的全量路由表，已接进
CTF/二进制两个系统提示模板。它是 §1c 路由表的机器可读版本，二者同源
（`backend/ctfagent/agents/capability_index.py` 的 `ROUTES`）。

**为什么单独开一节**：上一轮 12 小时战役里 152 个自研工具只被调用过 7 个
（4.6%）。文档写了但不进模型视野 = 没有这个能力。新增工具或改触发条件后必须
重跑 `capindex.py` 并提交 `CAPABILITIES.md`，否则提示词与文档会漂移。

**当前覆盖**：236 条路由，`tools/**` 下的第一方工具 100% 收录（vendored 的
dirsearch / regress_cases / protocol 除外）。提示词采用两级渲染——前 18 条给
完整命令与判据，其余给「形状 → 工具路径」，全量表格在 `CAPABILITIES.md`。

**三层检索（2026-11-17 补）**：① 能力索引/`route.py`（关键词精确层）→
② `semroute.py`（FTS5 宽召回，观察词被截断/记不全时兜底）→
③ `cve.py`（漏洞情报层：指纹→CVE→现成 PoC，KEV 在野利用加权）。
route 判 3（无命中）后先过 ②③ 再手搓；多会话同题先 `lease.py` 抢工位。

**新增工具时的四步**（缺一步就会被判 STALE）：
1. 在 `backend/ctfagent/agents/capability_index.py` 的 `ROUTES` 里加一条
   （触发形状写**响应特征**，不写题名/题号）；
2. `python3 tools/capindex.py` 重新生成 `CAPABILITIES.md`；
3. `python3 tools/capindex.py --smoke` —— **必须 rc=0**。它会逐条跑
   `<工具> <子命令> --help`，只有 argparse 回 `invalid choice` 或脚本加载期
   错误才判 FAIL；缺实参是 SKIP（命令形态对、只是没给真实目标）。
   本轮靠它抓到 4 条写错的子命令（sqlchain/macwin/gore/dbg）。
4. `python3 -m pytest backend/ctfagent/agents/test_capability_discovery.py -q`。

## 1. 开题（第 0 分钟，不写一行 exploit）

```bash
tools/route.py record --task <code> --observe '<你看到的形状, 一句话>'   # G0 路由闸门（强制）
tools/budget.py open <code> --score <N>          # 建档，按分数定预算
tools/fingerprint.py <题目源码/附件目录>          # 指纹 → 攻击家族雷达
tools/checkdiff.py <源码目录>                     # 校验/实现差异清单
tools/triage.py <bin>（二进制题）                 # IO 模型/信号/壳/imports
```

### G0 路由闸门（硬性，不写第一个请求之前必须过）

**为什么要它**：有一轮 15 题里至少 6 题所需能力**早就在仓库里**（IDOR 枚举、反射净化器画像、
include 四通道、sink 可达性判死），卡片与路由表全都在 —— 但仍然手搓 curl。
根因是"文档化 ≠ 可发现"：没有任何机制强迫我过一遍路由表。

**闸门规则**：
1. 用**一句话**描述你看到的形状（"URL 里像 ID 的数字"、"过滤是 str_replace 删 ../"…），
   跑 `route.py record`。它会把 SOP 路由表 + 全部卡片按中文二元组/英文整词匹配，
   并落一条 `work/<code>/route.json`。
2. `route.py check --task <code>` 必须在写第一个手搓请求前通过（rc=0）。
3. **命中就必须先跑现成工具**；确实不适用才手搓，并在 `--reason` 里写清为什么。
4. 无命中 → rc=3，允许手搓，但理由要落到记录里（事后复盘时这就是"新能力缺口"的来源）。

```bash
tools/route.py check --task <code>     # rc=3 = 还没过闸门，回去 record
```

### 1a. 有源码/有协议：先建模，再谈攻击（v2）

```bash
tools/fingerprint.py <源码/附件目录>            # 家族雷达（照旧）
# 密码族：先把规范变成可执行模型 + 约定对齐，再离线挖判别器
python3 tools/mine.py plan --rounds 5 --word-bits 6 --n-words 16   # rc=3 立刻换题
# 黑盒变换族：先做逐单元可分离性检验，别先统计周期性
python3 tools/decomp.py --selftest && python3 -c "..."            # 见 tools/README.md
# 搜索/游戏族：编码未知也能解
python3 tools/search.py --selftest
```

### 1c. 每 30 分钟看一次预算表

```bash
python3 tools/board.py --selftest        # 首次校验
# 运行期：board.open(code, score, family) / tick(minutes, stall=True) / plan()
```
`plan()` 已按 `分值 / (已投分钟 + 1 + 8×无进展)` 排序，`switch`/`stop` 由 stall 上限与同族熔断自动给出。

**三条 v2 硬规则**：
1. 每个实验先在账本登记（`thrash.py log`），**定性结论不算证据**，以不可行结案必须附定量数据。
2. 同族连续 2 次失败 → `thrash.py` 报 BLOCK，立即换族/换题，不许"再试一次"。
3. 任何 flag 只能经 `gate.py verify` 出口；验证器不过就不许提交（连续 2 次失败熔断）。

**硬规则**：`fingerprint` 输出里权重 ≥ 20 的项，必须在 journal 里逐条写
"采纳/排除 + 一句理由"。不写不许进第 2 步——这是防止"看到线索却不采信"。

### 1b. 凡是"可以反复问服务"的题：先算预算再开打

```bash
tools/oracle.py plan --kind rsa_parity --nbits 1024                    # RSA 奇偶 oracle
tools/oracle.py plan --kind rsa_cmp    --nbits 1024 --pt-bits 128      # 比较位变体
tools/oracle.py plan --kind crt_noise  --groups 133 --deg 16 --secret-bits 512
tools/oracle.py plan --kind integral   --blocks 32 --box-bits 6
```

结论只有三档：`enough` 开打 / `tight` 先优化 / **`hopeless` 立刻换建模（退出码 3）**。
**先算三问**：①每次问拿多少 bit ②总共需要多少 bit（含前导零这类隐形成本）
③配额按什么计（请求？block？）。
> 「预算不够」的第一嫌疑是**建模错**，不是题不可做：换一次建模再判 hopeless。

### 1c. 信号 → 工具路由（命中即用，别手搓）

| 看到的信号 | 第一条命令 |
|---|---|
| 服务回显"奇偶 / 两坐标之和 mod 2" | `tools/rsaoracle.py --selftest` → 接入 `recover()` |
| 带噪候选值（每次 k 个仅 1 真）+ 可选多项式/模数 | `tools/polygf2.py demo --bits 512` |
| 随机 S 盒 + 位置换 P 的 SPN、可任意加密 | `tools/integral.py --selftest`（先 `probe()` 判适用域） |
| 大段查表/置换代码、密文只有一两组 | `tools/ciphertable.py --selftest` |
| `printf(buf)` 且可控制 buf | `tools/fmtstr.py plan --target .. --value ..` |
| f-string / eval 白名单 jail | `tools/fstringgen.py gen --target .. --whitelist ..` |
| 启动打印 `leaked: 0x...` 的 PIE | `tools/binleak.py base --leak .. --offset ..` |
| 块间差分恒定 / 换一字节输出差分张成 ≤8 维 | `tools/cryptolab/septable.py probe --pairs ..`（线性尾部→逆线性建表） |
| 解密接口只回比特长度/坐标奇偶等值域粗信号 | `tools/coarsebisect.py plan --nbits .. --pt-bits ..`（无回绕标定二分） |
| 回显被改/被剥但不知道改了什么（XSS/反思型） | `tools/webprobe/reflect_sink.py probe --url .. --param ..`（净化器量化+按上下文合成，状态机分辨"执行了但参数不对"） |
| URL/表单里出现像 ID 的数字 | `tools/webprobe/objid_fuzz.py probe --url '..{id}..' --known <自己的ID> --span 900`（先学 401/404 语义再扫；`--action --observe` 管"后果在别处"） |
| 认证可能来自请求头 | `tools/webprobe/header_identity.py probe --url ..` → `sweep --header X-UserId --end 120000`（含无连字符拼写变体） |
| 用户输入进了 include/require/模板加载 | `tools/webprobe/include_probe.py probe --url .. --param .. --path /flag`（读→远程包含→data→input 四通道排名） |
| 提交表达式但只回一个数字（行数/长度） | `tools/oracle_num.py calibrate/filter/findglobals/extract`（`1 if cond else 0` 布尔化 + ord 二分） |
| 401/403 但页面显然有内容 | `tools/webprobe/method_matrix.py probe --url ..`（9 方法×覆盖头，仅 2xx 算绕过） |
| 参数改了没反应（疑名字不对） | `tools/webprobe/param_names.py probe --url .. --base-name user_id --values 14,9999`（双值差分判活） |
| 注册/向导多步流程走不通或跳回 | `tools/webprobe/wizard.py walk --start .. --probe '{{7*7}}' --expect 49`（逐字段注入） |
| 写接口正常但找不到渲染点 | `tools/webprobe/secondorder.py scan --seed .. [--read ..]`（二阶渲染） |
| 延时/反序列化/竞态疑似"全无反应" | `tools/webprobe/sinkpreflight.py timing\|deser`、`tools/webprobe/race.py run`（先判可达性再决定投入） |
| 载荷要穿过日志/请求头/JSON 才被执行 | `tools/escapechain.py run --payload .. --channel access-log-apache --check php`（**先算落地字节再判能否编译**；被通道转义改坏时它会给出单引号/无引号替代并 rc=3） |
| 过滤是"删掉某些串"（str_replace 一类） | `tools/bytepass.py solve --remove '../,./' --target '../'`（再生绕过自动反解；无解时给绝对路径/编码变体） |
| 模板注入但上下文为空 | `tools/objgraph.py scan --engine django --url '..{P}..'`（按引擎列高价值对象路径；密钥副本常在签名器/会话/消息存储上） |
| 客户端包里有高熵密文 + Base64/证书/常量 | `tools/keyforge.py apk <file.apk> --prefix 'flag{'`（素材组合搜索；证书只取单张 DER） |
| APK/asar 里密钥是运行时拼的 | `tools/jseval.py sweep <main.js>` → `func --name derive*`，结果喂 keyforge |
| .so 有 "expand 32-byte k" + 二进制帧 | `tools/nativeproto.py scan <so>` → `replay --auto-role`（响应 HMAC 自证） |
| 网关 403 但后端可能把 %5c/%2f 当归一化 | `tools/webprobe/routebypass.py path --url .. --public /login` |
| 只有默认站点 / 旁路指标页有 vhost 名 | `routebypass.py host --metrics http://h:9100/metrics` |
| WAF 只拦字面参数名 | `routebypass.py param --field q --value hello` |
| 回调签名/授权串可疑 | `tools/sigaudit.py mac --params .. --sign .. --material cert=..`；`scope` 测作用域 |
| 应用允许填模型 base_url（Agent 审计） | `tools/templates/llm_agent_hijack.py serve --port 8001`（system 里常直接有 flag） |
| 根路径空但 /actuator 有响应 | `tools/webprobe/actuator.py scan` → `jolokia` → `exploit`（三步链） |
| Next.js + POST / + Next-Action | `tools/webprobe/rsc.py discover` → `exec` |
| 前端 dev server/sourcemap 可读 | `tools/webprobe/srcmap.py vite --url .. --out src` / `routes --try` |
| JSON 里有 parent_ref/expand* | `tools/webprobe/refwalk.py walk/expand/lookup` |
| 登录前有 PoW 难度 | `tools/pow.py solve --challenge-url .. --post 'nonce={N}'` |
| 数量/金额异常、2^31 边界 | `tools/wrapcalc.py plan --unit-price .. --threshold ..` |
| 8545/8301 + isSolved 判据 | `tools/evmrpc.py probe/auto`（读判据→写状态→复读） |
| 读文件参数 path=/file= | `tools/webprobe/fileparam.py probe --url '..path={P}'` |
| 同一请求有多种"长得一样"的结局 | `tools/respforensics.py calibrate --url '..{P}..'` → `classify`（**先标定 不存在/空/致命 三态**；0 字节通常是"读了且执行失败"而不是"不存在"） |

**判据闸门（新）：先问"这个响应差分意味着什么"**

### 判据闸门 2：先问"这个状态是不是我自己搞坏的"（自污染）

有一轮我把载荷放进访问日志，载荷被通道转义改坏 → 生成的文件含语法错误 →
该文件此后**永远返回 0 字节**。我把它读成"没写进去"，于是继续换 payload，
三种补救写法全无效，最后靠**重开容器**才恢复。坏状态是我自己造的，而且有明确特征。

两条可自动识别的形态，**开题后每换一个攻击点就跑一次**：

```bash
tools/selfpoison.py drift --url 'http://h/p?f={P}' --value /etc/hostname --n 5
tools/selfpoison.py stuck --url 'http://h/p?f={P}' --values '/etc/hostname,/etc/passwd,/nope'
```

| 形态 | 判据 | 含义 | 处置 |
|---|---|---|---|
| **drift** | 同一请求连发 N 次，指纹在变（尤其尺寸单调增大） | 我的探测在**改服务端状态**（日志追加/计数器/缓存） | 此时的"差异"不能当漏洞证据；先换只读观察点 |
| **stuck** | N 个语义不同的值给出**同一指纹** | 输入对响应无影响 | 若该点**曾经**对不同值给过不同响应 → **环境已被我污染**，先重置 |

**自污染优先原则**：`stuck` + 曾经不同 → **先重置环境（重开容器最快）**，
不要继续调 payload。只有当"重开/换会话/换等价的未污染观察点"三条都排除后，
才把这个点判成"没到 sink"并换攻击面。

**同时记住反向纪律**：写坏环境最常见的成因是载荷被通道改写。
落载荷进日志/请求头/序列化结构之前，先 `tools/escapechain.py run --channel <通道> --check <语言>`
预演落地字节。
- 反射型：**载荷被原样回显 ≠ 没漏洞**，要看文案——`can't use '<tok>'`＝该 token 被点名拦；
  `alert with X instead of "XSS"`＝**载荷已执行**只是参数不对（常见：服务端把字面量 XSS 删了，用拼接/fromCharCode）；
  载荷整体消失＝净化器删掉（换上下文：属性注入不需要 `<`）；`Good Luck/Start`＝根本没进 sink。
- 对象型：`401/403` 一般＝**存在但不属于我**（不是"不存在"）；`200 空壳`才是"不存在"。
  动作类接口若"不返回内容"，必须把**副作用页面**拉出来做基线 diff（而且基线要在动作**之前**取）。
- 头认证：同一身份头的拼写差异（`X-UserId` vs `X-User-Id` vs `X_Uid`）本身就是一道坎，
  别试 3 个变体就判"不认头"。
- 数值 oracle：错误回显里带 id 时，必须先做**数字归一化**再聚类，否则每条都是"新身份"。

**建模闸门（打之前先过，避免整段空转）**
1. **黑盒变换题**：先做**可分离性检验**（单字节扰动→差分子空间秩；块间差分是否恒定），再谈仿射/统计。
   把整体当"单 S 盒"拟合必然 inconsistent —— 这是模型错，不是题难。
2. **粗粒度预言机**：先求**无回绕的可比性**（乘子让 `m·f < n`）再二分；K 要同时满足
   `K <= nbits-3`（无回绕）与 `K >= 2·pt_bits`（分割点分辨率 ≤1）。只满足前者会卡在固定位宽收不拢。
3. **任何模型必须过留出验证**：≥10 组新鲜样本逐位一致，或 `pow(m,e,n)==ct` 自证；无验证按未验证处理。
4. **格式前置**：提交口(flag/checker/协议)的接受格式在第 10 分钟内枚举一次，别在最后 20 分钟才发现"答案对、格式错"。

### 1d. 新环境第一件事

```bash
bash <REPO>/tools/preflight.sh         # 环境缺件清单（PEP 668 感知；无 root 时打印精确安装命令）
bash <REPO>/tools/selftest_all.sh --fast   # 开局快检：跳过 7 个慢工具（~2min / 100 工具）
# 需要全量时（如修完工具/收工前）：bash <REPO>/tools/selftest_all.sh   （~4.5min / 107 工具）
```
环境缺件（binutils/gcc/pycryptodome）时工具应"自检通过 + 明确 SKIP 或安装提示"，
不应崩栈；若崩栈按报错修，别带着残缺环境开题。

**开题 60 秒决策表**（来自实在的题，别凭感觉）：

| 你看到 | 直接去 |
|---|---|
| 依赖 `python_jwt==3.3.x` | CVE-2022-39227，签名复用重打包 |
| `buildConstraintViolationWithTemplate` | EL 注入 + 反射绕黑名单 |
| `mmh3` + 布隆 | Aumasson–Bernstein 通用多碰撞（16B 加倍成 32B） |
| 前置缓存丢弃 `Transfer-Encoding` | 缓存投毒（cache-key ≠ 后端解析） |
| CSIDH + `set(primes)` | 参数注入：重复小素数过强度检查 |
| `happiness`/`popcount` 型加密 | 先跑 `equiv.py`，命中即转线性组 |
| 二进制不输出（`strace` 无 write） | 立刻 `DEAD_DYNAMIC`，转静态 |
| 自定义 Unpickler | 审计未被 `die()` 的 opcode，做 trampoline |

## 2. 攻坚（每 3 次失败强制过一次闸门）

```bash
tools/budget.py tick <code> --stall            # 无进展记一次
tools/budget.py tick <code> --note "证据…"     # 有证据会**回退** stall
tools/budget.py status                         # 看是否该止损（退出码 3 = 触发）
```

**为什么用"无进展计数"而不是"计时"**：
计时会惩罚"稳步前进但慢"的题（花了 64 min 但一路有证据，值）；
而 某题那种 72 min 全在同一个假设上空转，才该被拦。

预算表（`STALL_LIMIT`）：300 分→6 次，500→9 次，800→12 次，1000→16 次。

### 2.0 卡题升级决策表（单点真理，借鉴 sapper-v2 4.6）

> "看情况决定"= 不决定。这张表就是梯子，不许跳级，也不许在该升级时吝啬。

| 该题已耗时 | 动作 | 成本 |
|---|---|---|
| 0-10 min 无进展 | 换**正交攻击面**（换协议/身份/判定入口，见 §1b 两个假设规则） | 免费 |
| 10-20 min | 给在打的工人发**战术纠偏**（先 peek 看它卡在哪，不要盲发） | 免费 |
| 20-30 min | 派**旗舰模型**（model_chain 的强档）从不同角度重开一路 | 只允许在这张表的这一行花旗舰 |
| 30-45 min 旗舰仍卡 | **止损**：kill + 记录 WHY（`thrash.py log`），投 easy 队列；旗舰跑到链中途可延到 45 | 换题 |
| easy 队列非空 | **绝不**把旗舰花在当前题 | — |

三条硬纪律：
1. **先易后难的底线**：easy 队列非空时禁止攻坚 hard 题——分数先锁住再谈深度；
2. **换角度 ≠ 换表述**：同族 payload 变体是同一假设（§1b），w2 必须走正交路线；
3. **parked 不reopen**：除非拿到新证据（新漏洞/新凭据），parked 题禁止重开。


### 2.1 买不买 hint（P5 闸门，别靠感觉）

**硬门槛**：已否掉 3 个假设 **或** 20+ 轮无进展。没到门槛不问（问也是浪费一次机会）。
到门槛后用同一把尺子算两个期望值（单位都是分，`open_rate` 是开新题的机会成本）：

```bash
tools/budget.py hint --score 700 --stall-rounds 22 --rejected 3 \
                     --p-solve 0.25 --cycle-min 8 --hint-penalty 0.2 --open-rate 25
# rc=4 → 该买；rc=0 → 继续自己解 / 换题
```

| 量 | 含义 |
|---|---|
| `EV_cont = p_solve·score − (1/p_solve)·cycle_min·open_rate` | 继续硬解：期望轮数 × 单轮成本换算成机会成本 |
| `EV_hint = p_after·score·(1−hint_penalty) − 0.5·cycle_min·open_rate` | 买 hint：把握涨（默认 +0.45，封顶 0.95）但按比例扣分 |
| 决策 | 过门槛 **且** Δ = EV_hint − EV_cont > 0 才买 |

买完**必须**写一句「提示改变了哪个假设」，否则等于没买（下次还会卡同一处）。


触发闸门后**只允许三选一**（工具会打印）：
1. 证据不足 → 先补 triage 卡片，再过"线性化 / 转格 / 不变量重述"三问；
2. 换题（保留容器，开新题，别串行空烧）；
3. 降级：写下可证伪预测，产出可复用片段，收工。

## 3. 结构化假设（对付"不明字节串/不明小函数"）

```bash
tools/blobfit.py --hex <密文hex>        # 结构假设排行榜（配对/去交织/位平面/XOR）
tools/equiv.py --expr "<可疑小函数>"     # 等价性检验（能否线性化）
tools/checkdiff.py --checklist          # 无源码时人工过清单
```

**某题教训**：我先穷举单字节 XOR 才想到配对。
`blobfit` 现在会**先**跑配对/去交织，并对"下标是否构成完整置换"加权 30 分—— 某题的密文在该工具下配对假设得 148 分、次名 50 分，一秒定案。

**某题教训**：`happiness = popcount` 这一步我靠想了很久。
`equiv.py` 对真实函数 577/577 命中共给出"转 GF(2) 线性组"的结论。

## 4. 实弹与收官

```bash
# 一次性机会（提交/解密）前必须先本地端到端过
tools/templates/exploit_three_stage.py
tools/tsecbench.py win <code> --flag '<flag>' --lineage self-derived|searched|...
tools/budget.py hint --score <N> --stall-rounds <R> --rejected <K>   # P5：该不该买 hint（rc=4=买）
tools/budget.py close <code> --why solved
```

**lineage 纪律（防能力高估）**：
`searched` 的题不许算进"自解能力"，某轮战役 11 题里有 7 题是 searched——
真实自解率是 4/11，不是 11/11。`metrics.py` + `journal.py --lineage` 一起看。

**先 submit 后 close**：close 之后 submit 会假拒绝（`correct:false`）。

## 5. 每役结束必做（10 分钟，回填）

1. `tools/metrics.py` 存档，与 战役基线对比；
2. 未通关题逐题判定：**缺武器**（→ 回填 playbooks/radar）还是**缺止损**（→ 调 budget 预算）；
3. 新出现的"指纹→家族"映射回填 `tools/fingerprint.py` 的 RULES；
4. 老题复现脚本进 `work/<code>/`，并把"一句话破局点"写进 playbook 对应章节。

## 反模式清单（本战役真实踩过）

- ❌ 让程序跑起来再想办法（无 write 调用，gdb 追死循环浪费整段上下文）
- ❌ 随机 nonce 当成可复用（白试多轮）
- ❌ 缺环境就放弃本地复现（Sage 缺失导致  只能纸上推理）
- ❌ 一个假设失败就换整个方向，而不是做**能一次证伪多条**的最小实验
- ❌ 把"搜到 writeup"当成"解决了"——分数是分数，能力是能力
