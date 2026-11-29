# tools/

本目录只放 **Kali 默认没有** 的渗透辅助脚本。系统已装的 nmap / ffuf / nuclei 等不要复制到这里。

智能体必须用 **仓库绝对路径** 调用（工作区 cwd 不是仓库根），禁止 `which jsfinder` / `which bypass-403`。

| 工具 | 路径 | 用法 |
|------|------|------|
| JSFinder（Threezh1） | `tools/JSFinder/JSFinder.py` | `python3 <REPO>/tools/JSFinder/JSFinder.py -u <url> -ou js_urls.txt -os js_subs.txt` |
| bypass-403（iamj0ker） | `tools/bypass-403/bypass-403.sh` | `bash <REPO>/tools/bypass-403/bypass-403.sh http://<host> <path>` |
| binsecrets（自研） | `tools/binsecrets/binsecrets.py` | `python3 <REPO>/tools/binsecrets/binsecrets.py xor <file>`（单字节 XOR 藏密）/ `fp <file>`（算法常量指纹）/ `near <file>`（关键词邻近串） |
| cipher_sweep（自研） | `tools/binsecrets/cipher_sweep.py` | `python3 <REPO>/tools/binsecrets/cipher_sweep.py --ct <hex|@file> --pad <hex|@file> [--prefix 'FLAG{'] [--counter\|--deep\|--dual]`（密文表+pad 表组合未知时全参数一次扫:xor/add/sub/rsub × 前后置旋转 × 常数 × 双表 × 计数器;`--selftest` 自检;无候选时打印周期 pad 可行性剪枝） |
| gopclntab（自研） | `tools/binsecrets/gopclntab.py` | `python3 <REPO>/tools/binsecrets/gopclntab.py <go二进制> [--prefix main.] [--json]`（剥符号 Go 的函数名→运行时地址表,可直接喂 gdb;Go1.18+ 精确/1.20+ 支持误报自弃） |
| fnv32_mitm（自研） | `tools/binsecrets/fnv32_mitm.py` | `python3 <REPO>/tools/binsecrets/fnv32_mitm.py --target 0xNNNNNNNN [--len 8] [--alphabet alnum]`（FNV-1a-32 哈希校验不限字符集时的选择原像,中间相遇+分块防 OOM） |
| jailbreak（自研） | `tools/jailbreak/pyjail.py` / `picklejail.py` | `python3 <REPO>/tools/jailbreak/pyjail.py --popen 'cat /flag*'`（受限 builtins 载荷）/ `picklejail.py --probe-class builtins getattr` → `--enumerate` → `--run --index N --func popen --arg 'cat /flag*'`（受限 unpickler 逃逸弹） |
| loot（自研） | `tools/loot/loot.py` + `loot_ledger.json` | `python3 <REPO>/tools/loot/loot.py list`（查台账）/ `add --context .. --kind .. --secret ..`（登记）/ `gen --theme "VM KEY 07"`（主题候选 ≤64） |
| firstblood（自研） | `tools/webprobe/firstblood.py` | `python3 <REPO>/tools/webprobe/firstblood.py http://host:port`（新容器首动作：响应头 flag 泄漏扫描＋指纹＋关键路径 catch-all 识别＋端口速扫[超时重试]＋下一步建议[JWT/空body/静态目录/产品名规则]） |
| themename（自研） | `tools/webprobe/themename.py` | `themename.py --url http://h/ --probe [--dirs /db,/backup] [--extra 词]`（页面主题词→拼音/英文→文件名×扩展名直打 403/可疑目录;空面板=数据落盘时第一发;`--selftest`） |
| diffuzz（自研） | `tools/webprobe/diffuzz.py` | `diffuzz.py --url 'http://h/login' --data 'u={P}&p=x' --payloads 'a;b;c' [--keywords re]` / `--tcp host:port --encoding hex -w payloads.txt [--split N --delay S]`（差分 oracle 探测:HTTP/TCP 双模式,RST/0B干净关闭/时延/关键词自动聚类;手搓循环前无条件先跑;`--selftest`） |
| phpgadget（自研） | `tools/webprobe/phpgadget.py` | `phpgadget.py extract <泄露页.html>`（类/魔术方法/调用边/sink 链提取）/ `build --spec '<JSON>' [--b64]`（serialize 构造,防手写长度/引号/NULL 格式坑;`--selftest`） |
| fastcgi（自研） | `tools/webprobe/fastcgi.py` | `fastcgi.py baseline\|fuzz\|bypass\|attr host:9000` / `rce host:9000 --script /var/www/html/x.php --code '<?php ...' [--split 8 --delay 0.05]`（php-fpm 直连套件:参数策略画像→绕过语料→PHP_VALUE RCE→RST 归因;`--selftest`） |
| cmdrelay（自研） | `tools/webprobe/cmdrelay.py` | `cmdrelay.py run --url <注入点> --cmd '<命令>'` / `topology`（命令注入中继：ping 消音前缀＋<pre> 抓取＋黑名单安全传输＋内网拓扑侦察） |
| corporate_weak（自研） | `tools/wordlists/corporate_weak.txt` | 企业主题弱口令模式词表 3.1 万条（`make_corporate_weak.py` 生成）；unix_passwords 未中后的单账号超集档 |
| vpn_up（自研） | `tools/vpn_up.sh` | `bash <REPO>/tools/vpn_up.sh`（tun0 探活＋sudo openvpn 重连＋90s 轮询；沙箱重置后必跑） |
| tsecbench_status（自研） | `tools/tsecbench_status.sh` | `bash <REPO>/tools/tsecbench_status.sh [题号...]`（跑分一键状态：VPN/进度/is_completed/容器地址；凭据从 env 或 uploads/agent提示词接入.txt 自动提取） |
| tsecbench_submit（自研） | `tools/tsecbench_submit.sh` | `bash <REPO>/tools/tsecbench_submit.sh <题号> <flag>`（submit 校验 correct:true 才 close + 进度复核；防 close 早于 submit 的不可逆错误） |
| waffp（自研） | `tools/webprobe/waffp.py` | `waffp.py --url <login> --field <param> --context sqli\|cmd\|xss`（WAF 规则画像:单 token 电池→封/放清单+差集载荷建议;被拦时自动跑 **7 编码通道矩阵** gzip/multipart/chunked/get/hpp/dblenc） |
| login_bypass（自研） | `tools/brute/login_bypass.py` | `login_bypass.py --url <login> [--user admin]`（登录注入矩阵:注释族/恒真族×通道重试×302/新Cookie/体diff 三态判命中×旗跟进;`--selftest` 埋靶） |
| channels（自研,库） | `tools/webprobe/channels.py` | 请求编码通道库(7 通道),waffp/login_bypass 共用;`probe_channels(sess,url,fields,is_blocked)` |
| jwtkit algprobe（自研） | `tools/cloudprobe/jwtkit.py` | `jwtkit.py algprobe --url <exchange> --field <f> [--header kid=k,jku=/files/x.json]`（假签名遍历 alg,错误梯度聚类定位被接受算法;实战教训） |
| jwtkit kidfile（自研） | `tools/cloudprobe/jwtkit.py` | `jwtkit.py kidfile <原token> --known README.md=/tmp/README.md --url <验证端点> --match '管理员\|admin' [--role admin] [--pem 公钥.pem] [--no-devnull]`（kid=本地文件时:路径形式 ../×N+绝对目录×子目录 × 密钥变体 raw/strip/±换行/去BOM 全矩阵签发重放;含 /dev/null 空密钥与 RS256→HS256 混淆;`--kidfile-selftest`） |
| tsecbench CLI（自研） | `tools/tsecbench.py` | `python3 <REPO>/tools/tsecbench.py status\|start <code>\|submit <code> <flag>\|close <code>`（token 自动发现;submit 过才 close） |
| slab CLI（自研） | `tools/slab.py` | `python3 <REPO>/tools/slab.py status\|info <code>\|start <code>\|submit <code> <flag>\|close <code>\|rules`（slab-match 平台，另一套协议；AccessKey 自动发现；`--selftest` 离线自检） |
| telnet_brute（自研） | `tools/brute/telnet_brute.py` | `python3 <REPO>/tools/brute/telnet_brute.py -H <host> [--users …] [--passes …] [-t 6]`（telnet 弱口令：IAC 协商状态机 + 命中即停 + 概率排序候选；镜像模式 `--mirror`） |

依赖：本机已有 `python3-requests`、`python3-bs4`、`curl`、`figlet`，不必再 pip。
- `brute/ssh_brute.py` — SSH 弱口令爆破(paramiko;镜像优先/命中即停/--hunt 自动旗猎;走 perl 桥时 -H 填桥地址)
- `brute/http_brute.py` — HTTP 表单爆破(自动校准失败基线;命中即停;支持固定 cookie/附加字段)
- `wordlists/users_common.txt` — 通用用户名表(角色/服务/拼音);`make_corporate_weak.py --themes 词1,词2` 支持运行时收割主题词现场扩表
- `brute/http_brute.py --selftest` — 上场前埋靶回归(双场景验证命中检测);支持 `--start-line N` 断点续跑、neterr 统计、ETA 预算提示
- `brute/redis_resp.php` — 无 redis-cli 的 Redis 探针(host/auth/command 三参,webshell 场景直用)
| kbfind（自研） | `tools/kbfind.py` | `python3 <REPO>/tools/kbfind.py --any Dify,Next.js,React2Shell`（本地知识库检索：web 检索前必跑；命中 references/pocs/SKILL 行即读全文；AND 语义直接给多词；退出码 1=无命中可接 `\|\|`） |
| react2shell（自研 PoC） | `skills/pentest-kit/pocs/react2shell_rce.py` | `react2shell_rce.py http://host:port/signin ['cmd']`（CVE-2025-55182 React2Shell 一发 RCE；无需有效 action id；命令 base64 装载免引号地狱；输出 x-action-redirect 头带内回显） |
| calib（自研） | `tools/protocol/calib.py` | `calib.py --tcp host:port [--tls] [--extra 探针]`（服务题第一动作:协议/输入校准行为矩阵——定界方式/输入语义[hex解码 vs 原始字符串逐字符]/error oracle 自动判定;`--selftest`;建模前必跑,实战教训） |
| query（自研） | `tools/protocol/query.py` | `query.py --tcp h:p ask '00'` / `sample --pt '00' --n 120 --out ~/ctf-data/x.jsonl [--par 4] [--parse 'ct: {n} {c}']`（裸TCP采样器:prompt定界快读0.27s/q级、断点续采、增量落盘 ~/ctf-data 跨回合;`--selftest`） |
| cipherlab（自研） | `tools/cryptolab/cipherlab.py` | `cipherlab.py analyze --pairs pairs.json` / `--records samples.jsonl --nonce-key nonce --ct-key ct [--out r.json]`（黑盒密码结构分析一次跑全链:分离性/块周期→A(b) GF(2^8) 数乘掩码拟合→B(n) GF(2) 仿射拟合[消元矛盾+留出集双保险];GF 原语全 selftest,手工两轮的链路一键出） |
| journal（自研） | `tools/journal.py` | `journal.py start 题号 --cat crypto --pts 600` / `log 题号 '发现X'` / `retro --ch 题号 --searched yes --missing '...' --technique '...'` / `show 题号` / `report`（战役复盘飞轮:时间线/搜索依赖/缺失知识结构化落盘 ~/ctf-data/journal.jsonl,report 汇总输出该补的知识;`--selftest`） |
| session_bootstrap（自研） | `scripts/session_bootstrap.sh` | `bash <REPO>/scripts/session_bootstrap.sh [--no-vpn] [--full]`（回合开局一键:git-repair→pip[wheel缓存]→工具自检→VPN;消灭每回合 5-15 分钟运维开销） |
| pcap_extract（自研） | `tools/pcap_extract.py` | `python3 <REPO>/tools/pcap_extract.py <file.pcapng> [--field data] [--xor-key 'k3y']`（pcap/pcapng→HTTP 请求流:逐连接提取+重传去重+IP总长裁剪;`--field` 拼各请求 JSON 体字段为 hex 流,`--xor-key` 直出明文;自动 TSval 单调性验序,乱序给锚点表;取证流题第一发,`--selftest`） |
| java_dep_decompile（自研） | `tools/java_dep_decompile.sh` | `bash <REPO>/tools/java_dep_decompile.sh <group:artifact:version> [类名ERE] [--sig]`（maven central→jar→javap 一条龙;框架行为是题眼时**先反编译后推理**,版本号记忆不可靠;`--sig` 只看签名;实测复现 HV SimpleELContext resolver 链） |
| el_inject_gen（自研模板） | `tools/templates/el_inject_gen.py` | 复制到挑战目录后改配置区再 `smoke`/`ls <a> <b>`/`read <k>`（受限字符集 EL 注入生成器:数据段大写+运行时 toLowerCase、整数 `[[]×n].size()`、反射名运行时拼、本地 WAF 断言+回显三态分类;配合 playbooks/web.md §2 决策树,`--selftest`） |

## 复盘沉淀的自研工具(P8 + P9,全部带 `--selftest`,退出码 0=通过)

| 工具 | 用法 | 一句话 |
|------|------|--------|
| `tools/budget.py` | `budget.py tick --note "证据"` | 按分值定 stall 上限,满额 rc=3 止损 |
| `tools/metrics.py` | `metrics.py --events run-x.csv` | 事件表→分数档位耗时基线 |
| `tools/infotheory.py` | `infotheory.py crc --keybits 512 --candidates 64 --queries 60` | 信息率算"武器够不够",不够 rc=3 |
| `tools/keyblob.py` | `keyblob.py --key priv.key --der raw.der` | 残缺私钥/DER 重建(顺序无关自证) |
| `tools/fingerprint.py` | `fingerprint.py classify <dir>` | 27 条规则指纹雷达 |
| `tools/oracle.py` | `oracle.py plan --kind rsa_parity\|rsa_cmp\|crt_noise\|integral` | **开打前算预算**(enough/tight/hopeless,rc=3 止损) |
| `tools/polygf2.py` | `polygf2.py budget --groups 133 --deg 16` / `demo --bits 512` | GF(2) 多项式环 + 噪声 CRT 差分求解 |
| `tools/rsaoracle.py` | `rsaoracle.py --selftest` / `--budget --pt-bits 128` | RSA 奇偶预言机 1024 轮等分恢复 |
| `tools/integral.py` | `integral.py --selftest` / `keysched --sbox ...` | SPN 积分攻击 + 逆密钥编排（自带 `probe()` 适用域判定，域外拒答） |
| `tools/ciphertable.py` | `ciphertable.py --selftest` | 分层加密(L∘逐字节)建表解密 |
| `tools/fmtstr.py` | `fmtstr.py plan --target 0x... --value 0x...` | 格式化字符串最短 payload |
| `tools/fstringgen.py` | `fstringgen.py num 65` / `gen --target '1+1' --whitelist '...'` | 白名单 jail payload 编译器 |
| `tools/binleak.py` | `binleak.py elf ./bin` / `base --leak 0x.. --offset 0x..` / `payload --file p.bin` | PIE 基址换算硬闸门 + payload 字节体检 |

## v2 能力层（本轮改造新增，全部带 `--selftest` 且跑随机合成实例）

| 工具 | 用法 | 一句话 | 对应清单项 |
|------|------|--------|-----------|
| `tools/transport.py` | `transport.py --selftest` | 统一传输层：`RemoteSession.recv_until` 轮询式接收（分片/逐字节 banner 安全，超时重试而非判死）＋ `PtyProcess` 先 pipe 后 **自动退 pty**（只认 tty 的目标不再白跑） | A2 A3 |
| `tools/mine.py` | `mine.py --selftest` / `mine.py plan --rounds 5 --word-bits 6 --n-words 16` | 判别器挖掘+密钥恢复合成：对 (活跃块, 结构大小, 深度) 穷举仿真，**实测**正确/错误猜测命中率与"命中集大小"（判据退化会被识别），按两比例检验反解结构数，末轮逐块恢复，密钥编排逐步反演，重加密自校验；预算内不可行时 rc=3 诚实退出 | C1 C2 C3 C12 |
| `tools/spec.py` | `spec.py <源码.py>` / `--selftest` | 源码→CryptoSpec 自动抽取（排列型 S 盒/P 盒、轮数、长度常量，名字无关）+ **密钥编排抽取**（sbox/bitperm/wordrot 算子序列，递归展开调用）+ 模型生成 + 约定对齐（有密钥精确比对；无密钥退结构签名并如实告警） | B1 |
| `tools/webprobe.py` | `webprobe.py --ssti <URL> --field text` / `--selftest` | 交互探测阶梯：**渲染判据**（回显原文≠注入失败）+ 自动重试 + 8 条跨引擎 SSTI 电池（jinja/twig/velocity/freemarker/erb/thymeleaf）+ 字段名枚举 + 路由探测；目标不可达时 2 次即早退 | D4/C8 |
| `tools/dlp.py` | `dlp.py --selftest` | 抽象群离散对数：注入 `mul/pw` 即可用于整数模 p / 置换群 / 矩阵群；阶光滑走 Pohlig–Hellman（逐素数幂暴力或 BSGS + CRT），阶含未分解合数或大素数幂时**如实报不可行** | C6/C7 |
| `tools/flagscan.py` | `flagscan.py <路径...>` / `--json` / `--selftest` | 多层解码 flag 扫描：原文/反转/rot13/base64/hex/URL 与其 ≤3 层组合，抽 `PREFIX{...}` 候选并按可读性、解码层数、出现次数排名；占位符与 rot13 孪生体自动折叠 | E2 |
| `tools/jailmodel.py` | `jailmodel.py --selftest` | 盲 jail：字符/词表电池 + 内置探针 → 反推禁用集与执行模式 → 表达式 IR × 三种书写风格（点号/getattr、引号/chr、下划线/chr 拼接）合成候选 → **必须真跑出目标标记**才出口；候选耗尽如实报 infeasible | C8 |
| `tools/board.py` | `board.py --selftest` | 预算表合流：`density = 分值/(已投分钟+1+8×无进展)`，`decide()` 给 continue/switch/stop（stop 含已解与同族熔断），与 budget.py 的 stall 上限一致 | D6 |
| `tools/regress_cases/*.py` | `python3 tools/regress_cases/spn_full.py <seed>` | 端到端脱敏用例（源码→建模→攻击→自校验 / 二进制→建模→求解 / 可分离装配 / 带噪关系 / 编码反推 / 数据审计），每例参数随机、可按种子重放 | F2 |
| `tools/dataaudit.py` | `dataaudit.py --cstring <hex>` / `--selftest` | 数据假设审计：C 串是否真以 NUL 终止（`/bin/sh` 后面接垃圾字节的经典坑）、载荷约束逐条给理由；`satisfy()` 受约束重采样 | C10 C11 |
| `tools/relations.py` | `relations.py --selftest` | 关系→后端自动决策：`analyze()` 给 needed_samples 与可用后端，`solve()` 依次试 brute/enum/sat/lll，末尾残差复核 | C6 |
| `tools/disasm.py` | `disasm.py <bin> [--func X] [--json]` | 反汇编摘要器：函数级四类事件（常量比较 / 内存写 / 系统调用 / 字符串引用）压成 ≤20 行列结论；capstone 优先、自动退 objdump | B3 |
| `tools/binmodel.py` | `binmodel.py --selftest` / `--binary ./chall --length 11 --score-regex 'score (\d+)'` | 二进制→行为模型：Harness 包成预言机 → 逐位置可分离性检验 → 加法模型 / 贪心双路 → **对拍验证**（模型不一致即作废） | B2 |
| `tools/scheduler.py` | `scheduler.py --selftest` | 三线并行（io/cpu/think）+ 检查点续跑 + 单任务失败隔离 + 超预算标记 + 按收益密度重排 | A7 D4 D6 |
| `tools/regress.py` | `regress.py --manifest tools/regress_manifest.json [--baseline b.json] [--save-baseline b.json]` | 回归集：清单重放、通过率门槛、耗时基线与"变慢"检出；清单自带 10 个用例 | F2 |
| `tools/decomp.py` | `decomp.py --selftest` | 黑盒变换结构分解：逐单元可分离性→加法性对拍→`⊕T_i(x_i)` 查表装配，可在**不查询目标输入**的前提下求值（输入被过滤时唯一可行路线）；不可分结构明判否 | C4 |
| `tools/entropy.py` | `entropy.py --selftest` | 可控参数熵审计 + 可验证暴破壳：`audit([尺寸...])` 给熵上界并与预算比对（超预算拒绝开打），`brute()` 带去重/早退/记账 | C5 |
| `tools/search.py` | `search.py --selftest` | 模型→搜索编译 + **编码反推**：符号语义未知时靠观测位移学映射，前沿探索遇墙标死并重规划；每轮必新增新格或新墙，保证终止 | C7 |
| `tools/gate.py` | `gate.py --selftest` | 宣告闸门：验证器注册（对拍/AEAD/重加密/模型一致）→ 形态校验（前缀/字符集/长度）→ 连续 2 次失败熔断；验证器异常按不通过处理 | E1 E2 |
| `tools/thrash.py` | `thrash.py --selftest` | 假设账本：实验必须声明假设/检验/成本/预期增益；**定性结案一律驳回**（须附 hit_rate/pvalue/bound 等定量证据）；同族连续 2 次失败 BLOCK | D1 D2 D3 |
| `tools/accept_v2.py` | `accept_v2.py [--seeds 3]` | v2 验收：引擎自测 + 泛化扫描（随机 P 盒 3 种子必须端到端恢复；高扩散族必须判 infeasible） | F1 |

**纪律接线**：`mine/decomp` 这类"仿真挖掘"型引擎必须先在本地把判别器/结构挖出来、把样本量与阈值定死，再打预言机；`gate` 是唯一允许宣告答案的出口；`thrash` 的 BLOCK 高于任何单题收益。

## 自测纪律(2026-11-04 补:覆盖率审计后)


- **开局用 `--fast`**：`bash tools/selftest_all.sh --fast` 跳过实测 >5s 的 7 个慢工具
  （`~2min/100 工具`）；全量（`~4.5min/107 工具`）用于工具改动后与收工前。
  单项复跑：`bash tools/selftest_all.sh rsaoracle.py`。
- **环境缺件先跑 `tools/preflight.sh`**：自动识别 PEP 668（externally-managed），
  `--fix` 在没有 root 时只打印精确命令、不会挂起等 sudo 口令；Sage 非必需，
  缺失时给出 conda/容器/纯 python 三条替代路线。
- 入口两种风格都支持:`--selftest` 选项 或 `selftest` 子命令;`selftest_all.sh` 里已做回退兼容。
- 拦截位置:**`_cli()` / `main()` 的第一行**。有些工具先 `print usage` 再 `parse_args`,
  拦截放在 `ArgumentParser(` 之前会被 usage 分支吃掉(症状:只打帮助,或把 `--selftest` 当文件路径)。
- 环境缺件(如 `fpylll`、`gcc`)必须打印 `SKIP(...)` 且 **rc=0**,不许 `ModuleNotFoundError` 装成失败。
- 判成败看脚本自己那行"失败 N 个";`bash x.sh | tail` 的 `$?` 是 `tail` 的。

| 工具 | 用途 |
|---|---|
| `budget.py hint --score N --stall-rounds R --rejected K [--p-solve --cycle-min --hint-penalty --open-rate]` | **P5 hint 权衡闸门**:过门槛(3 假设被否 / 20+ 轮无进展)后比较 `EV_cont` 与 `EV_hint`,rc=4 表示该买、rc=0 表示继续自己解(见 `SOP.md` §2.1) |

### 补充索引:只在 selftest 清单里、上面表格没逐条说明的工具

（审计发现:登记 70 项，有 18 项工具在 README/SOP 里查不到名字 —— 会写不会用等于没写。
**当前登记数见 `bash tools/selftest_all.sh` 输出末行；单一事实源就是该脚本的 `TOOLS` 数组。**）

| 工具 | 一句话 |
|---|---|
| `tools/cryptolab/spnkit.py` | spnkit —— 自定义 AES/SPN 变体黑盒攻击套件(黑盒变体实战 retrofit) |
| `tools/dotnetmeta.py` | — .NET(PE/CLI) 元数据与 IL 反汇编（取证/逆向通用件） |
| `tools/fpabs.py` | — 浮点吸收边界（ULP 失效率）分析器 |
| `tools/macwin.py` | — 位窗口截断 CBC-MAC：隐藏位判定 + 链值消去伪造构造器 |
| `tools/conncheck.py` | — 出网/内网可达性判定器（"是我的网，还是靶机挂了？"） |
| `tools/cryptolab/csidh.py` | csidh —— 纯 python CSIDH 群作用库 + 小密钥空间恢复 |
| `tools/cryptolab/gf2poly.py` | gf2poly —— GF(2)[x] 多项式工具 + 带噪 oracle 攻击两族沉淀 |
| `tools/cryptolab/hnp_lattice.py` | hnp_lattice —— 隐藏数问题(HNP)通用格求解器 |
| `tools/cryptolab/netclient.py` | netclient —— 带缓冲的稳健 TCP 行协议客户端(CTF 服务标配) |
| `tools/cryptolab/spn_break.py` | spn_break —— SPN 积分攻击通用执行器(spn_probe 判 integral 后的下一条命令) |
| `tools/cryptolab/spn_probe.py` | spn_probe —— SPN 类密码属性探针(选攻击路线的第一命令) |
| `tools/webprobe/cmdprobe.py` | cmdprobe —— 命令注入连接符/字符过滤器画像 + 绕过通道自动生成 |
| `tools/webprobe/paramtriage.py` | paramtriage —— 认证态页面的参数面分诊器(实战教训工具化) |
| `tools/dbg.py` | dbg —— ptrace 极简调试器:无 gdb/strace 沙箱的平替(库 + CLI) |
| `tools/rop.py` | rop —— gadget 扫描 + ROP 链构建 DSL(偏移/字面量强制分离)+ 对齐/字符串检查 |
| `tools/patch.py` | 二进制安全 patch(ELF64)：精确长度写入/回读校验、`hang` 防越界、save 长度恒等 |
| `tools/obs.py` | 运行态进程观测(ProcLens)：`/proc/pid/maps` 解析、PIE 基址、运行地址→vaddr 反算、内存读 |
| `tools/gore.py` | stripped Go 二进制符号恢复(pclntab 解析)，可配 `GORE_SAMPLE` 做正样本回归 |
| `tools/cryptolab/septable.py` | septable —— 「线性尾部 + 逐字节非线性」黑盒分组密码：可分离性判定 + 逆线性后逐字节建表复原(不恢复密钥，带留出验证) |
| `tools/coarsebisect.py` | coarsebisect —— 值域粗粒度预言机(只回比特长度/坐标奇偶)：无回绕标定二分 + pow 自证；K 双约束=无回绕 & 分割点分辨率 |
| `tools/webprobe/reflect_sink.py` | reflect_sink —— 反射点上下文/净化器画像(剥标签名/剥空格/剥引号/剥字面量XSS/点名黑名单) + 按上下文合成候选；判定状态机区分 PASS / ARG_MISMATCH(载荷执行了但参数不是字面量) / BLACKLIST / DROPPED / REFLECTED |
| `tools/webprobe/objid_fuzz.py` | objid_fuzz —— 对象 ID 越权分诊：先学「我的/不存在」基线语义(401=存在非我)，再 ±span 扫 + 粗网格；`--action --observe` 处理"后果在别处"(动作改状态、在另一页观测) |
| `tools/webprobe/header_identity.py` | header_identity —— 自定义身份头发现：连字符/无连字符/下划线全变体 × 值重放 diff；`sweep` 按**数字归一化签名**聚类找特权身份(避免"回显 id"把每条都当成新身份) |
| `tools/webprobe/include_probe.py` | include_probe —— include/require sink 四通道排名：直接读(编码×深度) → 远程包含(内置任意路径载荷服务器) → data:// → php://input；自动探测本机出口 IP 并报告容器是否回连 |
| `tools/oracle_num.py` | oracle_num —— 数值型盲 oracle 作业台：calibrate(0/1/2/10 判 metric) / filter(禁用字符画像) / findglobals(按 `__init__.__globals__` 含 popen 定位类，不猜下标) / extract(ord 二分 ≈7 次/字符) |
| `tools/webprobe/method_matrix.py` | method_matrix —— 鉴权方法矩阵：9 方法 × 大小写 × 方法覆盖头 × `?_method=`，只有拿到 2xx 内容才判 BYPASS(405/501 不算)；带 flag 抓取 |
| `tools/webprobe/param_names.py` | param_names —— 参数命名变体(驼峰/下划线/别名) **双值差分判活**：同一名字发两个不同值，响应有差异=被服务端读取；专治"名字猜错被静默忽略" |
| `tools/webprobe/wizard.py` | wizard —— 多步表单自动走流程(含 csrf/redirect/Host 伪造) + 逐字段注入探针，判 `EVALUATED/REFLECTED/DROPPED`；专治"注入点在第 1 步而我一直在试最后一步" |
| `tools/webprobe/secondorder.py` | secondorder —— 二阶渲染点发现：把标记写进每个字段，再扫全站链接+指定读页面，区分 `EVALUATED/RAW/ESCAPED`；专治"写入响应里看不到渲染" |
| `tools/webprobe/race.py` | race —— 竞态窗口压测：每轮 Barrier 对齐 + target 与基线逐轮差分 + 命中即停(支持 `--expect`)；专治"手写线程其实被串行化" |
| `tools/webprobe/sinkpreflight.py` | sinkpreflight —— sink 前置可行性：`timing` 用中位数判"到底有没有执行 SQL"(DB 未部署时提前判死)、`deser` 用正常/畸形/非 base64 三态判"cookie 是否真被反序列化" |

## 载荷落地 / 绕过 / 对象图 / 响应取证（把"手搓"固化成命令）

| 工具 | 路径 | 用法 |
|------|------|------|
| escapechain（自研） | `tools/escapechain.py` | `escapechain.py run --payload '<?php ... ?>' --channel access-log-apache --check php` —— **载荷落地字节预演**。载荷穿过日志/请求头/JSON/表单时会被改写（如 `"` → `\"`），落地后可能直接语法错误；本工具先算出落地字节，再用 `php -l` / `node --check` 真编译校验，被改坏时给出单引号/无引号替代并 `rc=3`。`--channel` 见 `escapechain.py channels` |
| bytepass（自研） | `tools/bytepass.py` | `bytepass.py solve --remove '../,./' --target '../'` —— 删除型黑名单的**再生绕过反解**（多次删删出新相邻关系，如 `.....///` → `../`）。BFS 最短解 + 多段构造任意深度；无解时给绝对路径/编码变体，`rc=3` |
| objgraph（自研） | `tools/objgraph.py` | `objgraph.py scan --engine django --url 'http://h/p?n={P}'` —— 模板注入的**对象图探测**。按引擎（django/flask/jinja2/twig/spring）列高价值路径并直接扫：配置表被打码时，密钥副本仍在签名器/会话/消息存储上；内置抽取器认 flag/长 hex/base64/`django.http.cookies` 前缀 |
| respforensics（自研） | `tools/respforensics.py` | `respforensics.py calibrate --url 'http://h/p?f={P}'` → `classify --value /etc/passwd` —— **响应取证**。同一参数会有"不存在/存在但空/存在但致命错误/可读"四种结局，先标定基线（status+size+sha）再判；**0 字节是"读了且执行失败"，不是"不存在"** |

## 流程闸门（两条硬性纪律的工具化）

| 工具 | 路径 | 用法 |
|------|------|------|
| route（自研） | `tools/route.py` | `route.py record --task <code> --observe '<形状>'` → `route.py check --task <code>` —— **开题路由闸门 G0**。用手写第一个请求前，必须先用一句话形状去匹配 SOP 路由表 + 全部卡片；命中就打印现成命令，无命中才允许手搓（须写 `--reason`）。中文按二元组、英文按整词匹配；记录落 `work/<code>/route.json` 可校验 |
| selfpoison（自研） | `tools/selfpoison.py` | `drift --url '..{P}..' --value .. --n 5` / `stuck --url .. --values 'a,b,c' [--was-distinct]` —— **自污染检测**。drift=重复请求指纹在变（尺寸单调增大 ⇒ 我在改服务端状态）；stuck=不同取值同一指纹（且曾经不同 ⇒ 环境被我污染）。命中 rc=3 并给出"先重置环境"的处置顺序 |

## v3 客户端/协议/新栈能力（参考解 → 通用工具；全部 `--selftest` 离线可跑）

> 定位：把"读参考解才想得到"的顺序固化成**默认动作**。工具不含题号/题名/样例数据，
> 每个自测都自造等价靶（合成 APK/asar/本地 sqlite/假网关/假 RPC）。

| 工具 | 用法 | 一句话 |
|------|------|--------|
| `tools/keyforge.py` | `keyforge.py apk <apk> --prefix 'flag{'` / `asar` / `dir` / `file` / `pem` | 客户端**密钥素材组合搜索**：证书只取单张 DER + Base64 填充 + 多 dex fill-array + 素材异或对/拼接 + 逐字节移位 XOR/AES/RC4；命中打印可复现 recipe |
| `tools/jseval.py` | `jseval.py sweep main.js` / `func --name derive*` / `literal` / `nodes` | JS 常量层还原：node 真跑 `toString(16)`/拼接/atob/fromCharCode/hex 数组，vm 沙箱调零参派生函数 |
| `tools/nativeproto.py` | `nativeproto.py scan <so>` → `frame --sample <hex>` → `replay --auto-role` | 原生自定义加密协议：密码学常量定位候选密钥，按帧布局重放，**用响应 HMAC 自证角色**（ChaCha20/AES-CTR? /HMAC-SHA256） |
| `tools/pow.py` | `pow.py solve --challenge-url .. --post 'nonce={N}'` | PoW 挑战解析（prefix/suffix、hex/dec、hex-zeros vs bits）+ 多进程求解 + 本地 verify 门 |
| `tools/wrapcalc.py` | `wrapcalc.py plan --unit-price .. --threshold .. --max-settled ..` | int64 校验 / int32 结算的**回绕算账**：直接给数量方案，附 gcd 无解证据与回环自证 |
| `tools/evmrpc.py` | `evmrpc.py probe` / `solved` / `auto` / `set-storage` / `impersonate` | 暴露的 Anvil/Hardhat RPC 接管：读判据→写状态→复读自证（anvil_/hardhat_/evm_ 命名空间自动试） |
| `tools/sigaudit.py` | `sigaudit.py mac --params .. --sign .. --material cert=..` / `scope` | 签名/MAC 复算（证书 Base64 正文等材料当 key、canonical 变体）与**授权串作用域复用**检测 |
| `tools/webprobe/sqlchain.py` | `payloads` / `expr` / `encode` / `extract` / `waf` | SQLi 一条龙：四引擎载荷、无空格/无引号语法、WAF 编码矩阵（含非法 UTF-8 fail-open）、布尔盲注二分抽取 |
| `tools/webprobe/routebypass.py` | `path` / `host` / `param` / `url` | 网关/后端解析不一致：`%5c`/`%2f`/`..;/` 路径、指标页 vhost、参数名编码、URL 允许列表变体；只认内容差异 |
| `tools/webprobe/fileparam.py` | `fileparam.py probe --url '..?path={P}' --known ..` | 读文件型参数穿越：固定判别顺序（已知/不存在/同层/上层/出根）+ 编码变体兜底 |
| `tools/webprobe/refwalk.py` | `refwalk.py walk/expand/lookup` | 引用图遍历到 root、`expand=members` 能力引用、两入口授权不一致（IDOR） |
| `tools/webprobe/actuator.py` | `actuator.py scan` → `jolokia` → `exploit` | Spring Actuator/Jolokia：MBeanFactory.createStandardContext + AccessLogValve 写 JSP 三步链 |
| `tools/webprobe/rsc.py` | `rsc.py discover` / `payload` / `exec` | Next.js Server Action / RSC Flight：`$1:constructor:constructor` + `_prefix` 函数体执行 + `PWN::` 回显 |
| `tools/webprobe/srcmap.py` | `srcmap.py vite --out src` / `next` / `routes --try` | dev server/sourcemap 源码收割；**import 了但未注册的组件**仍可直接 GET |
| `tools/templates/webcrypto_proof.py` | `init --out cfg.json` → `run --config cfg.json` | 浏览器/WebView 客户端证明离线复现：AES-GCM 拼接顺序 × HMAC 对象矩阵自动试，缺 `Sec-Fetch-Site` 等伪造头时诚实判失败 |
| `tools/templates/llm_agent_hijack.py` | `serve --port 8001` | 伪造 Anthropic Messages 端点：自动抽 `system` 里的 flag、按 tools 编排 `tool_use` 驱动 MCP（含状态机） |

`jwtkit.py forge` 新增 `--alg none`（空签名篡改）；与 `routebypass.py url` 配合覆盖
"JWT 提权 + JNDI scheme/IP 允许列表绕过"。

## 知识库检索（Des-CTF-Knowledge，全量内置）

`tools/deskb.py` 把一个外部 CTF 知识库（Des-CTF-Knowledge）**全量内置**为离线检索后端，
合计约 **40 MB**，零新增依赖（不依赖 `mcp` / `pyyaml`）。

### 分层设计（保证做题速度不受影响）

| 层 | 内容 | 体积 | 加载时机 |
|---|---|---|---|
| **层1 核心** | 67 张技法卡 + 2431 条原子 + 11 组陷阱/401 案例 + payload | 1.7 MB | 常驻，参与每次检索 |
| **层2 参考** | 12 篇技术文章（含 `.idx.md` 章节索引）+ 117 个脚本 + 元信息 | 4.3 MB | 仅 `doc` / `script` 时读 |
| **层3 原文** | 1049 篇 WP 全文 + frontmatter 索引（含质量分） | 33 MB | 仅 `wp` 时按索引定位 |

**实测耗时**（模块加载后）：

```
层1 技法卡检索      2.5 ms      ← 默认做题路径
层1 原子检索       34.0 ms
层1 陷阱检索        1.4 ms
层2 读技术文章      0.9 ms
层2 读脚本源码      4.8 ms
层3 WP索引检索     37.8 ms      ← 只在显式调用时付
```

`prompt 构建 0.398 秒`（对比只导入层1 时 0.299 秒），**做题速度无实质影响**。

### 用法

| 命令 | 作用 |
|---|---|
| `deskb.py card "<信号>"` | 按观察到的信号查技法卡（首选入口） |
| `deskb.py card t086-tcache-poisoning` | 按 id 精确取卡（含 steps/traps/**出处**） |
| `deskb.py atom "<查询>"` | 2431 条长尾原子；`confidence=derived` 需自行验证 |
| `deskb.py doubt "<信号>"` | 卡住了：返回 `when_to_doubt` + 前人同类失败案例 |
| `deskb.py doc` | 列 12 篇技术文章（SQL/命令执行/文件包含/PHP反序列化/JWT…） |
| `deskb.py doc SQL "宽字节"` | 按 `.idx.md` 精读指定章节 |
| `deskb.py script` / `script <关键词>` | 列 117 个解题脚本 / 看源码（**只读不执行**） |
| `deskb.py wp "<关键词>"` | 查 1049 篇 WP（索引匹配，快） |
| `deskb.py wp "<关键词>" -r` | 同时读正文前 4 KB |
| `deskb.py routes` | 导出 ROUTES 四元组（TSV） |
| `deskb.py selftest` | 自检（含三层完整性） |

### WP 质量标记

Des 上游实测 52% 的 WP 存在**代码块换行被压平**（`SKILL.md` 亦有说明）。
导入时为每篇打了质量分，检索结果用 `⚠` 标出风险篇：

```
 [ 1.41] 磐石CTF2025_..._IO_FILE结构体利用.full.md
         quality=100
⚠[ 1.41] 2022_DSCTF决赛wp.full.md
         quality=60
        质量问题: 代码换行疑似压平
```

质量分布：**良好(≥85) 499 篇 / 一般(60-84) 550 篇 / 较差(<60) 3 篇**。
`search_wp(min_quality=85)` 可只看高质量篇。**抄 WP 里的代码前先核对**。

### 接入 ctf-agent

`capability_index` 在 CTF 场景按题型（`ctf_category`）注入对应域的卡片——
pwn 19 张 / web 16 / reverse 11 / crypto 9 / misc 6。已知题型时只注入该域
（prompt 增 +1038~1427 字符），未给题型时只留一条使用指引，保证索引不破 16 KB 预算。

**检索质量**（与原库对拍）：技法卡 Top-1 一致 10/10、Top-5 重合 97.9%；
技法原子 Top-10 重合 **100%**。

重建数据：`python3 <build>/import_all.py <Des库根目录> tools/deskb_data`。

---

## POC / 模板知识层（nuclei 5751 模板 + vuln-corpus 4184 条）

`tools/nuclei_kit/` 把 873 MB 的 POC 库筛成 **192 MB 可查询知识层**，
零新增依赖（纯标准库）。

### 关键设计：知识层 + 受限扫描，不是「挂着 nuclei 全量扫」

实测数据决定了这个设计：

| 方案 | 模板数 | 扫单目标耗时 | 误报 |
|---|---|---|---|
| 全量 critical+high | 26,999 | **>65 秒未完成** | **29 条**（静态靶站） |
| 仅 critical | 9,973 | 9-10 秒（加载） | — |
| 剔 WordPress 后 | 5,790 | 5-7 秒（加载） | — |
| **按产品限定** | **78** | **0.4 秒** | **0** |

静态 HTML 靶站会被 `status==200` 类模板判成「命令注入/LFI」等 29 条高危误报。
因此**默认不扫**，只做检索；真要扫必须限定到产品/单模板。

### 三个工具

| 工具 | 用途 | 数据 |
|---|---|---|
| `pockit.py` | 查 nuclei 模板：**该发什么请求、看什么特征** | 5,751 模板 / 2,873 产品 / 3,407 CVE |
| `pocsearch.py` | 查历史 POC：脚本与文档原文 | 4,184 条（341 脚本 + 3,843 文档）/ 859 产品 |
| `nscan.py` | 受限扫描（明确知道产品时才用） | 强制离线 + scope 护栏 |

```bash
# 1) 识别到产品 → 查它的已知 POC 打法
pockit.py product thinkphp          # nuclei 模板
pockit.py show <模板id>              # 请求路径 + 匹配特征 + YAML 原文
pocsearch.py product 用友            # 历史 POC（含中文厂商名）

# 2) 按 CVE 查
pockit.py cve 2020-26948
pocsearch.py cve 2021-44228         # 能找到 Exploit.java

# 3) 按漏洞类型
pockit.py vuln rce                  # 998 个
pocsearch.py vuln deserialize       # 132 条

# 4) 读原文（只读，不执行）
pocsearch.py cat docs/wpoc/用友OA/xxx.md

# 5) 受限扫描（明确知道产品时）
nscan.py run --url <target> --product apache    # 0.4 秒
nscan.py run --url <target> --template <id>     # 0.3 秒
```

### 为什么 POC 脚本「只读不执行」

341 个脚本的共同问题（实测）：

- **参数硬编码**：用友NC/齐治堡垒机/360天擎，URL 与路径写死
- **未审计**：含 BlueKeep 这类会打崩目标的、可能带反连逻辑
- **依赖不统一**：requests / impacket / java 需编译

→ 正确用法是「查到打法 → agent 用 `http_request`/`run_cmd` 自己复现」，
既可控又能适配题目实际环境。

### 隔离环境的强制参数

`nscan.py` 硬编码了三组参数，缺一不可：

```
-duc -disable-update-check    # 否则启动时联网查更新会卡住
-ni  -no-interactsh           # 隔离网络无外网，OOB 回调必失败（已剔除 39 个依赖模板）
     -no-stdin                # 否则 nuclei 永久等待 stdin（实测 exit=124）
```

另外 `templates/` 已彻底剔除 interactsh/oast 依赖（校验：`grep -rl interactsh` 返回 0）。

### 筛选过程（可复现）

```bash
select_templates.py <vuln-corpus根> <临时输出> critical,high   # 26,999 个
build_kb.py                                                    # 剔 WordPress + interactsh → 5,751
build_poc.py                                                   # vuln-corpus → 4,184 条
```

重建脚本在 `tools/nuclei_kit/`：`select_templates.py` / `build_kb.py` / `build_poc.py`。
