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
