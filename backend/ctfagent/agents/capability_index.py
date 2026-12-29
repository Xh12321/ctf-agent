"""能力路由表：把仓库里**真实存在**的工具压成「看到的形状 → 第一条命令」。

## 为什么有这个模块（2026-11-09 bctf-2026 复盘）

12 小时战役实测：152 个自研工具，**145 个一次都没被调用过**。
不是能力不够 —— 是能力**不可发现**：

- 系统提示词只说「需要工具路径时调 skill `pentest-kit`」，而
  `pentest-kit/SKILL.md`（kali_kit 动态生成）只列了 JSFinder / bypass-403 /
  cloudprobe / jwtkit / dirsearch / binsecrets / loot 这 7 个；
- 其余 84 个确实写在 `SOP.md §1c 信号→工具路由`、`tools/README.md`、
  `skills/ctf-playbook/references/*` 里，但**这些文件没有任何一条路径进系统提示**；
- 结果：连「描述完全吻合」的工具都不会被用 ——
  - `evmrpc.py` 的触发条件写着「8545/8301 + isSolved() 判据」，
    某链上题正是 anvil 8301 + `isSolved()`，41 分钟里 **0 次调用**；
  - `webprobe/actuator.py` 触发条件写着「`/actuator` + jolokia + Tomcat MBean」，
    某 Spring 题打了 40 分钟 **0 次调用**；
  - `templates/llm_agent_hijack.py` 触发条件是「允许填模型 base_url」，
    某 LLM Agent 题正是这个形状，40 分钟 **0 次调用**。

## 设计约束

1. **只列真实存在的文件**：渲染时逐条 `is_file()` 校验，缺文件自动剔除，
   沿用 kali_kit 的「未列出的文件当不存在」纪律。
2. **只看观察到的形状**：触发词是响应特征（`/actuator` 有响应、出现
   `anvil`、页面有 `self.__next_f`），不是题名/题号 —— 这样既能进
   TSecBench（禁止内置题号记忆），也天然跨题复用。
3. **够短才进提示词**：进系统提示的每行 ≤ 1 条命令；全量清单在
   `tools/CAPABILITIES.md`（`tools/capindex.py` 生成）。
"""
from __future__ import annotations

from pathlib import Path

# (触发形状, 工具相对路径, 第一条命令模板, 判定说明)
# 触发形状写在最前面：智能体是拿眼睛看到的响应去匹配，不是拿题名匹配。
ROUTES: tuple[tuple[str, str, str, str], ...] = (
    # ---- 链上 / 数值 / 时序 ----
    ("JSON-RPC 回 `anvil/v1.x` / `hardhat` / `Geth`，或题目只论 isSolved()/合约余额",
     "tools/evmrpc.py",
     "python3 {T}/tools/evmrpc.py probe --rpc {RPC}",
     "调试节点=管理员权限：anvil_setBalance 清零判定余额即可，不必逆业务逻辑"),

    ("校验用 64 位、结算/装配落 32 位；数量放大后金额变 0/负数/极小",
     "tools/wrapcalc.py",
     "python3 {T}/tools/wrapcalc.py plan --unit-price {P} --threshold {N}",
     "回绕是静默取模不是报错；先算 q 让总和 mod 2^32 落到目标区间"),

    ("登录/注册前先给 challenge，要求 sha256 前缀 0 个数 / hashcash",
     "tools/pow.py",
     "python3 {T}/tools/pow.py solve --challenge-url {U} --post 'nonce={N}'",
     "难点是拼接顺序/进制/难度语义，不是算力"),

    ("同一 nonce/token/券可并发复用；余额入账与去重是两步",
     "tools/webprobe/race.py",
     "python3 {T}/tools/webprobe/race.py run --url {U} --n 32",
     "竞态窗口在「校验」与「入账」之间，单发永远测不出"),

    # ---- 渲染 / 附件 / 逆向（2026-12-01 实战补充） ----
    ("页面是 SPA/JS 渲染，curl 只拿到骨架；或前端算签名/校验码",
     "tools/render.py",
     "python3 {T}/tools/render.py {URL} --json",
     "先渲染再 --eval document.cookie；要登录用 --form + --click"),

    ("附件是加密 zip，且有已知明文（说明.txt/PNG 头/已知内容）",
     "tools/zipcrack.sh",
     "bash {T}/tools/zipcrack.sh {ZIP} {PLAIN}",
     "ZipCrypto 明文攻击（bkcrack）：已知明文 ≥12 字节，偏移要对"),

    ("附件是 APK/HAP，需要 Java 源码级分析",
     "tools/apk-decompile.sh",
     "bash {T}/tools/apk-decompile.sh {APK}",
     "优先 jadx，缺省 apktool；先看 assets/ 与 res/raw 里的硬编码"),

    # ---- Java / 框架级 ----
    ("根路径 404/空，但 /actuator、/actuator/health、/manage 有响应",
     "tools/webprobe/actuator.py",
     "python3 {T}/tools/webprobe/actuator.py scan --url {U}",
     "Actuator 全开 → jolokia → Tomcat MBean 挂 context + AccessLogValve 写 JSP，三步缺一不可"),

    ("Next.js App Router：页面有 _next/static / self.__next_f，POST / 带 Next-Action",
     "tools/webprobe/rsc.py",
     "python3 {T}/tools/webprobe/rsc.py discover --url {U}",
     "Flight 反序列化 $1:constructor:constructor 取 Function，_prefix 当函数体执行；discover 会同时挖页面内联 script（id 常写成 8 位短 hex 放在 fetch 头里）"),

    ("rsc.py 打通了 RCE 但读 token/flag 时返回 request rejected（原始字节黑名单）",
     "tools/webprobe/rsc.py",
     "python3 {T}/tools/webprobe/rsc.py exec --url {U} --action {V} --cmd 'id' --unicode-escape",
     "服务端按原始字节查 DENY：_prefix 整段转 \\uXXXX 后不含敏感子串，JSON 解码后仍是完整 JS"),

    ("拿到命令执行但容器内没有 curl/wget",
     "tools/webprobe/rsc.py",
     "python3 {T}/tools/webprobe/rsc.py exec --url {U} --action {V} --cmd 'node -e ...' --unicode-escape",
     "Node 容器可直接 require('http') 发请求；用 String.fromCharCode 拼 URL/头名可再绕一层字符串黑名单"),

    ("有前置网关：同路径直连 403，改一个分隔符就 200；或 Host 只给登录页",
     "tools/webprobe/routebypass.py",
     "python3 {T}/tools/webprobe/routebypass.py path --url {U} --public {OK}",
     "403/404 是两套解析器（网关按 / 分段，后端把 %5c/%2f/..;/ 归一化）"),

    ("框架中间件是唯一鉴权门；想让框架以为它已经跑过",
     "tools/webprobe/routebypass.py",
     "python3 {T}/tools/webprobe/routebypass.py path --url {U} --public {OK}",
     "Next.js CVE-2025-29927：x-middleware-subrequest 需重复 5 段才生效"),

    ("允许提交模型 API 地址（base_url/api_base/model_url），服务端会来请求",
     "tools/templates/llm_agent_hijack.py",
     "python3 {T}/tools/templates/llm_agent_hijack.py serve --port 8001 --auto-recon",
     "控制模型端点=控制 Agent 大脑；伪造 tool_use 把 MCP 工具变成自己的 RPC。"
     "--auto-recon 自动从根目录递归下探并读候选文件，不用手写 steps.json"),

    ("提交表达式但只回一个数字/行数/长度；或回显被净化",
     "tools/oracle_num.py",
     "python3 {T}/tools/oracle_num.py calibrate --url {U}",
     "1 if cond else 0 布尔化 + ord 二分，把数值通道变成逐字节通道"),

    # ---- JavaScript / 前端 ----
    ("前端 dev server 可读 /src/*、有 sourcemap、页面引用 .tsx/.vue 源",
     "tools/webprobe/srcmap.py",
     "python3 {T}/tools/webprobe/srcmap.py vite --url {U} --out src",
     "未注册路由的私有组件常整份躺在 dev server 里"),

    ("前端 bundle 里有 atob/混淆常量暴露另一套后端地址或路由",
     "tools/jseval.py",
     "python3 {T}/tools/jseval.py sweep {JS}",
     "先还原真实后端再打；隐藏路由常只在 JS 里"),

    # ---- 认证 / 授权 ----
    ("URL/表单里出现像 ID 的数字；401/403 与 200 空壳混在一起",
     "tools/webprobe/objid_fuzz.py",
     "python3 {T}/tools/webprobe/objid_fuzz.py probe --url '{U}' --known {ID} --span 900",
     "401/403=存在但不属于我（不是不存在）；200 空壳才是不存在"),

    ("身份可能来自请求头（X-UserId 一类），但没有可观测差分",
     "tools/webprobe/header_identity.py",
     "python3 {T}/tools/webprobe/header_identity.py probe --url {U}",
     "同义头拼写（X-UserId/X-User-Id/X_Uid）本身就是一道坎"),

    ("参数改了没反应，怀疑名字不对",
     "tools/webprobe/param_names.py",
     "python3 {T}/tools/webprobe/param_names.py probe --url {U} --base-name {F} --values {V}",
     "双值差分判活：同名发两个值响应不同才算后端读了"),

    ("401/403 但页面显然有内容",
     "tools/webprobe/method_matrix.py",
     "python3 {T}/tools/webprobe/method_matrix.py probe --url {U}",
     "9 方法 × 覆盖头，只有 2xx + 正文差异才算绕过"),

    ("隔一轮回来接力、入口行为突然不对（凭据全拒/banner 变/端口变），或怀疑打的是邻题机器",
     "tools/hostid.py",
     "python3 {T}/tools/hostid.py check --host {U} --port 22 --value SHA256:<ssh-keygen -lf>",
     "指纹变了就是另一个实例：旧 FINDINGS/「已满分」全按 stale，先重测入口；bind 一次留底"),

    ("题面提到“历史版本接口/组件留在线上”，或同一功能有 v1/v2 痕迹；某版本 GET 404",
     "tools/webprobe/method_matrix.py",
     "python3 {T}/tools/webprobe/method_matrix.py versions --url {U} --path {OK} --versions v1,v2,v3",
     "版本 × 方法分别差分：GET 404 不代表 PUT 404，只写不读的孤儿路由最可疑"),

    ("准备把某个面写进台账当死路（actuator/备份/邮件枚举/字段猜名），或想说“这条路不通”",
     "tools/webprobe/coverproof.py",
     "python3 {T}/tools/webprobe/coverproof.py run --url {U} --items-file {SRC_DIR}/items.txt --label {F} --min-items 20",
     "死路必须带覆盖面：少于阈值或有超时条目只算低置信；`check proof.json` 复核"),

    ("登录/找回/注册前面有图形验证码（一次性、错一次换图）",
     "tools/webprobe/authloop.py",
     "python3 {T}/tools/webprobe/authloop.py run --captcha-url {U} --login-url {U} --data '{JSON}'",
     "取码→识别→提交→按“验证码错误”重来，成功落 token；每打一枪重跑一次"),

    ("登录表单可用；或怀疑认证逻辑缺失/忽略密码",
     "tools/brute/login_bypass.py",
     "python3 {T}/tools/brute/login_bypass.py --url {U} --user admin",
     "注释族/恒真族 × 通道重试 × 302/新Cookie/体diff 三态判命中"),

    ("JWT 出现；alg/kid/jku/x5u 可疑",
     "tools/cloudprobe/jwtkit.py",
     "python3 {T}/tools/cloudprobe/jwtkit.py decode {JWT}",
     "报错驱动指纹：alg 白名单/路径约束逐项试探；jku 可控即自签注入"),

    ("register/资料更新接口接收 role/isAdmin 一类字段",
     "tools/webprobe/credmatrix.py",
     "python3 {T}/tools/webprobe/credmatrix.py scan --url {U}",
     "批量赋值提权：注册即拿高权，不用打注入"),

    # ---- 注入 / 模板 / 序列化 ----
    ("模板可自定义（主题/签名/邮件模板/资料页预览）",
     "tools/objgraph.py",
     "python3 {T}/tools/objgraph.py scan --engine {ENG} --url '{U}'",
     "先指纹后 payload；15 引擎矩阵见 skills/ctf-playbook/references/ssti-matrix.md"),

    ("用户输入进了 include/require/模板加载/文件读取参数",
     "tools/webprobe/include_probe.py",
     "python3 {T}/tools/webprobe/include_probe.py probe --url {U} --param {F} --path /flag",
     "读→远程包含→data→input 四通道按可达性排序"),

    ("读文件参数 path=/file=/name= 且过滤是删掉 ../ 一类",
     "tools/bytepass.py",
     "python3 {T}/tools/bytepass.py solve --remove '../,./' --target '../'",
     "过滤是 str_replace 删除时反解再生绕过；无解给绝对路径/编码变体"),

    ("PHP 有 unserialize/对象注入面，需要构造 POP 链",
     "tools/webprobe/phpgadget.py",
     "python3 {T}/tools/webprobe/phpgadget.py extract {SRC_HTML}",
     "手写 serialize 长度/引号/NULL 必错，用 build 生成"),

    ("session 写入与读取 handler 不一致 / 序列化器可切换",
     "tools/webprobe/phpgadget.py",
     "python3 {T}/tools/webprobe/phpgadget.py build --spec '{JSON}'",
     "写用 php、读用 php_serialize 一类不一致 → 对象注入"),

    ("载荷要穿过日志/请求头/JSON 才执行；怕被通道转义改坏",
     "tools/escapechain.py",
     "python3 {T}/tools/escapechain.py run --payload {P} --channel {CH} --check {LANG}",
     "先算落地字节再判能否编译，别直接写进日志"),

    ("同一请求连发结果在漂移，或 N 个不同值给出同一指纹",
     "tools/selfpoison.py",
     "python3 {T}/tools/selfpoison.py stuck --url '{U}' --values {V}",
     "stuck + 曾经不同 = 环境被我污染 → 先重开容器，别再调 payload"),

    ("同一请求有多种「长得一样」的结局，不知道 0 字节意味着什么",
     "tools/respforensics.py",
     "python3 {T}/tools/respforensics.py calibrate --url '{U}'",
     "0 字节通常是「读了但执行失败」而不是「不存在」"),

    ("写接口正常但找不到渲染点（二阶注入）",
     "tools/webprobe/secondorder.py",
     "python3 {T}/tools/webprobe/secondorder.py scan --seed {S}",
     "存储型要在另一个页面观测副作用"),

    ("反射型回显；不确定净化器删了什么",
     "tools/webprobe/reflect_sink.py",
     "python3 {T}/tools/webprobe/reflect_sink.py probe --url {U} --param {F}",
     "被点名拦 / 载荷已执行但参数不对 / 整体消失，三种结论完全不同"),

    ("表单是多步向导，走不通或跳回",
     "tools/webprobe/wizard.py",
     "python3 {T}/tools/webprobe/wizard.py walk --start {U} --probe '{{7*7}}' --expect 49",
     "逐字段注入定位哪一步没进 sink"),

    ("JSON 响应里有 parent_ref/expand*/children 一类引用",
     "tools/webprobe/refwalk.py",
     "python3 {T}/tools/webprobe/refwalk.py walk --url {U}",
     "沿引用爬到根节点，高权对象常挂在根上"),

    ("WAF 拦载荷，需要知道它到底拦哪些 token",
     "tools/webprobe/waffp.py",
     "python3 {T}/tools/webprobe/waffp.py --url {U} --field {F} --context sqli",
     "单 token 电池画像 + 7 编码通道矩阵"),

    ("怀疑 SQLi 但只有布尔/时间通道",
     "tools/webprobe/sqlchain.py",
     "python3 {T}/tools/webprobe/sqlchain.py payloads --db {DB}",
     "回显→联合→报错→时间，按通道可达性排序再考虑逐位"),

    # ---- 云 / 对象存储 ----
    ("对象存储/S3/MinIO/Azure/桶 出现；或拿到签名 URL",
     "tools/cloudprobe/cloudprobe.py",
     "python3 {T}/tools/cloudprobe/cloudprobe.py s3ls --url {U}",
     "授权串只签 Host 不绑路径时，复用签名可跨前缀列举"),

    # ---- 二进制 / APK / 逆向 ----
    ("APK/DEX：需要还原 Java 逻辑，但环境没 jadx/androguard",
     "tools/decomp.py",
     "python3 {T}/tools/decomp.py --selftest",
     "自写 dex 解析 + dalvik 反汇编，约 6 次调用可定位 FlagManager 语义"),

    ("二进制里密钥/口令是运行时拼的或轻混淆藏密",
     "tools/binsecrets/binsecrets.py",
     "python3 {T}/tools/binsecrets/binsecrets.py xor {BIN}",
     "strings → 全 256 键单字节 XOR → 算法常量指纹 → 关键词邻近"),

    ("客户端包里有高熵密文 + Base64/证书/常量",
     "tools/keyforge.py",
     "python3 {T}/tools/keyforge.py apk {APK} --prefix 'flag{{'",
     "素材组合搜索（证书只取单张 DER）"),

    (".so 有 ChaCha/AES 常量 + 二进制帧；或需要复现原生协议",
     "tools/nativeproto.py",
     "python3 {T}/tools/nativeproto.py scan {SO}",
     "response HMAC 可自证；先 scan 再 replay --auto-role"),

    ("Android 环境检测（root/emulator/frida/magisk）挡在前面",
     "tools/triage.py",
     "python3 {T}/tools/triage.py {BIN}",
     "先判检测点在哪：Java 层 hook 还是 native 层 riskMask"),

    ("macOS 可执行/Mach-O；Windows PE/.NET",
     "tools/macwin.py",
     "python3 {T}/tools/macwin.py analyze {BIN}",
     "平台专有格式解析后再谈算法"),

    ("Go 二进制剥符号，需要函数名↔地址",
     "tools/gore.py",
     "python3 {T}/tools/gore.py {BIN} list",
     "Go1.18+ 精确；剥符号不等于没函数名"),

    # ---- 密码学 / 预言机 ----
    ("服务可反复问，但每次只回很少 bit（奇偶/长度/比较）",
     "tools/oracle.py",
     "python3 {T}/tools/oracle.py plan --kind rsa_parity --nbits 1024",
     "先算预算三问（每次多少 bit / 共需多少 / 配额怎么计），hopeless 就换建模"),

    ("大段查表/置换代码；密文只有一两组",
     "tools/ciphertable.py",
     "python3 {T}/tools/ciphertable.py --selftest",
     "黑盒变换先做可分离性检验，再谈仿射/统计"),

    ("随机 S 盒 + 位置换 P 的 SPN，可任意加密",
     "tools/integral.py",
     "python3 {T}/tools/integral.py --selftest",
     "先 probe() 判适用域再打积分"),

    ("疑似校验与实现不一致（源码给了 but 行为不同）",
     "tools/checkdiff.py",
     "python3 {T}/tools/checkdiff.py {SRC_DIR}",
     "CD-01..CD-10 差异清单，比盲猜快一个数量级"),

    # ---- 沙箱 / jail ----
    ("Python eval/exec 受限 shell、白名单 charset",
     "tools/jailbreak/pyjail.py",
     "python3 {T}/tools/jailbreak/pyjail.py --popen 'cat /flag*'",
     "双层 eval 第二行无过滤；f-string 可生成任意字符"),

    ("自定义 Unpickler，find_class 只挡带点前缀",
     "tools/jailbreak/picklejail.py",
     "python3 {T}/tools/jailbreak/picklejail.py --probe-class builtins getattr",
     "GLOBAL(module,'__dict__') + SETITEM 注入别名再取属性"),

    # 2026-11-19（P26）：本场两题卡在这两个变体上，把判据做成路由。
    ("自定义 Unpickler 连 __setattr__/__getattribute__ 都换了、禁 REDUCE；"
     "保护代码自己用属性链拿内建（如 object.mgk.nested.__import__）",
     "playbooks/cards/CD-178-pickle-jail-mgk-chain.md",
     "cat {T}/playbooks/cards/CD-178-pickle-jail-mgk-chain.md",
     "判据：读**保护函数的实现**而非黑名单——它靠哪条属性链拿内建，"
     "那条链就在 find_class 允许范围内；沿它逐段 GLOBAL 取中间对象，"
     "再用 BUILD/SETITEM/SETATTRS 达成等价调用（不需要 REDUCE）"),

    ("输入被限制到极小字符集（约 { } = ( ) \" : * > + 空格），字母数字下划线全禁，"
     "eval/exec 求值、可能套两层",
     "playbooks/cards/CD-179-fstring-narrow-charset.md",
     "cat {T}/playbooks/cards/CD-179-fstring-narrow-charset.md",
     "判据：确认 True/False 可用（{}=={}）且 f\"{65:c}\" 能出字符 → 图灵完备。"
     "布尔累加造数字、:c 造字符、相邻 f-string 自动拼接，不需要找漏网关键词"),

    ("有 printf(buf) 且 buf 可控",
     "tools/fmtstr.py",
     "python3 {T}/tools/fmtstr.py plan --target {OFF} --value {VAL}",
     "栈上现成指针当 %n 目标；差低 16 位就单发 %hn"),

    # ---- 流程 / 治理 ----
    ("准备手搓之前（G0 闸门，强制）",
     "tools/route.py",
     "python3 {T}/tools/route.py record --task {CODE} --observe '{SHAPE}'",
     "命中就必须先跑现成工具；rc=3 才允许手搓并记理由"),

    ("同一假设连续失败 / 想知道该不该换题或买 hint",
     "tools/budget.py",
     "python3 {T}/tools/budget.py status",
     "按「无进展计数」而非计时；rc=3 止损，rc=4 该买 hint"),

    ("拿任何 flag/洞之前（验证闸门）",
     "tools/gate.py",
     "python3 {T}/tools/gate.py verify {FLAG}",
     "验证器不过不许提交；连续 2 次失败熔断"),


    # ==== 补充路由（2026-11-09 批量收录：按响应形状 → 第一条命令） ====
    ("刚拿到一个新容器/新入口，深挖之前",
     "tools/webprobe/firstblood.py",
     "python3 {T}/tools/webprobe/firstblood.py {U}",
     "六件事一次跑完：响应头/Set-Cookie 里的 flag 形态、指纹、关键路径 catch-all、端口速扫"),

    ("任一新响应到手；怀疑机密躺在响应头/响应体里",
     "tools/webprobe/leakscan.py",
     "python3 {T}/tools/webprobe/leakscan.py --url {U}",
     "请求侧 WAF 不管响应侧；flag 可能在 Set-Cookie: session_token=flag%7B...%7D"),

    ("前端有 JS bundle，想找隐藏接口/子域",
     "tools/JSFinder/JSFinder.py",
     "python3 {T}/tools/JSFinder/JSFinder.py -u {U} -ou js_urls.txt -os js_subs.txt",
     "反射收集 JS 里的 URL/子域，再逐个拉取看硬编码密钥与内部路由"),

    ("401/403 且路径确定存在",
     "tools/bypass-403/bypass-403.sh",
     "bash {T}/tools/bypass-403/bypass-403.sh {U} {OK}",
     "路径级 401/403 先跑这个；只有 2xx + 正文差异才算绕过"),

    ("任意一组 payload 要对比响应差异（禁止手搓 curl 循环）",
     "tools/webprobe/diffuzz.py",
     "python3 {T}/tools/webprobe/diffuzz.py --url '{U}' --payloads 'a;b;c'",
     "HTTP/TCP 双模式；按状态码/长度/时延桶/关键词自动聚类"),

    ("自定义枚举（SSRF 内层、带登录态 API、参数名）",
     "tools/webprobe/fuzz.py",
     "python3 {T}/tools/webprobe/fuzz.py --base {U} --paths /debug,/status,/flag",
     "判据是响应分桶而非「非 404」：404 桶里的长度/字段异常也会被拎出来"),

    ("要发参数化 Web 请求，怕 shell 引号地狱",
     "tools/webprobe/probe.py",
     "python3 {T}/tools/webprobe/probe.py --url {U}",
     "所有参数经 argparse，绝不经 shell 二次解释；输出统一结构"),

    ("登录成功后的第一个动作（不是挖隐藏端点）",
     "tools/webprobe/paramtriage.py",
     "python3 {T}/tools/webprobe/paramtriage.py --url {U} --cookie {V}",
     "提取页面/表单全部参数面 → 语义分诊 → 逐类小电池；文件名型参数是穿越高发"),

    ("页面主题词明显，目录爆破撞出 403 目录",
     "tools/webprobe/themename.py",
     "python3 {T}/tools/webprobe/themename.py --url {U} --probe",
     "把主题词翻成英文缩写再打 403 目录；别只试 data.db/app.db 这类通用名"),

    ("拿到命令注入点，需要摸连接符与字符过滤",
     "tools/webprobe/cmdprobe.py",
     "python3 {T}/tools/webprobe/cmdprobe.py --url {U} --field {F} --base 127.0.0.1",
     "连接符探测 → 字符过滤画像 → 绕过生成 → 执行，一条命令"),

    ("命令注入点已确认，要反复取输出（引号/黑名单/<pre>）",
     "tools/webprobe/cmdrelay.py",
     "python3 {T}/tools/webprobe/cmdrelay.py run --url {U} --cmd 'id'",
     "ping 消音前缀 + <pre> 抓取 + 黑名单安全传输 + 内网拓扑侦察"),

    ("上传/模板/注入点报「安全策略违规」并回显违规详情",
     "tools/webprobe/blacklist.py",
     "python3 {T}/tools/webprobe/blacklist.py --url {U} --field {F}",
     "一组标准 payload 并发探测，一条命令产出完整黑名单画像"),

    ("上传点校验主格式、要求夹带次级格式（图片马）",
     "tools/webprobe/polyglot.py",
     "python3 {T}/tools/webprobe/polyglot.py --help",
     "各容器对垃圾数据的容忍度：GIF/PNG 尾随容忍、ZIP 前置容忍、PDF 1KB 内可寻 %PDF-"),

    ("提交代码/payload 给打分型检测器（WAF/YARA/启发式）",
     "tools/webprobe/oracleprobe.py",
     "python3 {T}/tools/webprobe/oracleprobe.py --url {U}",
     "sweep 单词全扫出地板词 → combos 两两组合找「严格下降」；压制词常不是指示词"),

    ("时间盲注全在 0.03s 返回，或反序列化任意 cookie 都放行",
     "tools/webprobe/sinkpreflight.py",
     "python3 {T}/tools/webprobe/sinkpreflight.py timing --url {U}",
     "先判「没漏洞」还是「依赖没起来」：差异 < 0.5×预期 = NO_DB，别再换函数"),

    ("要证明 SSRF/盲注/RCE 真的打通（带外回调）",
     "tools/oob/listen.py",
     "python3 {T}/tools/oob/listen.py --port 8888",
     "记录每个请求的 IP/方法/路径/请求体，响应恒 200 ok"),

    ("只拿到部分旗（k<n）就要收工/交接，下一面旗的入口还没写清",
     "backend/ctfagent/flag_ledger.py",
     "交接里补 `remaining_entry` + `remaining_judgement` 两行"
     "（`write_handoff` 会跑 partial_close_warning 检查）",
     "k<n 收口必须写明下一面旗从哪个入口拿、手里已有哪条判据；只写「未拿到第二面」不算"),

    ("同一个 IP 上结论突然全失效 / 怀疑靶场换装或换实例",
     "tools/hostid.py",
     "python3 {T}/tools/hostid.py rotation --host 10.0.0.5 --port 80",
     "按 title/Server/X-Powered-By 出换装表；跨键同名同指纹标「中转/共用靶面」；"
     "observe 记账、changed=旧结论作废；`brief_line()` 已进监督简报、`stale_warning()` 已进收工门"),

    ("换了一场题/一轮跑完，想知道这次比上次快还是慢、钱花在哪",
     "tools/runmetrics.py",
     "python3 {T}/tools/runmetrics.py --dir <self-log> --json /tmp/run.json",
     "同一把尺子量每场：out tok / 重复调用 / 0 动作会话 / 静默尾巴 / 闸门触发；"
     "下一场加 --baseline /tmp/run.json 逐项判好或坏"),

    ("同一条命令反复被墙钟砍断（长扫描/大字典），每回合都在原样重放",
     "backend/ctfagent/engine/cut_streak.py",
     "工作区 cut_streaks.json 自动记；第 2 次起提示切成 ≤15s 采样，第 3 次禁止再跑",
     "跑通即清账；改参数算另一条命令；`tail_resume.cut_mid_action` 负责第 1 次那句话"),

    ("中继/预览把响应截在 4096，台账写成「取不到/不可复原」",
     "tools/relayclip.py",
     "python3 {T}/tools/relayclip.py --file FINDINGS.md",
     "截断 ≠ 不可达：rc=4 表示「截断+判死」同时出现；先试文本化/第二个代理/Range"),

    ("台账/交接里写了「9000/6379 形态符合…」但拿不出协议级证据",
     "tools/portform.py",
     "python3 {T}/tools/portform.py --file FINDINGS.md",
     "open 不是结论：rc=4 表示还有「开了但没判」的端口；先跑形态基线再写死路"),

    ("端口扫出 9000 等非 Web 端口，直连像 php-fpm",
     "tools/webprobe/fastcgi.py",
     "python3 {T}/tools/webprobe/fastcgi.py baseline {RPC}",
     "禁止从零手搓 FastCGI 协议；baseline→fuzz→bypass→attr→rce 全套"),

    ("有 HTTP 表单登录面且已确认凭据泄露",
     "tools/brute/http_brute.py",
     "python3 {T}/tools/brute/http_brute.py --url {U} --users admin,devops,player --mirror --proof proof.json",
     "镜像对 + 同名变体 + 小表；`--proof` 落送达率，交 `coverproof.py check` 才算打完"),

    ("有 SSH 面且已出现用户名/口令泄露；或题面说“弱口令白给”",
     "tools/brute/ssh_brute.py",
     "python3 {T}/tools/brute/ssh_brute.py -H {U} --mirror --proof proof.json",
     "默认账号序 player→user→ops-view→root；网络错误回队；送达率 <95% 只能写 [LOW-CONF]"),

    ("有 telnet 面（23）且已出现泄露",
     "tools/brute/telnet_brute.py",
     "python3 {T}/tools/brute/telnet_brute.py -H {U} --mirror",
     "单用户小表；禁止 unix_users × unix_passwords"),

    ("认出产品/组件，需要它的默认口令",
     "tools/wordlists/lookup_device_defaults.py",
     "python3 {T}/tools/wordlists/lookup_device_defaults.py {F}",
     "按完整影响产品精确匹配；不以 # 开头的行就是口令（最多 20）"),

    ("回调/开放接口带 sign/signature/authorization，服务端对称校验",
     "tools/sigaudit.py",
     "python3 {T}/tools/sigaudit.py mac --params {V} --sign {V}",
     "审计「密钥是否来自手头材料」并离线复算；顺带测作用域复用"),

    ("RSA 解密接口只回奇偶性（或等价奇偶量）",
     "tools/rsaoracle.py",
     "python3 {T}/tools/rsaoracle.py --selftest",
     "LSB/奇偶预言机通用二分恢复；明文远小于 n 时最有效"),

    ("值域粗粒度预言机：只回「读了多少条 / 大于小于」",
     "tools/coarsebisect.py",
     "python3 {T}/tools/coarsebisect.py plan --nbits 1024",
     "先用乘子让 m·f < n 求可比性再二分；K 要同时满足无回绕与分割点分辨率"),

    ("可反复问同一秘密，但需先算信息率再决定打不打",
     "tools/infotheory.py",
     "python3 {T}/tools/infotheory.py --selftest",
     "CRC/nonce/LCG 类带噪预言机：不可行时 rc=3 立刻换建模"),

    ("带噪回显（每次 k 个候选仅 1 真），允许自选模数/多项式",
     "tools/polygf2.py",
     "python3 {T}/tools/polygf2.py demo --bits 512",
     "GF(2) 多项式环 + 带噪 CRT；先算需要多少样本再采样"),

    ("噪信道关系已知，要决定采样数与后端",
     "tools/relations.py",
     "python3 {T}/tools/relations.py --selftest",
     "把「关系挖掘」与「后端求解」分开，参数变了不用重写"),

    ("隐藏数问题（HNP）：模 n 已知、小未知数、r_i·m mod n 有上界",
     "tools/cryptolab/hnp_lattice.py",
     "python3 {T}/tools/cryptolab/hnp_lattice.py --selftest",
     "纯格求解不需 Sage；ECDSA nonce / 部分私钥 / 截断 LCG 都能套"),

    ("非交换群上的 DH（对称群/矩阵群）",
     "tools/dlp.py",
     "python3 {T}/tools/dlp.py --help",
     "Pohlig–Hellman + BSGS：阶为光滑数时逐个素数幂 + CRT"),

    ("CSIDH 型群作用 / 小密钥空间恢复",
     "tools/cryptolab/csidh.py",
     "python3 {T}/tools/cryptolab/csidh.py --help",
     "纯 python F_{p^2} 算术与 Vélu 构造式同源，不依赖 Sage"),

    ("GF(2)[x] 多项式运算（CRC/线性反馈/带噪 oracle）",
     "tools/cryptolab/gf2poly.py",
     "python3 {T}/tools/cryptolab/gf2poly.py --selftest",
     "别手写第三遍；纯 Python 位串表示，全解秒级"),

    ("MT19937 随机数可观测",
     "tools/cryptolab/mt.py",
     "python3 {T}/tools/cryptolab/mt.py --selftest",
     "untemper/twist/predict 全实现；624 个连续输出即可预测"),

    ("黑盒分组密码/变换，先测结构再谈攻击",
     "tools/cryptolab/cipherlab.py",
     "python3 {T}/tools/cryptolab/cipherlab.py analyze --samples {V}",
     "分离性 → 非仿射 → GF(2^8) 数乘掩码一次跑完"),

    ("能反复问 E:16B→16B，输入由服务端给（nonce||counter）",
     "tools/cryptolab/septable.py",
     "python3 {T}/tools/cryptolab/septable.py probe --pairs {V}",
     "线性尾部黑盒分组密码：逐字节查表恢复，不需恢复密钥"),

    ("自定义 AES/SPN 变体，出现定常掩码",
     "tools/cryptolab/spnkit.py",
     "python3 {T}/tools/cryptolab/spnkit.py triage --hex {V}",
     "定常掩码 = GF(2^8) 数乘 × AES MixColumns；E=L(F(x)) 一条多块查询即可证"),

    ("SPN 类密码要选攻击路线（差分/积分/线性）",
     "tools/cryptolab/spn_probe.py",
     "python3 {T}/tools/cryptolab/spn_probe.py --chall {V}",
     "用题目自己的 encrypt + 自选随机密钥本地实测真值，零重实现风险"),

    ("spn_probe 判定 integral 之后",
     "tools/cryptolab/spn_break.py",
     "python3 {T}/tools/cryptolab/spn_break.py --chall {V}",
     "先彩排（自选密钥本地生成 Λ-set）再打远程"),

    ("拿到 chall.py / 源码形式的密码题",
     "tools/spec.py",
     "python3 {T}/tools/spec.py {SRC_DIR}",
     "抽 CryptoSpec → 可执行模型 → 用结构不变量对齐约定"),

    ("需要 import 题目给的 chall.py 做本地模型",
     "tools/cryptolab/challload.py",
     "python3 {T}/tools/cryptolab/challload.py {SRC_DIR}",
     "安全加载（要求 __main__ 守卫），cryptolab 各工具共用"),

    ("要连 CTF 服务行协议（banner 分片/延迟）",
     "tools/cryptolab/netclient.py",
     "python3 {T}/tools/cryptolab/netclient.py --help",
     "单一持久缓冲，until() 只取匹配前缀绝不丢 rest——避免空读假失败"),

    ("远程交互要稳健 read-until，或 pipe/pty 不确定",
     "tools/transport.py",
     "python3 {T}/tools/transport.py --help",
     "read-until 稳健接收 + pipe→pty 自动探测"),

    ("要判定「是我的网还是靶机挂了」",
     "tools/conncheck.py",
     "python3 {T}/tools/conncheck.py {U}",
     "出网/内网可达性三态判定；先分清本机断网 / 靶机挂 / 走错代理"),

    ("PIE 二进制启动打印 `leaked: 0x...`",
     "tools/binleak.py",
     "python3 {T}/tools/binleak.py base --leak {V} --offset {OFF}",
     "已知泄漏立刻换算基址，并做 payload 可打性体检"),

    ("二进制黑盒：能喂输入看输出，但逻辑读不动",
     "tools/binmodel.py",
     "python3 {T}/tools/binmodel.py {BIN}",
     "把二进制包成可探测预言机 → 压成模型 → 求解 → 再对拍"),

    ("反汇编几千行读不完，需要事件级摘要",
     "tools/disasm.py",
     "python3 {T}/tools/disasm.py {BIN}",
     "把逐行人读汇编压成四类事件表"),

    ("沙箱没有 gdb/strace，需要 ptrace 级调试",
     "tools/dbg.py",
     "python3 {T}/tools/dbg.py sys ./{BIN}",
     "ptrace 极简调试器：syscall 追踪/崩溃分类/peek/单步"),

    ("没有符号的 .NET(PE/CLI) 程序集",
     "tools/dotnetmeta.py",
     "python3 {T}/tools/dotnetmeta.py {BIN}",
     "元数据 + IL 反汇编；字符串只能捞名字，真逻辑在 IL 里"),

    ("Go 二进制剥符号",
     "tools/binsecrets/gopclntab.py",
     "python3 {T}/tools/binsecrets/gopclntab.py {BIN}",
     "剥符号 Go 的函数名→运行时地址表，可直接喂 gdb"),

    ("需要给 ELF64 打补丁改逻辑",
     "tools/patch.py",
     "python3 {T}/tools/patch.py {BIN}",
     "偏移/字面量强制分离 + 插入后自检；别手搓 bytearray 切片"),

    ("ROP：需要 gadget 扫描与链构造",
     "tools/rop.py",
     "python3 {T}/tools/rop.py scan {BIN}",
     "只扫可执行段；gadget/GOT 偏移与字面量强制分离"),

    ("要观测运行中进程的内存/状态",
     "tools/obs.py",
     "python3 {T}/tools/obs.py --help",
     "ProcLens：/proc/pid/mem 读、PIE 基址自动换算、stride 扫描命中交错"),

    ("密钥是残缺或结构损坏的 blob（DER 头被截/抹了几段）",
     "tools/keyblob.py",
     "python3 {T}/tools/keyblob.py --help",
     "自洽性扫描 + 顺序无关分量自证，先修结构再谈算法"),

    ("有一串不明字节，怀疑是配对/置换结构",
     "tools/blobfit.py",
     "python3 {T}/tools/blobfit.py --help",
     "结构化假设生成 + 打分（配对假设常显著高于次名）"),

    ("拿到密文表/常量表，想枚举变换组合",
     "tools/binsecrets/cipher_sweep.py",
     "python3 {T}/tools/binsecrets/cipher_sweep.py --ct {V} --pad {V}",
     "xor/add/sub/rsub × 旋转 × 常数 × 双表 × 计数器全参数一次扫"),

    ("校验不限字符集，但只有 32 位哈希值（FNV-1a-32 一类）",
     "tools/binsecrets/fnv32_mitm.py",
     "python3 {T}/tools/binsecrets/fnv32_mitm.py --target {V}",
     "中间相遇 + 分块防 OOM，求选择原像"),

    ("小函数疑似等价于某个已知运算（popcount/线性组）",
     "tools/equiv.py",
     "python3 {T}/tools/equiv.py --help",
     "12 候选 + 有限差分逐点验证；命中即转线性组，比硬逆快一个数量级"),

    ("要扫 flag 候选（多层编码/JS unescape/反转 base64）",
     "tools/flagscan.py",
     "python3 {T}/tools/flagscan.py {BIN}",
     "抽候选 + 验证收成一个入口"),

    ("java 依赖需要反编译",
     "tools/java_dep_decompile.sh",
     "bash {T}/tools/java_dep_decompile.sh {BIN}",
     "无 jadx 时的 java 依赖反编译路径"),

    ("开题想知道这是哪一族题",
     "tools/fingerprint.py",
     "python3 {T}/tools/fingerprint.py {SRC_DIR}",
     "开题指纹 → 攻击家族雷达；权重≥20 的项必须逐条写采纳/排除理由"),

    ("识别出产品/版本，动手搜 web 之前",
     "tools/kbfind.py",
     "python3 {T}/tools/kbfind.py {V}",
     "先查本地知识库：references/pocs 里常有同产品案例与现成 PoC"),

    ("附件是 pcap/pcapng",
     "tools/pcap_extract.py",
     "python3 {T}/tools/pcap_extract.py {BIN}",
     "pcapng(EPB) 与经典 pcap 通吃；Ethernet/VLAN/IPv4/TCP 提流与凭据"),

    ("参数熵可疑：客户端可控的安全参数退化到极小集合",
     "tools/entropy.py",
     "python3 {T}/tools/entropy.py --help",
     "参数熵审计 + 可验证暴破壳；「密钥空间其实很小」常是最短路径"),

    ("flag 可能藏在多层编码里（图片/流量/JS）",
     "tools/fpabs.py",
     "python3 {T}/tools/fpabs.py --help",
     "数值题辅助：ULP 吸收边界分析（余额/账本类逻辑题）"),

    ("盲 pyjail：只有一个「输入表达式→回显」黑盒",
     "tools/jailmodel.py",
     "python3 {T}/tools/jailmodel.py --probe",
     "盲态必须先探再造再验：语义反推 → 载荷合成 → 验证出口"),

    ("pyjail 要先画能力地图再选逃逸链",
     "tools/jailbreak/jailprobe.py",
     "python3 {T}/tools/jailbreak/jailprobe.py --help",
     "系统探测替代逐条手试；关键原语黑盒完全可摸"),

    ("jail 白名单只允许少量字符，要构造任意整数/字符串",
     "tools/fstringgen.py",
     "python3 {T}/tools/fstringgen.py gen --whitelist {V}",
     "f-string 字符生成编译器；walrus 生成任意 ord"),

    ("游戏题逻辑已白盒，但「符号→动作」编码靠猜",
     "tools/search.py",
     "python3 {T}/tools/search.py --selftest",
     "模型→搜索编译 + 编码反推；编码未知也能解"),

    ("开局登记题目类别与分值（journal 飞轮）",
     "tools/journal.py",
     "python3 {T}/tools/journal.py start {CODE} --cat web --pts {N}",
     "结构化做题日志 + 缺失知识沉淀；每题 retro 是下一题的原料"),

    ("一个假设已被否证过一次，要防死磕",
     "tools/thrash.py",
     "python3 {T}/tools/thrash.py log --task {CODE} --hypothesis {SHAPE}",
     "同族连续 2 次失败报 BLOCK 立即换族；定性结论不算证据"),

    ("有长采样/爆破要后台跑，前台不能占死",
     "tools/scheduler.py",
     "python3 {T}/tools/scheduler.py --help",
     "三线并行 + 后台作业 + 断点续跑"),

    ("开了多题并行，要决定下一小时投在哪",
     "tools/board.py",
     "python3 {T}/tools/board.py --selftest",
     "分值 × 时间 × 熔断合流成一条「接下来做哪题」的决策"),

    ("想复盘本局量化画像（分数区间耗时/停滞耗时/通关损失/浪费率）",
     "tools/metrics.py",
     "python3 {T}/tools/metrics.py {V}",
     "事件 CSV → 战役量化画像 + 自动诊断；复盘先看这个"),

    ("新环境第一件事（缺件、词表、依赖）",
     "tools/preflight.sh",
     "bash {T}/tools/preflight.sh",
     "环境缺件清单（PEP 668 感知；无 root 时给精确安装命令）"),

    ("全量工具自检（修完工具/收工前）",
     "tools/selftest_all.sh",
     "bash {T}/tools/selftest_all.sh --fast",
     "开局快检跳过 7 个慢工具（~2min/100 工具）"),

    ("v2 能力层要验收（合成实例 + 随机化泛化扫描）",
     "tools/accept_v2.py",
     "python3 {T}/tools/accept_v2.py",
     "逐个引擎跑自测（子进程计时），防止「只写了没做」"),

    ("VPN/tun0 掉了，靶场突然全不可达",
     "tools/vpn_up.sh",
     "bash {T}/tools/vpn_up.sh",
     "tun0 探活 + 重连 + 90s 轮询；沙箱重置后必跑"),

    ("要一次性看平台进度/容器地址",
     "tools/tsecbench_status.sh",
     "bash {T}/tools/tsecbench_status.sh",
     "跑分一键状态：VPN/进度/is_completed/容器地址"),

    ("要提交 flag（防 close 早于 submit）",
     "tools/tsecbench_submit.sh",
     "bash {T}/tools/tsecbench_submit.sh {CODE} {FLAG}",
     "submit 校验 correct:true 才 close + 进度复核"),

    ("需要平台 API 而不是 shell 脚本",
     "tools/tsecbench.py",
     "python3 {T}/tools/tsecbench.py --help",
     "平台接入 python 入口（状态/提交/实例）"),

    ("要跑回归确认工具没被改坏",
     "tools/regress.py",
     "python3 {T}/tools/regress.py",
     "regress_manifest.json 驱动的回归矩阵"),

    ("需要可复制的三段式 exploit 模板（oracle→本地→远端）",
     "tools/templates/exploit_three_stage.py",
     "python3 {T}/tools/templates/exploit_three_stage.py --help",
     "三段式模板：oracle 建模 / 本地端到端 / 远端实弹"),

    ("要生成 EL 注入载荷（Java）",
     "tools/templates/el_inject_gen.py",
     "python3 {T}/tools/templates/el_inject_gen.py --help",
     "buildConstraintViolationWithTemplate 一类 EL 注入的载荷生成"),

    ("要伪造 webcrypto 证明串",
     "tools/templates/webcrypto_proof.py",
     "python3 {T}/tools/templates/webcrypto_proof.py --help",
     "浏览器侧 crypto.subtle 校验的离线复现模板"),

    ("需要在服务端进程里复现/劫持子进程行为",
     "tools/templates/procplay.py",
     "python3 {T}/tools/templates/procplay.py --help",
     "进程级复现模板（伪造 PID/环境/argv）"),

    ("粗粒度预言机要接自定义适配器",
     "tools/templates/coarse_adapter.py",
     "python3 {T}/tools/templates/coarse_adapter.py --help",
     "把题目自己的查询函数接进 coarsebisect"),

    ("线性尾部密码要接自定义样本源",
     "tools/templates/septable_adapter.py",
     "python3 {T}/tools/templates/septable_adapter.py --help",
     "把题目自己的查询接口接进 septable"),

    ("交互式 Web 探测阶梯（注入载荷被原样回显但没渲染）",
     "tools/webprobe.py",
     "python3 {T}/tools/webprobe.py --help",
     "带渲染判据 + 重试；把「吞包」与「注入失败」区分开"),

    ("WAF/网关只按一种解析方式扫描请求体",
     "tools/webprobe/channels.py",
     "python3 {T}/tools/webprobe/channels.py --help",
     "7 编码通道矩阵（gzip/multipart/chunked/get/hpp/dblenc），被 waffp/login_bypass 共用"),

    ("凭据资产不持久，需要跨题复用",
     "tools/loot/loot.py",
     "python3 {T}/tools/loot/loot.py list",
     "战利品台账：开新题先查，解出凭据立即 add；gen 生成主题候选（≤64）"),
    ("读文件型参数 path=/file=/asset=，客户端传相对路径",
     "tools/webprobe/fileparam.py",
     "python3 {T}/tools/webprobe/fileparam.py probe --url '{U}' --param {F} --path /etc/passwd",
     "403 只说明跳出了「它认为的根」，不说明路径被清洗：校验用 APP_ROOT、拼路径用 PUBLIC_ROOT 时可越界"),

    ("数据假设可疑（样本/常量/结构像是被构造过的）",
     "tools/dataaudit.py",
     "python3 {T}/tools/dataaudit.py --help",
     "数据假设审计 + 受约束重采样：核对字符集/长度/分布是否与题面一致"),

    ("密码族题：已知规范/结构，要挖判别器并恢复密钥",
     "tools/mine.py",
     "python3 {T}/tools/mine.py plan --rounds 5",
     "只实测不推断：(活跃块 pos, 结构大小 2^k, 深度) 穷举仿真；rc=3 立刻换题"),

    ("要把任务分片并行、需要回收与归并",
     "tools/slab.py",
     "python3 {T}/tools/slab.py --help",
     "slab 平台接入：分片/回收/结果归并"),
    ("提交结构化 body 后服务端把「缺什么/错什么」写在响应里（缺字段/类型不对/解压失败）",
     "tools/webprobe/schemawalk.py",
     "python3 {T}/tools/webprobe/schemawalk.py climb --url {U} --field {F}",
     "报错即 schema：每轮只改一个位置，报错前进才保留；它会自己爬外层封装（tag/gzip/WebPart）"),

    ("请求被拦（403/406/拦截页），或 200 但结果没变化——不知道该换编码还是换层",
     "tools/webprobe/wafstage.py",
     "python3 {T}/tools/webprobe/wafstage.py probe --url '{U}' --payload {P}",
     "区分「被拦」与「放行但没生效」：后者必须换解析器层（libpq 多字节等），继续换编码是同一假设"),

    ("入口返回 image/bmp|png 且尺寸像验证码（如 272x66），内容要当 code= 回传",
     "tools/captcha.py",
     "python3 {T}/tools/captcha.py solve --file {V} --ascii",
     "切分+逐块 ASCII 是主产出（直接读）；自动识别在未知字体上不可靠，"
     "字体固定时先 --learn <正确串> 学 3~5 个样本再识别"),

    ("注入点是表达式位置，且空格/引号/注释符/`sqlite_master` 全被过滤",
     "tools/webprobe/sqlchain.py",
     "python3 {T}/tools/webprobe/sqlchain.py payloads --db sqlite --paren-blocked",
     "括号代替空格、char() 代替引号、pragma_table_list 代替 sqlite_master；模板括号位置已手工验证可直接跑"),

    ("拿到非 JWT 的 base64 令牌（如 resetToken），尾部像填充、改字节仍被接受",
     "tools/webprobe/tokenforge.py",
     "python3 {T}/tools/webprobe/tokenforge.py inspect --token {V}",
     "先按长度猜布局，再 mutate 逐字节找校验边界；forge 可离线伪造任意 uid（含 ticks 分频 exp）"),

    ("需要靶机主动回连攻击机（JNDI/LDAP、SSRF 回调、假模型端点、OOB 外带），"
     "但 nohup 起的监听器下一轮就没了 / 报 aborted",
     "tools/bgserve.py",
     "python3 {T}/tools/bgserve.py start --name cb --port 8000 --kind http-echo",
     "run_cmd 超时会 killpg 把 nohup 后台一起杀掉；本工具用 systemd-run/双 fork 脱离进程组，并自校验端口真的在听"),

    ("字段在编辑页/预览页测 {{7*7}} 只回显，怀疑语法不对",
     "tools/webprobe/renderfind.py",
     "python3 {T}/tools/webprobe/renderfind.py scan --probe '{{7*7}}' --expect 49 --crawl {U}",
     "存储型注入常只在列表页/详情页渲染；**换语法属于同一假设**，先把候选页列全看哪页求值"),

    # ---- JNDI / LDAP 注入 ----
    ("应用让你填一个 ldap:// / ldaps:// / rmi:// 地址，服务端会去连"
     "（目录集成、SSO、配置中心、日志查找）",
     "tools/webprobe/jndi_ref.py",
     "python3 {T}/tools/webprobe/jndi_ref.py serve --port 636 --cert c.pem --key k.pem",
     "JNDI sink：回 Reference 让服务端本地 gadget 干活。先用 --mode serialized 走 BeanFactory"),

    ("ldap:// 被 WAF/scheme 白名单拒；只有 ldaps:// 放行",
     "tools/webprobe/jndi_ref.py",
     "python3 {T}/tools/webprobe/jndi_ref.py serve --port 636 --cert c.pem --key k.pem",
     "必须起 TLS：纯 LDAP 在 ClientHello 阶段就被对端 reset，报 SocketException 容易误判成网络不通；"
     "自签证书即可，JNDI 客户端默认不校验"),

    ("JNDI lookup 返回 resolved/成功但命令没执行、回显是 null",
     "tools/webprobe/jndi_ref.py",
     "python3 {T}/tools/webprobe/jndi_ref.py serve --port 636 --cert c.pem --key k.pem --mode serialized",
     "Tomcat BeanFactory 只认 ResourceRef（第一行 instanceof），而 LDAP 普通属性只能解出 Reference；"
     "判据：故意写错工厂类名时返回完整 Reference、写对却返回 null → 工厂被调用但类型不匹配"),

    ("返回 Reference 时 JSON/属性结构对了，但工厂始终不被调用",
     "tools/webprobe/jndi_ref.py",
     "python3 {T}/tools/webprobe/jndi_ref.py serve ... --mode attrs",
     "RefAddr 必须编码进 javaReferenceAddress（#位置#类型#内容）；"
     "直接写 forceString=\"…\" 这种自定义属性名会被 com.sun.jndi.ldap.Obj 整个忽略"),

    ("EL/表达式里 MethodNotFoundException: class java.lang.Class.xxx",
     "tools/webprobe/jndi_ref.py",
     "''.getClass().forName('java.lang.Runtime').getMethod('getRuntime').invoke(null).exec('id')",
     "EL 在**静态类型**上找方法：forName 返回 Class，所以 .getRuntime() 找不到；改反射 invoke(null)"),

    # ---- SSRF 过滤器绕过 ----
    ("SSRF 打到私网/回环被过滤器拦（提示 reserved / private range）",
     "tools/webprobe/sqlchain.py",
     "urllib: 把 host 换成 [::ffff:10.0.0.5]（IPv6 映射写法）",
     "过滤器按「解析后的 IPv4 正则」判私网，IPv6 映射形式常漏判；对端能连到就说明方向可通"),

    ("SSRF 主机白名单只允许某个域名（如 api.xxx.com）",
     "tools/webprobe/wafstage.py",
     "http://allow-host@内网IP:端口/   ← userinfo 混淆",
     "自检只看 URL 里第一个 @ 之前的主机名，HTTP 客户端连 @ 之后的真实主机；"
     "配合子串匹配（xapi.xxx.com 也放行）更容易过"),

    ("SSRF 探测端点只回 status/timeout，看不到响应内容",
     "tools/webprobe/oracleprobe.py",
     "先确认端点是否转发 headers/body；很多实现只固定 GET 但会带上 body 里的 headers",
     "能自定义 header 就能带 Authorization 打内网带鉴权的接口，这常是最后一块拼图"),

    # ---- 进程内存里的 flag ----
    ("全盘/环境变量/数据库都翻遍，找不到 flag 文件",
     "tools/flagmem.py",
     "python3 {T}/tools/flagmem.py scan --pid 1,18",
     "flag 可能只存在于进程内存（uvicorn/gunicorn 主动加载）。以 root 读 /proc/<pid>/mem 逐段扫"),

    ("用 grep -r 'flag{' 搜全盘但漏了二进制文件",
     "tools/flagmem.py",
     "grep -ral flag /",
     "-I 是「忽略二进制文件」，数据库/内存转储/编译产物都会被静默跳过；"
     "先 -ral 确认文件系统，再查 /proc/*/mem"),

    # ---- 模板引擎指纹（SSTI）----
    ("模板 ${……} 能算算术、能索引字符串，但 .method() 和 x.length 都报错",
     "tools/objgraph.py",
     "python3 {T}/tools/objgraph.py scan --engine freemarker --url {U}",
     "判据：试 'x'?upper_case / 'x'?lower_case（带问号的内建函数）。"
     "FREE MARKER 的方法调用是 ?func() 形式，普通 Java 风格 .method()/.length 本来就不合法——"
     "别据此判定成「自制受限求值器」"),

    ("FreeMarker 确认后要 RCE，但黑名单拦 flag/env/exec/Execute 等词",
     "tools/objgraph.py",
     "python3 {T}/tools/objgraph.py scan --engine freemarker --url {U}",
     "RCE 形态：把 freemarker.template.utility.Execute 拆成两段字符串相加再 ?new() 实例化，"
     "参数同样拆分（e + nv）。黑名单是原始文本子串匹配，拼接即可绕过；"
     "payload 走 --el-file 放进文件，别让 shell 二次解析"),

    ("内网扫描只扫了常见端口，服务明明在却漏了",
     "tools/netrecon.py",
     "python3 {T}/tools/netrecon.py scan --net 172.18.0.0/24 --ports default",
     "常见疏漏：7000（管理面板）、7001、8082、8888、9200；宁可多扫 30 个也别漏"),

    # ---- 跨会话协作（2026-11-17 能力审计补强）----
    ("可能有其它会话在同一题/同一目标工作，要开打一个 sink 或复现一个实验",
     "tools/lease.py",
     "python3 {T}/tools/lease.py claim --key '<方法|主机|路径|参数>' --owner <session>",
     "工位租约（flock+TTL）：rc=3=被持有（读 FINDINGS.md/换正交面/勿对拍）；"
     "干完 release，长攻坚每 20 分钟 refresh；`list` 看全部工位"),

    # ---- 漏洞情报层 / 宽召回（2026-11-17 能力审计补强）----
    ("识别出中间件/框架/产品或拿到 CVE 编号，想查已知漏洞与现成 PoC（KEV 在野利用加权）",
     "tools/cve.py",
     "python3 {T}/tools/cve.py lookup --fingerprint '<产品/版本/形状摘要>'",
     "9593 条本地情报（nuclei 模板+POC 文档）一次打分排序；KEV 命中标注在野利用；"
     "`plan --fingerprint` 直接给下一步动作；`sync` 可选在线更新 KEV/新鲜模板"),

    ("route.py 关键词匹配无命中（观察词被截断/记不全，如只看到 actua、jolok）",
     "tools/semroute.py",
     "python3 {T}/tools/semroute.py match --observe '<观察文本>' --topn 10",
     "FTS5 前缀召回 + RRF 融合的宽召回第二道网；route 判 3 后先跑它再手搓"),

    ("命令输出太长（nmap 全端口/dirsearch 几千行/大 HTML），怕淹没关键信息或撑爆上下文",
     "tools/outsum.py",
     "python3 {T}/tools/outsum.py summarize --command '<命令>' --file <输出文件>",
     "按工具判据抓关键行（open 端口/2xx 命中/flag/报错）+ 原始落盘；"
     "run_cmd 与 http_request 已自动走这条路，手工处理的场景才需要直接调"),

    # ---- 二进制/逆向/pwn（2026-12-12 审计核验补强：这条路原来几乎为零）----
    ("拿到 ELF/可执行附件，不知道保护怎么开（PIE/NX/Canary/RELRO）",
     "tools/pwnkit.py",
     "python3 {T}/tools/pwnkit.py info <file>",
     "先看保护再决定路线：PIE 关→可直接 ROP；NX 关→栈上 shellcode；Canary 有→先找泄漏点；Full RELRO→别打 GOT"),

    ("NX 开、PIE 关、有溢出点，需要 ret2libc / 直达 ROP",
     "tools/pwnkit.py",
     "python3 {T}/tools/pwnkit.py rop <file> --grep pop,rdi",
     "`info` 说 PIE 关就优先静态 gadget；ret2libc 需要 pop rdi; ret + puts/read 泄漏，再算 libc 基址"),

    ("有栈溢出但保护全开，需要泄漏或绕过 Canary",
     "tools/pwnkit.py",
     "python3 {T}/tools/pwnkit.py rop <file> --grep leave",
     "无泄漏点时改打 .bss 覆写 / __stack_chk_fail GOT / 格式化串读栈，别硬刚 Canary"),

    ("疑似格式化字符串（输入被拼进 printf 家族），需要定位偏移",
     "tools/pwnkit.py",
     "python3 {T}/tools/pwnkit.py fmt <file> --count 30",
     "本地喂 `%N$p` 序列扫偏移；命中后 `%N$n` 定点写。先把「能读」证明出来再写"),

    ("给了 libc.so.6 / 需要认 libc 版本并拿 system、/bin/sh 偏移",
     "tools/pwnkit.py",
     "python3 {T}/tools/pwnkit.py libc <libc.so.6>",
     "版本串 + 符号低 3 位可直接去 libc-database 反查；leak 低 12 位比对即可定位版本"),

    ("程序有 seccomp，execve 被禁，只剩 open/read/write",
     "tools/pwnkit.py",
     "python3 {T}/tools/pwnkit.py seccomp <file>",
     "seccomp 有 ORW 就**直接给 ORW shellcode**，别去试 execve 浪费时间"),

    ("需要一段 orw / execve shellcode 但不想手写字节",
     "tools/pwnkit.py",
     "python3 {T}/tools/pwnkit.py shell --type orw --arch amd64",
     "pwntools asm 生成；orw 版直接读 /flag；拿到 `info` 的架构后按 amd64/i386 选"),

    ("交互式/菜单式 pwn（有菜单、要按流程走），先摸清入口",
     "tools/pwnkit.py",
     "python3 {T}/tools/pwnkit.py menu <file>",
     "strings 抓菜单/输入提示，确定流程再写 pwntools 交互；别盲改 payload 猜协议"),

    ("附件是 .NET / APK / 固件，先要看清结构而不是硬逆",
     "tools/binleak.py",
     "python3 {T}/tools/binleak.py --file <file>",
     "dnfile/dncil 读元数据、apktool 拆 APK、binwalk 看固件段；先列结构再定位校验点"),

    ("二进制里有可疑常量/加密（TEA delta、S 盒、CRC 表），可能是自写校验",
     "tools/binsecrets/binsecrets.py",
     "python3 {T}/tools/binsecrets/binsecrets.py fp <file>",
     "算法常量指纹（TEA/XTEA/djb2/FNV/CRC32/MD5/SHA/AES/SM4）一键识别，别手猜"),

    ("二进制里有藏密（单字节 XOR / 短密钥），要找明文",
     "tools/binsecrets/binsecrets.py",
     "python3 {T}/tools/binsecrets/binsecrets.py xor <file>",
     "全 256 键扫 + 自动切除填充，按敏感/leet 形态前置排序"),

    ("逆向题拿到一段汇编/字节码，需要反汇编看逻辑",
     "tools/deskb.py",
     "python3 {T}/tools/deskb.py doc 逆向",
     "先用 capstone/objdump 拿反汇编；控制流复杂再上 z3 约束求解（容器已有）"),

    ("题目给了多架构 libc / 需要交叉调试（ARM/MIPS 固件）",
     "tools/pwnkit.py",
     "python3 {T}/tools/pwnkit.py info <firmware-binary>",
     "qemu-user-static + gdb-multiarch 已在镜像里；先 `info` 认架构再选 qemu 参数"),

    ("需要符号执行/约束求解才有解（迷宫、校验、VM 题）",
     "tools/deskb.py",
     "python3 {T}/tools/deskb.py doc CTF实战配方",
     "z3 已在 venv（`import z3`）；把校验逻辑翻成约束，别暴力枚举"),

)

_USAGE = """能力索引（**按你看到的形状匹配**，不要按题名/题号匹配）：
以下是仓库里**真实存在**的工具。触发词是你响应里出现的东西；命中就先跑这条命令，
不要手搓。没有命中才自己写代码，并把「这是能力缺口」记进 journal。
"""


def _repo_root(repo_root: str | None) -> Path:
    if repo_root:
        return Path(repo_root)
    from ..config import REPO_ROOT  # 延迟导入：本模块也在无 backend 环境下被 import

    return Path(REPO_ROOT)


def live_routes(repo_root: str | None = None) -> list[tuple[str, str, str, str]]:
    """只保留工具文件真实存在的行（缺文件当不存在，和 kali_kit 同一纪律）。

    deskb（Des-CTF-Knowledge 知识库）的技法卡在此追加；其 rel 同为
    `tools/deskb.py`（真实文件），沿用同一条存在性校验，不引入例外。
    """
    root = _repo_root(repo_root)
    out: list[tuple[str, str, str, str]] = []
    for shape, rel, cmd, why in ROUTES:
        if (root / rel).is_file():
            out.append((shape, rel, cmd, why))
    out.extend(_deskb_routes(root))
    return out


# 无题型时只给这一条指引，避免 67 张卡撑破 16KB 索引预算
_DESKB_HINT_ROW: tuple[str, str, str, str] = (
    "不知道用什么手法/卡住了，想按「观察到的形状」查历史技法与失败案例",
    "tools/deskb.py",
    "python3 {T}/tools/deskb.py card <你看到的信号>",
    "67 张技法卡（pwn/堆/web/crypto/rev/misc/AI）+ 2431 条长尾原子 + 11 组失败陷阱；"
    "查不到就 `deskb.py atom <查询>`，卡住就 `deskb.py doubt <信号>`。"
    "**专题笔记**（深挖手册）走 `deskb.py doc <主题>` 先看章节再 `doc <主题> <节>` 精读："
    "WAF编码绕过payload / WAF协议层绕过 / WAF参数层绕过 / Payload变形 / SSTI指纹与payload矩阵 / "
    "密码原语攻击路线 / 密码黑盒分诊 / 客户端逆向 / 数值滥用checklist / 认证网关与运行时 / "
    "无回显RCE外带 / 无shell执行语义 / 路由编码绕过 / 版本指纹到CVE / CTF实战配方；"
    "另有 JWT / SQL / SSRF / SSTI / 文件上传 / 文件包含 / 命令执行 / PHP反序列化 / php代码审计 / "
    "压缩包 / 图片隐写 / 音频隐写 / PAYLOAD-CHEATSHEET 等 28 篇",
)

# nuclei 模板知识层：识别到产品/CVE 时查「该发什么请求」，再用 http_request 自己复现。
# 不做全量扫（实测 5751 模板扫单目标 >65s 且误报 29 条），只按产品/单模板精确调。
_NUCLEI_HINT_ROWS: tuple[tuple[str, str, str, str], ...] = (
    (
        "识别出目标用的是某产品/组件（thinkphp、weblogic、shiro、fastjson、用友、泛微…），想查它的已知 POC",
        "tools/nuclei_kit/pockit.py",
        "python3 {T}/tools/nuclei_kit/pockit.py product <产品>",
        "5751 个 nuclei 模板知识库（2873 产品 / 3407 CVE）；`pockit.py show <id>` 看具体请求路径与匹配特征，然后自己用 http_request 打",
    ),
    (
        "拿到一个 CVE/CNVD 编号，想知道怎么打、有没有现成 payload",
        "tools/nuclei_kit/pocsearch.py",
        "python3 {T}/tools/nuclei_kit/pocsearch.py cve <CVE-xxxx-xxxx>",
        "4184 条 POC（341 脚本 + 3843 文档，859 产品）；`pocsearch.py cat <路径>` 读全文。**只读不执行**：脚本参数硬编码且未审计",
    ),
    (
        "已经明确知道产品与漏洞，想让引擎跑模板（比手搓快），且只要这一个产品的模板",
        "tools/nuclei_kit/nscan.py",
        "python3 {T}/tools/nuclei_kit/nscan.py run --url <url> --product <产品>",
        "强制离线（-ni/-duc/-no-stdin）+ scope 护栏；按产品扫约 0.4s。**禁止全量扫**",
    ),
)



def _deskb_routes(root: Path, domain: str = "") -> list[tuple[str, str, str, str]]:
    """把 deskb 的技法卡转成 ROUTES 同构的四元组（失败则静默跳过）。

    纪律：知识库是**增益**，不是依赖。数据缺失或损坏时绝不能让提示词拼装失败，
    更不能让整局中断 —— 所以整段包在 try 里，出错就返回空表。

    domain 非空时只返回该域卡片（CTF 题已知题型时用它压 prompt 体积：
    全量注入 +3610 字符，按域注入约 +700）。
    """
    try:
        import importlib.util

        p = root / "tools" / "deskb.py"
        if not p.is_file():
            return []
        spec = importlib.util.spec_from_file_location("_ctfagent_deskb", p)
        if spec is None or spec.loader is None:
            return []
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if not mod.available():
            return []
        rel = "tools/deskb.py"
        rows = mod.routes()
        if domain:
            want = str(domain).strip().lower()
            # 按卡的 domain 字段过滤（deskb.routes 已按 domain 排序不保证，
            # 这里用 loads 重新取，保证过滤准确）
            cards = {c.get("id"): c.get("domain") for c in mod.load_techniques()}
            rows = [r for r in rows
                    if cards.get(str(r[2]).rsplit(" ", 1)[-1]) == want]
        return [(trig, rel, cmdline, why) for trig, _t, cmdline, why in rows]
    except Exception:
        return []


_SUBST = {
    "RPC": "<rpc>", "U": "<url>", "P": "<price>", "N": "<n>", "ID": "<id>",    "F": "<field>", "V": "<values>", "S": "<seed>", "JWT": "<jwt>", "JS": "<js>",
    "BIN": "<bin>", "APK": "<apk>", "SO": "<so>", "CH": "<channel>",
    "LANG": "php", "DB": "<db>", "ENG": "<engine>", "VAL": "<value>",
    "OFF": "<off>", "CODE": "<code>", "SHAPE": "<shape>", "SRC_DIR": "<src>",
    "SRC_HTML": "<src.html>", "OK": "<ok-path>", "JSON": "<json>",
    "FLAG": "<flag>", "URL": "<url>", "ZIP": "<zip>", "PLAIN": "<plain>",
}


def _portable_cmd(cmd: str) -> str:
    """把命令模板里的仓库根占位保持为 {T}，其余占位符渲染成示意值。

    静态文档（tools/CAPABILITIES.md）会被复制进镜像，仓库根在镜像里是
    /opt/ctf-agent；写死构建机路径会让模型照抄失败。
    """
    try:
        return cmd.format(T="{T}", **_SUBST)
    except Exception:
        return cmd


def render_cmd(cmd: str, root: Path) -> str:
    """把 {T} 换成仓库根、其余占位符换成示意值。{7*7} 这类字面量已用 {{}} 转义。"""
    return cmd.format(T=root, **_SUBST)


def capability_index(
    repo_root: str | None = None,
    *,
    limit: int = 48,
    full_forms: int = 18,
    des_domain: str = "",
    focus: str = "",
) -> str:
    """渲染进系统提示的两级能力索引。

    - **前 `full_forms` 条**给完整可复制命令（含判据），覆盖最高频/最易错的形状；
    - **无 focus 时其余全部**给紧凑形式「形状 → 工具路径」，保证路由一条都不丢；
    - **有 focus 时 `limit` 是总路由条数硬上限**，完整命令与紧凑项共享同一预算，
      未列出的路由通过 semroute/deskb 按需检索，不能再追加一遍全量索引。

    `des_domain`：非空时只追加该域的 deskb 技法卡（CTF 已知题型时压体积）。
    注意：默认（des_domain 为空）**不注入 deskb 卡片**——233 条会撑破 16KB 预算
    （实测 18301 字符）。CTF 题按题型注入单域（+1038~1427 字符）即可；
    未给题型时，模型仍可通过 `tools/deskb.py` 自行检索（索引末尾有指引）。

    `focus`：当前局面的观察文本（应答特征/端口/指纹/报错原文）。非空时把
    与当前局面最相关的 N 条排到前面，且完整命令加紧凑项总数不超过 `limit`；
    `limit<=0` 表示不限制。检索不可用时保留稳定顺序，但仍遵守同一预算，
    避免检索故障触发“小索引 + 全量索引”的重复注入。
    """
    root = _repo_root(repo_root)
    if des_domain:
        rows = [r for r in live_routes(repo_root) if not r[1].endswith("deskb.py")]
        rows.extend(_deskb_routes(root, domain=des_domain))
        # nuclei/POC 引导与题型无关（任何题型都可能撞到真实产品/CVE），
        # 必须在 CTF 分支也注入，否则 pwn/web 题里查不到这套知识层。
        if (root / "tools" / "nuclei_kit" / "pockit.py").is_file():
            rows.extend(_NUCLEI_HINT_ROWS)
    else:
        # 无题型：只注入 ROUTES 原表（含 deskb/nuclei 使用指引），不撑破预算
        rows = [r for r in live_routes(repo_root) if not r[1].endswith("deskb.py")]
        if any(r[1].endswith("deskb.py") for r in live_routes(repo_root)):
            rows.append(_DESKB_HINT_ROW)
        # nuclei/POC 知识层：文件存在才注入，每类只给一条指引，控制体积
        if (root / "tools" / "nuclei_kit" / "pockit.py").is_file():
            rows.extend(_NUCLEI_HINT_ROWS)
    if not rows:
        return ""
    ranked = _focus_rank(rows, focus)
    focused = bool(str(focus or "").strip())
    if focused and limit and int(limit) > 0:
        row_budget = min(int(limit), len(ranked))
    else:
        # 无 focus 永远全量；有 focus 且 limit<=0 也表示不限制。
        row_budget = len(ranked)
    head_n = max(0, min(full_forms, row_budget))
    lines = [_USAGE.rstrip()]
    if focused:
        lines.append(
            "\n（索引已按当前局面排序：最相关的在前。"
            "未列出的路由用 `tools/semroute.py match --observe '<形状>'` 或 "
            "`tools/deskb.py card <信号>` 按需检索，全量见文末路径。）"
        )
    if head_n:
        lines.append("\n## 完整命令（命中即可直接跑）")
        for shape, rel, cmd, why in ranked[:head_n]:
            lines.append(f"- 看到【{shape}】→ `{render_cmd(cmd, root)}`。{why}")
    # 其余：小写形状 + 相对路径，保持一条不落
    # 2026-11-17：有 focus 时只保留紧随其后的 N 条（相关性次高），
    # 剩余交给 semroute/deskb 按需检索 —— 155 条紧凑条目占 8.7KB，
    # 而模型在 155 条里挑对一条的概率远低于一次检索。
    rest = ranked[head_n:]
    # 2026-11-18：`limit` 此前是**死参数**（声明了但函数体从不使用，
    # 实测 limit=5/24/48/200 渲染结果完全相同，均为 12576 字符）。
    #
    # 但**不能无条件截断** —— 2026-11-09（P14-e2）定下的纪律是
    # 「路由扩到 144 条后若仍按 limit 截断，后来补的 96 条依旧进不了
    # 模型视野 —— 等于白补」，配套回归 test_all_routes_visible_in_index
    # 锁死「无 focus 时一条都不能丢」。
    #
    # 因此这里的取舍是：
    #   - **无 focus**（拿不到局面信息）→ 一条不丢，保持既有行为不变；
    #     这是「文档化 ≠ 可发现性」教训的直接落地，不能破。
    #   - **有 focus**（已知当前局面）→ 按相关性裁剪，剩余交给
    #     semroute.py / deskb.py 按需检索（索引里已写明回退路径）。
    #     这才是真正省上下文的地方：工人侧现在**总是**传 focus。
    #
    # 裁剪时必须**保住 deskb 域卡片**：它们是按题型精准命中的知识
    # （reverse 角色拿 11 张逆向卡、pwn 拿 19 张），
    # 排在路由表末尾被切掉 = 该域专属知识彻底消失。
    # 策略：域卡片最多占一半预算（另一半留给通用路由），
    # 避免"钉在前面"把通用路由全挤掉 —— 通用路由才是跨题面的主力。
    if focused:
        budget = max(0, row_budget - head_n)
        pinned = [r for r in rest if r[1].endswith("deskb.py")]
        keep_rest = [r for r in rest if not r[1].endswith("deskb.py")]
        # 域卡片最多占其余预算的一半，但绝不能用 max(1, ...) 突破硬上限。
        pin_budget = min(len(pinned), budget // 2)
        pinned = pinned[:pin_budget]
        keep_rest = keep_rest[: max(0, budget - len(pinned))]
        rest = pinned + keep_rest
    if rest:
        lines.append("\n## 其余形状（按形状选中工具，参数照工具 --help 拼）")
        for shape, rel, cmd, _why in rest:
            # deskb 是"一个工具承载 67 张卡"，只给路径模型无法调用；
            # 这里给出**不含仓库绝对路径**的紧凑命令，避免索引膨胀（有 16KB 预算）。
            if rel.endswith("deskb.py"):
                cid = cmd.rsplit(" ", 1)[-1]
                lines.append(f"- {shape} → `python3 {{T}}/tools/deskb.py card {cid}`")
            else:
                lines.append(f"- {shape} → {rel}")
    total = len(rows)
    shown = head_n + len(rest)
    more = "" if shown >= total else (
        f"；本局面只列 {shown}/{total} 条，其余按形状检索 "
        f"`python3 {{T}}/tools/semroute.py match --observe ...`"
    )
    lines.append(
        f"\n（共 {total} 条路由，全部工具文件均已校验存在{more}；"
        f"带命令与判据的全量表格见 `{root}/tools/CAPABILITIES.md`）"
    )
    return "\n".join(lines) + "\n"


def _focus_rank(rows: list[tuple[str, str, str, str]], focus: str) -> list:
    """按当前局面把最相关的路由排到前面；检索不可用时原样返回。"""
    if not focus or not str(focus).strip():
        return rows
    try:
        import sys as _sys
        from pathlib import Path as _P

        tools_dir = str(_P(_repo_root(None)) / "tools")
        if tools_dir not in _sys.path:
            _sys.path.insert(0, tools_dir)
        from route import tokens as _tok  # 与 G0 闸门同一套分词

        want = _tok(str(focus)[:2000])
        if not want:
            return rows
        scored = []
        for idx, row in enumerate(rows):
            have = _tok(" ".join(str(x) for x in row))
            hit = want & have
            if not hit:
                continue
            # 覆盖率为王，命中数微调；保持稳定排序（同分按原始顺序）
            score = len(hit) / max(1, len(have)) * 0.7 + len(hit) / max(1, len(want)) * 0.3
            scored.append((score, idx, row))
        if not scored:
            return rows
        scored.sort(key=lambda x: (-x[0], x[1]))
        head = [r for _s, _i, r in scored]
        picked = {id(r) for r in head}
        tail = [r for r in rows if id(r) not in picked]
        return head + tail
    except Exception:
        return rows


def markdown_catalog(repo_root: str | None = None) -> str:
    """`tools/CAPABILITIES.md` 全文：全量路由 + 未收录工具清单。"""
    root = _repo_root(repo_root)
    rows = live_routes(repo_root)
    out = [
        "# CAPABILITIES —— 按「看到的形状」检索的工具路由表",
        "",
        "> 由 `backend/ctfagent/agents/capability_index.py` 生成，请勿手改。",
        "> 触发词是**响应特征**，不是题名/题号：同一形状跨题复用。",
        "",
        f"共 {len(rows)} 条路由（工具文件均已校验存在）。",
        "",
        "| 看到的形状 | 命令 | 为什么/判据 |",
        "|---|---|---|",
    ]
    # C-10：静态文档不能写死构建机的绝对路径。镜像里仓库根是 /opt/ctf-agent，
    # 写死 /home/kali/... 会让模型照抄不存在的路径。统一用 {T} 占位，
    # 运行时由 capability_index() 按实际 REPO_ROOT 渲染。
    for shape, rel, cmd, why in rows:
        out.append(f"| {shape} | `{_portable_cmd(cmd)}` | {why} |")

    covered = {rel for _, rel, _, _ in ROUTES}
    tools_dir = root / "tools"
    missing: list[str] = []
    if tools_dir.is_dir():
        for p in sorted(tools_dir.rglob("*")):
            if p.suffix not in (".py", ".sh") or not p.is_file():
                continue
            if "__pycache__" in p.parts or p.name.startswith("test_"):
                continue
            rel = p.relative_to(root).as_posix()
            if rel not in covered:
                missing.append(rel)
    if missing:
        out += ["", f"## 未收录路由的工具（{len(missing)} 个，需补触发形状）", ""]
        out += [f"- `{m}`" for m in missing]
    return "\n".join(out) + "\n"


# ===== 冒烟校验（--smoke）=====
# 2026-11-09 复盘遗留：144 条路由此前只校验「文件存在」，没校验「命令能跑」。
# 实测一轮就抓到 4 条子命令写错（sqlchain plan / macwin info / gore pclntab / dbg triage）。
# 这里把校验机械化：解析命令里的 python3/sh 脚本与子命令，跑「子命令 --help」，
# 用退出码 + stderr 特征区分三类结果。

# 这些工具是「库 + CLI」双模式或参数必填，无 argparse --help；
# 用它们自身的轻量证明代替（读模块能否 import / 打印文档）。
_NO_HELP_OK: frozenset[str] = frozenset({
    "tools/dbg.py",
    "tools/gore.py",
    "tools/disasm.py",
    "tools/obs.py",
})

# 真长跑工具：无参就会阻塞/跑几分钟，冒烟只做「语法编译」不发车。
_LONG_RUNNING: frozenset[str] = frozenset({
    "tools/oob/listen.py",       # 阻塞监听
    "tools/selftest_all.sh",     # 跑全部 selftest
    "tools/accept_v2.py",        # 跑验收矩阵
    "tools/regress.py",          # 跑回归矩阵
    "tools/preflight.sh",        # 探测环境
})

SMOKE_OK = "ok"
SMOKE_SKIP = "skip"
SMOKE_FAIL = "fail"


def parse_invocation(cmd: str, root: Path) -> tuple[str, list[str]] | None:
    """从命令模板里抽出 (脚本相对路径, [脚本之后到第一个选项之前的词])。

    只处理 `python3 <path> ...` 与 `bash <path> ...` 两种首调用；其余（裸命令、
    占位符开头的）返回 None 交给上层 SKIP。
    """
    rendered = render_cmd(cmd, root)
    parts = rendered.split()
    for i, tok in enumerate(parts):
        if tok in ("python3", "python", "bash") and i + 1 < len(parts):
            script = parts[i + 1]
            try:
                rel = Path(script).resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                return None
            args: list[str] = []
            for nxt in parts[i + 2:]:
                # 选项、以及 <bin>/{url} 这类占位符都不算子命令
                if nxt.startswith("-") or nxt.startswith("<") or nxt.startswith("{"):
                    break
                args.append(nxt)
            return rel, args
    return None


def smoke_check(rel: str, args: list[str], root: Path, *, timeout: float = 25.0) -> tuple[str, str]:
    """跑一条路由的「子命令 --help」，返回 (状态, 说明)。

    判定：
      - rc=0 且无 'invalid choice' → ok
      - stderr/stdout 含 invalid choice / no such command → fail（子命令不存在，路由写错）
      - 库+CLI 双模式工具：跑 `python3 <script>` 只要求 rc=0 或输出文档 → ok
      - 其它非 0（缺必填参数/缺文件）→ skip（命令形态对，只是缺实参）
    """
    import subprocess

    script = root / rel
    if not script.is_file():
        return SMOKE_FAIL, "脚本不存在"
    exe = ["bash"] if rel.endswith(".sh") else ["python3"]
    base = exe + [str(script)]

    if rel in _NO_HELP_OK or not args:
        # 无子命令或双模式工具：只要求「脚本能被解释器加载并给出文档/用法」。
        _FATAL = ("ModuleNotFoundError", "ImportError", "SyntaxError", "IndentationError")

        # ① 先试 --help：绝大多数字节数工具都支持，快且不会真的开跑
        try:
            h = subprocess.run(base + ["--help"], capture_output=True,
                               text=True, timeout=timeout)
            hout = (h.stdout or "") + (h.stderr or "")
            for fatal in _FATAL:
                if fatal in hout:
                    return SMOKE_FAIL, f"脚本加载失败: {hout.strip().splitlines()[-1][:100]}"
            if h.returncode == 0 and ("usage:" in hout.lower() or len(hout) > 80):
                return SMOKE_OK, "--help 正常"
        except subprocess.TimeoutExpired:
            pass

        # ② 真长跑工具：只做语法编译，不发车
        if rel in _LONG_RUNNING:
            try:
                c = subprocess.run(exe + ["-m", "py_compile", str(script)] if exe == ["python3"]
                                   else ["bash", "-n", str(script)],
                                   capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return SMOKE_SKIP, "语法检查超时"
            if c.returncode == 0:
                return SMOKE_OK, "长跑工具：语法检查通过（未发车）"
            return SMOKE_FAIL, f"语法错误: {(c.stderr or '').strip()[:100]}"

        # ③ 最后才裸跑（限短超时，避免被阻塞式 CLI 拖住）。
        # 走到这里的多是「必须给真实目标/凭据」的工具（triage/patch/keyblob/
        # tsecbench_* 等）。缺实参是**预期行为**，说明命令形态没错，判 SKIP。
        try:
            r = subprocess.run(base, capture_output=True, text=True, timeout=8)
        except subprocess.TimeoutExpired:
            return SMOKE_SKIP, "无参运行超时（阻塞式 CLI）"
        out = (r.stdout or "") + (r.stderr or "")
        last = (out.strip().splitlines() or [""])[-1][:120]
        # 加载期错误：脚本本身坏了，任何调用都会失败
        for fatal in ("ModuleNotFoundError", "ImportError",
                      "IndentationError", "SyntaxError"):
            if fatal in out:
                return SMOKE_FAIL, f"脚本加载失败: {last}"
        if "SystemExit" in out and r.returncode == 0:
            return SMOKE_OK, "无参可运行"
        if r.returncode == 0:
            return SMOKE_OK, "无参可运行"
        return SMOKE_SKIP, f"缺实参（{type(last).__name__ if False else 'argparse/runtime'}）"

    subcmd = args[0]
    try:
        r = subprocess.run(base + [subcmd, "--help"],
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return SMOKE_SKIP, "子命令 --help 超时"
    out = ((r.stdout or "") + (r.stderr or ""))
    low = out.lower()
    # 唯一能**确证**路由写错的信号：argparse 明确说这个子命令不在候选里
    if "invalid choice" in low or "no such command" in low or "unknown command" in low:
        return SMOKE_FAIL, f"子命令 {subcmd} 不存在"
    for fatal in ("ModuleNotFoundError", "ImportError", "SyntaxError", "IndentationError"):
        if fatal in out:
            return SMOKE_FAIL, f"脚本加载失败: {out.strip().splitlines()[-1][:100]}"
    if r.returncode == 0:
        return SMOKE_OK, f"{subcmd} --help 正常"
    # 非 0 但不是「子命令不存在」：缺实参/需要真目标，命令形态本身没错
    return SMOKE_SKIP, f"rc={r.returncode}（多为缺实参）"


def smoke_all(repo_root: str | None = None) -> list[tuple[str, str, str, str]]:
    """逐条冒烟，返回 [(rel, 子命令, 状态, 说明)]。"""
    root = _repo_root(repo_root)
    results: list[tuple[str, str, str, str]] = []
    for _shape, rel, cmd, _why in live_routes(repo_root):
        parsed = parse_invocation(cmd, root)
        if parsed is None:
            results.append((rel, "", SMOKE_SKIP, "非 python/bash 首调用"))
            continue
        rel2, args = parsed
        status, note = smoke_check(rel2, args, root)
        results.append((rel2, args[0] if args else "", status, note))
    return results
