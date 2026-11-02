# IMPROVE —— 解题能力/速度改造清单(战役复盘驱动)

> 本文件是 2026-11-02 战役复盘的落地物。每条都对应真实成本(见台账
> retro 记录),完成打勾并注明验证方式。**修 bug 的血泪必须变成工具,
> 不许只变成记忆。**

## 状态总览
- [x] P1 dbg.py——ptrace 调试器产品化(syscall 追踪/崩溃分类/peek/单步/detach)
- [x] P1 rop.py——gadget 扫描(仅可执行段)+ Chain DSL(偏移/字面量分离)+ 对齐检查
- [x] P1 王牌验证:新工具链在真实目标上 3 步复现原 30 调用攻击链
- [x] P2 tsecbench win——一步式 submit→close→journal→retro→开下题
- [x] P2 playbooks/——攻击家族清单库(pwn/crypto/pyjail/web/lattice)
- [x] P2 三段式 exploit 模板(oracle→本地端到端→远端)
- [x] P3 bootstrap 集成——自检纳入 dbg/rop;capstone/ROPgadget 离线化
- [x] P4 pyjail 能力探测器工具化(probe 脚本模板,先有 SOP 后有工具)→ ✅ tools/jailbreak/jailprobe.py:emit(语句版,多行框)/emit --expr(纯表达式双发,零内置名依赖,KeyError oracle 回传)/parse(能力地图+推荐链)/demo/selftest 全绿;pyjail.md §1 注记工具入口
- [x] P4 SSTI payload 家族逐引擎回填(web.md 表格空缺列)→ ✅ 表扩到 15 引擎(Jinja2/Twig/Velocity/Freemarker/ERB/Smarty/Mako/Tornado/Nunjucks/Pebble/Pug/Thymeleaf/Handlebars/Django/SpEL/OGNL)+指纹细分(7*7 语义差)+Java 系回显坑注记
- [x] P4 格攻击维表:遇到新结构回填 lattice.md 识别特征→ ✅ §1 重写为 12 行维表(结构→构造→工具,含 HNP/ECDSA nonce/LCG/背包/Coppersmith/ACD/部分私钥/BD)+触发词+维度预算
- [ ] P5 hint 权衡公式化:3 假设被否或 20+ 轮无进展 → 显式评估 hint 分 vs 预期剩余成本

## P1 动机与验收(自解题的速度瓶颈)
**证据**:某 pwn 题(+600)耗约 30 次调用;某 crypto 题(+1000)仅 8 次。差距 =
工具现搓 + 自检不彻底 + 归因靠猜。
- strace 一条命令 5 秒可见的 `read(-1.39e12,…) = -9 EBADF`,
  自建 tracker 烧了约 15 调用 → **dbg.py sys 直接给三元组+errno**;
- `p64(base+x)` 把字面量 0x100/0 也加 base → read 参数全错,表象
  "不阻塞" → **rop.Chain .g()/.v() 构造级隔离 + decode() round-trip**;
- "0xb7dcb 在 RX 映射"心算错误 → 整轮 DWARF 弯路 → **dbg.py triage
  脚本判映射区,rop.py str 只扫映射段**;
- 半吊子本地测试(只验证函数被调)不足以拦截参数 bug → **三段式模板,
  阶段1 必须 assert 最终效果(MARKER 回显)**。
**验收**:dbg/rop selftest 全绿 + 真实目标 3 步复现(见各挑战目录
refactor_check 类脚本,验证记录在台账 infra 条目)。

## P2 动机与验收(非自解题的能力缺口)
**证据**:searched=yes 的 retro 集中在 crypto 与 web 模板注入;
共性是"攻击家族不在武器库"或"先数值后代数,顺序反了"。
- playbooks = 查表攻击;**retro→playbook 回填是硬纪律**(解完必须回填
  missing/technique 到对应清单);
- 卡住强制三问:线性化/松弛?转格?不变量重述?(crypto.md §1);
- 搜原题降级为最后手段且必须 retro 标记。

## 使用纪律(写入开题 SOP)
1. 开题:分类 → 读 playbook → dbg/rop 30 秒环境自检 → facts.py 脚手架;
2. 解题:假设必须带可证伪预测;2 连否 → 回证据 dump;
3. 实弹:三段式全绿才上;一次性机会先写提交前校验;
4. 收官:`tsecbench.py win`(自动 journal+retro)→ 回填 playbook;
5. 节奏:深调试连续无进展 → 空闲容器席并行开新题;
6. ★先 submit 后 close(任何题):close 后 submit 会假拒绝 correct:false,
   附件题下载完也别提前关容器(g-07 实证,重启容器可恢复)。

## P6 运行态观测+识别雷达(2026-11-03 复盘,13题证据链)
- [x] P6a tools/obs.py——ProcLens:maps→PIE基址自动换算;snapshot(vaddr/符号→bytes);变stride扫描器(相位×伴生字节任意);结构对齐hex dump。证据:三题连续手搓同一套代码,其中一题忘PIE基址EIO浪费一轮 → ✅ 自测全绿(PIE/非PIE靶+CLI);修掉3个潜伏bug:maps路径split(“(deleted)”尾巴)、无捕获组scan、stop()的waitpid(0)死锁(改WUNTRACED);另加header_vaddr(非PIE的ELF头不在vaddr0)
- [x] P6b tools/patch.py——vaddr↔file offset自动换算(program headers);旧字节断言+切片长度严格校验(不匹配直接raise);patch后反汇编回读;exit→jmp $挂死模式一键化。证据:bytearray切片6≠10插入错位浪费两轮 → ✅ 金标准测试:库/CLI 两种方式复刻当年 app_patched 逐字节一致;expect拦截/n≥2/防覆盖路径全过
- [x] P6c tools/gore.py——pclntab解析(go1.20布局:pclnOff@+64)恢复stripped符号;Go string数组/全局提取。证据:gore类题手搓解析器 → ✅ 自测:rpgo 全部 main.* 符号与手推一致(main.main@0x492340),lookup/objdump 子命令可用
- [x] P6d 静态分诊=开题第0步(SOP+journal加triage字段):IO模型(stdin/argv/file)、PLT imports、signal注册、init_array、壳magic、stdout/stderr分流。证据:黑盒试CLI浪费一轮;log→stderr只看stdout误判零输出 → ✅ tools/triage.py;自测:信号11/16/17/18四处理器全中(与手分析一致)、纯stdin模型题正确报IO建议、UPX正确检出;修lea负偏移/imports列正则两bug
- [x] P6e playbook各族补「入口特征」列=特征→攻击族雷达:布隆+可插入→误报/差分;残缺PEM→DER扫描;双LCG按比特→gcd恢复;signal handler组装状态→patch挂死+dump;比较密文→密钥流推导(输出XOR已知明文);.eml→MIME遍历+多层解码链。查表代替回忆 → ✅ playbooks/radar.md(文件/行为/密码/web/玩法五节特征表+纪律)
- [x] P6f retro加knowledge_lineage字段(self-derived/name-hint/prototype-recognition/carried/searched)——防"秒杀其实是旧账"的能力高估 → ✅ journal.py --lineage(searched=yes未显式给自动记searched)+selftest;tsecbench win --lineage 透传
- [x] P6g 驱动脚本捕获规范:play模板默认合并stdout+stderr并打tag → ✅ tools/templates/procplay.py(双管道分收[out]/[err]、feed/drain、ProcLens绑定、SIGSTOP原子snap);自测:stderr分收+快照 PASS
- [x] P6h dbg修pump_until参数类型校验(callable误传死锁);Go目标ptrace被SIGURG切断→sys_events支持信号pass-through,或文档明确Go优先/proc被动观测 → ✅ pump_until bytes校验(人话报错)+修出并修复真死锁:pump_until命中token未resume,sys_events的waitpid(0)永等;sys_events加pass_signals=(23,)转交SIGURG续流;文档注Go优先obs;echo/rpgo路径验证+selftest 3/3
- [x] P6i 消歧/空解自检清单:空解→假设完备性重审(边界特例);多候选→最大一致性消歧;构造类攻击→先自造oracle端到端验证再上实题 → ✅ playbooks/README.md:空解自检清单8条(triage/IO定型/stderr/radar/三板斧/旧账/复杂度/最后才searched)+lineage纪律+radar·rev登记+工具联动

## P7 表达式注入+取证流(2026-11-03 复盘,EL注入题/取证外传题证据链)
- [x] P7a tools/pcap_extract.py——pcap/pcapng→HTTP 记录流:逐连接提取+(flow,seq)重传去重+IP总长裁剪+`--field`拼hex流+`--xor-key`解码+TSval单调性自动验序(乱序给锚点表)。证据:两个取证题各自手写解析器,g-39 元组二级排序 bug(同秒并列按 data 字符串重排)烧 2 轮才定位 → ✅ selftest(合成 pcapng:重传去重/字段序/XOR round-trip/经典 pcap 分支)+实战复验(对真实抓包一发出明文)
- [x] P7b tools/java_dep_decompile.sh——maven 坐标→jar→javap 一条龙(PATH 自动补 /usr/lib/jvm)。证据:EL 题先靠版本号/CVE 记忆推理多轮不定,反编译 SimpleELContext$1 五分钟定案(无静态解析/new 不通/方法分派活) → ✅ 实测复现 resolver 链完整输出
- [x] P7c playbooks/web.md 新 §2「表达式注入决策树」:探针矩阵(自指探针零区分度禁判死活/字面量回显=异常≠关闭/三态分类)、根对象阶梯(变量→字面量→.getClass()→.getClass().getClass()=Class)、**黑名单禁"拼写"不禁"调用"**(反射名运行时构造/任意 Class 对象=forName/bootstrap 可见即够)、框架题眼先反编译、异常依赖=意图标注;§6 纪律加防兔子洞(3 次失败强制回已拥有清单枚举方法表)+受限字符集必走生成器
- [x] P7d tools/templates/el_inject_gen.py——受限字符集 EL 生成器骨架:SEGMENTS 片段表自动布局+边界表、整数 [[]×n].size()、forName/getMethod 反射链引用实现、本地 WAF 断言、smoke/ls/read 三阶段、`--selftest` 离线全绿
- [x] P7e quirks.md 两节:pcap/取证流(元组排序显式 key/解密前先验序 TSval>IP-ID>源端口/(flow,seq)去重+IP总长裁剪)+Hibernate Validator 6.x EL 上下文客观行为(标识符只认两变量/静态与 new 解析失败/实例分派活/formatter 含 for 子串)
