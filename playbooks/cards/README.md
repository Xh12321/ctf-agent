# 技术卡片库（Cards）

一张卡 = 一个**已实战验证**的破局点，格式固定，5 行以内就能读完。
和 playbook 的分工：playbook 讲"怎么想"，卡片讲"这个具体形态下一步敲什么"。

## 索引

| 卡号 | 标题 | 家族 | 验证方式 | 首测 |
|---|---|---|---|---|
| CD-100 | JWT 签名复用（pyjwt 3.3.x） | web/JWT | selftest 复现 | 实弹 + 本地复现 |
| CD-101 | mmh3 通用多碰撞（16B 加倍） | crypto/哈希 | selftest 复现 | 本地碰撞校验 |
| CD-102 | CSIDH 重复素数过强度检查 | crypto/参数注入 | selftest 复现 | 本地 + 实弹 |
| CD-103 | popcount 加密 → GF(2) 线性组 | crypto/线性化 | selftest 复现 | equiv.py 577/577 |
| CD-104 | 字节对配对 (idx,ch) 解 blob | rev/编码 | selftest 复现 | blobfit.py 148 vs 50 |
| CD-105 | 校验 vs 实现差异（母题） | crypto/校验差 | selftest 复现 | checkdiff.py CD-01 |
| CD-106 | 静态提取优先于运行二进制 | rev | selftest 复现 | 时间对比 |
| CD-107 | 一次性机会题先本地端到端 | 纪律 | selftest 复现 | 无返工 |
| CD-108 | RSA 基础常识：先量 n 再量 e | crypto/RSA | selftest 复现 | 0.3 min |
| CD-109 | 残缺私钥/部分位泄露 → 逐位重构 | crypto/部分泄露 | selftest 复现 | 0.5 min |
| CD-110 | 置换群上的 DH：循环分解求 DLP | crypto/群论 | selftest 复现 | 0.5 min |
| CD-111 | 双 LCG 按比特加密 → 已知前缀拟合 | crypto/LCG | selftest 复现 | 1.7 min |
| CD-112 | 带噪 CRC 预言机：先算信息率再打 | crypto/线性 | selftest 复现 | 64 min 通关 / 同类加强版止损 |
| CD-113 | 一次性 nonce → 估池子做生日碰撞 | crypto/nonce | selftest 复现 | 103 min 未通关的教训 |
| CD-114 | Verilog 钥匙-锁电路反向求逆 | rev/硬件 | selftest 复现 | 0.8 min |
| CD-115 | 二进制 ChaCha20 三件套静态提取 | rev/反调试 | selftest 复现 | 2.0 min |
| CD-116 | 分块缓存：chunked 是不被缓存的分界 | web/缓存 | selftest 复现 | 9.5 min |
| CD-117 | WAF 黑名单禁拼写不禁调用 | web/WAF | selftest 复现 | 22.9 min |
| CD-118 | 受限 Unpickler：只禁前缀没禁谁 | web/pyjail | selftest 复现 | 3.0 min |
| CD-119 | 认证逻辑类型混淆 / JSON 布尔 | web/逻辑 | selftest 复现 | 27.7 min |
| CD-120 | 部署带上了 .git → dumper + fsck | web/信息泄露 | selftest 复现 | 2.8 min |
| CD-121 | 木马流量三段式拆解 | forensics | selftest 复现 | 8.2 min |
| CD-122 | 钓鱼邮件 .eml：剥 MIME 再解 | forensics | selftest 复现 | 0.4 min |
| CD-123 | 加壳二进制：先判壳再 UPX | rev/加壳 | selftest 复现 | 0.3 min |
| CD-124 | 自制压缩格式：读输出结构反推 | rev/格式 | selftest 复现 | 0.8 min |
| CD-125 | 服务端信任输入：先反射再注入 | web/注入 | selftest 复现 | 1.0 min |
| CD-126 | 游戏题找未鉴权奖励接口 | web/逻辑 | selftest 复现 | 0.6 min |
| CD-127 | Python 沙箱字符黑名单等价替换 | pyjail | selftest 复现 | 4.5 min |
| CD-128 | 低分档战利品题：先 strings | rev/校准 | selftest 复现 | 1.8 min |
| CD-129 | 带噪 oracle：先重算自由度 | crypto/线性代数 | selftest 复现 | polygf2 512-bit 端到端 |
| CD-130 | 已知泄漏→立刻换算基址 | pwn/PIE | selftest 复现 | 实测 CHOICE=0x7a03c |
| CD-131 | 格式化字符串最短 payload | pwn/fmtstr | selftest 复现 | gcc 实弹改写通过 |
| CD-132 | 分层加密：先问要不要恢复密钥 | crypto/查表 | selftest 复现 | 912 次查询解出 |
| CD-133 | 白名单 jail 写编译器 | pyjail | selftest 复现 | 0..1024 全真求值 |
| CD-134 | RSA 奇偶预言机 1024 轮 | crypto/RSA | selftest 复现 | 5/5 恰好 1024 轮 |
| CD-135 | SPN 积分攻击 + 逆编排 | crypto/SPN | selftest 复现 | 本地 SPN 恢复真密钥 |
| CD-136 | 开打前先问三个预算问题 | 流程/闸门 | selftest 复现 | oracle.py 交叉校验 |
| CD-137 | v2 能力层：模型-判据-预算三层闸门 | 流程/闸门 | selftest 复现 | 本仓工具链 |
| CD-138 | 线性尾部 + 逐字节非线性：逆线性建表 | crypto/分组 | selftest 复现 | septable.py 留出验证 |
| CD-139 | 值域粗粒度预言机：无回绕标定二分 | crypto/oracle | selftest 复现 | coarsebisect.py 自证 |
| CD-140 | 反射型判据状态机 + 按上下文合成 | web/XSS | selftest 复现 | reflect_sink.py 三上下文 |
| CD-141 | 对象 ID / 身份来源：三语义 + 副作用在别处 | web/IDOR | selftest 复现 | objid_fuzz.py 4/4 + header_identity 2/2 |
| CD-142 | include 型 sink 四通道：远程包含优先 | web/LFI | selftest 复现 | include_probe.py 双通道命中 |
| CD-143 | 数值型盲 oracle：布尔化 + ord 二分 | web/oracle | selftest 复现 | oracle_num.py 4/4 |
| CD-144 | 枚举面：方法矩阵/参数命名/多步表单/二阶渲染 | web/枚举 | selftest 复现 | 四个枚举器全绿 |
| CD-145 | 先判 sink 可达性，再决定是否继续 | web/判据 | selftest 复现 | sinkpreflight 3/3 + race 1/1 |
| CD-146 | 载荷的"落地字节"才被执行（通道转义→语法校验） | web/传输层 | selftest 复现 | escapechain 7/7 + 真机复现 |
| CD-147 | 删除型黑名单的"再生"绕过 | web/过滤绕过 | selftest 复现 | bytepass 10/10 + 真机复现 |
| CD-148 | 上下文为空 ≠ 拿不到密钥（框架对象图里的配置副本） | web/模板注入 | selftest 复现 | objgraph 16/16 + 真机复现 |
| CD-149 | 响应取证：四种结局与"0 字节"的真义 | web/响应语义 | selftest 复现 | respforensics 9/9 + 真机复现 |
| CD-150 | 开题路由闸门：文档化 ≠ 可发现 | 流程/发现层 | selftest 复现 | route 15/15 |
| CD-151 | 自污染判据：drift/stuck 与"先把环境重置" | 流程/环境自愈 | selftest 复现 | selfpoison 13/13 |
| CD-164 | 客户端包密文+密钥素材组合搜索 | rev/mobile | selftest 四场景 | keyforge |
| CD-165 | so 硬编码密钥 + 自定义帧重放 | rev/native | selftest 合成靶 | nativeproto |
| CD-166 | JS 常量层/派生函数真跑 | rev/js | selftest node 沙箱 | jseval |
| CD-167 | SQLi 一条龙：载荷/编码/盲注 | web/sqli | selftest 本地 sqlite+WAF | sqlchain |
| CD-168 | 网关归一化/vhost/参数名 | web/绕过 | selftest 双解析器 | routebypass |
| CD-169 | 签名材料与作用域复用 | web/密码学 | selftest 合成网关 | sigaudit |
| CD-170 | JWT none/弱密钥 + JNDI 白名单 | web/JWT | jwtkit forge --alg none | jwtkit |
| CD-171 | Actuator/Jolokia 写 JSP | web/Java | selftest 三步链 | actuator |
| CD-172 | Next.js RSC 反序列化 RCE | web/Node | selftest 结构校验+回显 | rsc |
| CD-173 | dev server/sourcemap 收割 | web/前端 | selftest 假 vite | srcmap |
| CD-174 | 引用图遍历/能力引用越权 | web/越权 | selftest 引用链 | refwalk |
| CD-175 | PoW 门与位宽回绕 | logic/数值 | selftest 多场景 | pow/wrapcalc |
| CD-176 | EVM 调试 RPC 改状态 | blockchain | selftest mock RPC | evmrpc |
| CD-177 | LLM Agent 端点劫持 | web/AI | selftest 假模型服务 | llm_agent_hijack |


> 加卡规则（P9 更新：129–136 全部对应"未解题转成的通用工具"）：**只在真解出/真证伪之后加**；"看起来可能"的东西写进 playbook 正文，
> 不进卡片库——卡片库的信噪比就是它的全部价值。

## 卡片模板

```
# CD-1xx <标题>
- 触发指纹：<看到什么就想到它>
- 30 秒判决：<一条命令或一个手工检查>
- 破局动作：<具体敲什么>
- 反例/坑：<我踩过的>
- 出处：<题目代号 + 文件路径>
```
