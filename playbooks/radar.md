# Radar —— 特征→攻击族索引(开题 60 秒定位)

> 来源:实战复盘。卡死最贵的题都是"攻击族其实早就在 playbook 里,但
> 没有从**观察到的特征**到它的检索路径"。本文件就是那条路径:先看
> 特征指纹,再查攻击族,最后才谈自创。

## 用法
任何题开题:跑观察(triage.py / 手工 file+strings+首交互)→ 在 §1-§5
找匹配特征 → 跳对应 playbook/工具 → 仍无匹配才进自创流程。

## 1. 文件/载体特征
| 特征 | 攻击族 | 工具/入口 |
|---|---|---|
| UPX magic / 可疑节名 | 官方 upx -d(GitHub 拉官方版,勿手搓脱壳) | `triage.py` 自动报 |
| Go buildinf / go1.x 字串 | pclntab 符号恢复 → 像有符号题一样做 | `gore.py main` |
| Rust 线索(rustc/panic 字串) | 符号在 .rust_abi;先 IO 模型后逻辑 | objdump -R 分类 |
| .eml / MIME multipart | 递归遍历 part + 多层解码链(base64/QP/quoted) | 手写 walker |
| SSH 私钥+杂项文件 | key 注释/参数本身藏数据;crontab/base64 链 | openssl 解析 |
| Verilog/.v 源码 | 逆推组合逻辑运算链(无时序陷阱时纯代数) | 读源码代数化 |
| 自定义压缩器 | 逐桶计数 + 位置表重建(不是通用解压) | zlib/gzip 排除法 |
| ECS/游戏引擎字串(flecs 等) | 运行态内存扫描实体表(SIGSTOP+mem) | `obs.py scan` |

## 2. 行为/交互特征
| 特征 | 攻击族 | 工具/入口 |
|---|---|---|
| imports 只有 read/write 类(无文件/网络) | 纯 stdin→stdout 模型:别黑盒试 CLI 参数,直接 objdump main 定 IO 协议 | `triage.py` 报 IO 模型 |
| 多个 signal() 注册点 | 信号驱动状态组装(反调试变体):patch exit→jmp $ 挂死,再 dump 组装出的状态 | `triage.py` 信号表 → `patch.py --hang` |
| getrandom + 读入后比较循环 | 密钥流推导:**程序输出 XOR 已知输入** = 真实密钥流(绕过自算时序) | `obs.py` dump |
| 输出只在 stderr(Go log) | 双管道分收,只看 stdout 会误诊"零输出/卡死" | `templates/procplay.py` |
| 逐命令交互推进状态 | 喂一条→收干净→stop 快照→cont 的三拍节奏;可自玩通关让程序自解密 | `procplay.py snap()` |
| 运行中 counter/状态会推进 | dump 时序不可靠:优先"输出 XOR 输入"推密钥流,counter 从输出反推 | `obs.py` |
| exit 前才有可读状态 | exit 调用点 patch 成死循环,进程永驻随便读 | `patch.py hang()` |

## 3. 密码结构特征(详见 crypto.md / lattice.md)
| 特征 | 攻击族 |
|---|---|
| RSA + 每次签名/解密泄露部分比特 | HNP→LLL(lattice.md) |
| RSA + 半数字泄露(高位/低位已知) | LSD 分支限界 / Coppersmith |
| 残缺私钥文件 | DER 尾扫+p·q 重建+裸 RSA 重构 |
| CBC-MAC 变体 | 截断/长度扩展;同密钥重排 |
| SPN 自定义轮函数 | 积分(Λ-set)/截断差分;own-key 本地预扫 |
| CRC/线性反馈 | GF(2)[x]:退化多项式/不可约因子/CRT 幂等元 |
| CSIDH/同源类 | 参数注入(阶乘/光滑数凑阶) |
| CRT 门限/份额 | noisy CRT(误差容限内重构) |
| 浮点比较/精度陷阱 | 吸收链(大数吃小数覆盖精度) |
| popcount/位计数约束 | MILP(scipy.milp)先加 ASCII 结构约束 |
| 双 LCG/多流伪随机 | 按比特 gcd / 输出交集筛 |
| 布隆过滤器误判利用 | 无进位差分代数(T(z^k)=T(z)^m 型幂关系) |
| 自定义"加密"实为 XOR 流 | 密钥流重生成(seed 重得)或输出 XOR 已知输入 |

## 4. Web/pyjail 特征(详见 web.md / pyjail.md)
| 特征 | 攻击族 |
|---|---|
| 模板引擎指纹(Velocity/Jinja/…) | SSTI 能力阶梯:读文件→OS 命令 |
| JWT + python_jwt ≤3.3.3 | 算法混淆/未验签族 |
| 报错信息回显 | oracle 差分(合法/非法输入的报错差) |
| Python eval/restricted env | pyjail 探测 SOP(先能力后逃逸) |

## 5. 玩法/流程特征
| 特征 | 攻击族 |
|---|---|
| 游戏可通关且状态加密存档 | 自玩通关,让程序自己解密(flag 常在通关态) |
| 题名是生造词 | **name-hint 线索要显式记账**(journal --lineage),拆词=方向 |
| "差分/differential"字样 | 差分攻击族(输入对→输出差) |
| 输入与密文等长读入 | 密钥流推导(§2) |

## 6. 自动指纹（v2：先跑工具，再查本表）

```bash
tools/fingerprint.py <题目目录>     # 21 条规则，按权重排序，附"下一步命令"
tools/fingerprint.py --explain <规则>
```

命中 0 条时退出码为 1，可直接接 `|| tools/kbfind.py --any <关键词>` 兜底。
本表只用于工具没覆盖到的新特征。


## 7. 客户端/协议/新栈特征（v3）

| 特征 | 攻击族 | 工具/入口 |
|---|---|---|
| APK 里 `res/raw`/`assets` 有 16~512B 高熵文件 | 客户端密钥素材组合（证书 DER 摘要⊕Base64 常量） | `keyforge.py apk` |
| DEX 里 `fill-array-data` 字节数组 + 邻近 `const-string` | 硬编码密文 + 循环 XOR 密钥 | `keyforge.py`（自动解析 fill-array） |
| `lib*.so` 命中 `expand 32-byte k` + 二进制帧 | 硬编码 ChaCha20/HMAC 重放 | `nativeproto.py scan/replay` |
| Electron `app.asar` / main.js 里密钥"运行时拼" | JS 常量/派生函数求值 | `jseval.py sweep/func` |
| 登录前返回 `difficulty`/`0000` 挑战 | PoW 求解（难度语义先行） | `pow.py solve` |
| 数量/金额接近 `2^31`/`2^32` 行为异常 | int64 校验 vs int32 结算回绕 | `wrapcalc.py plan` |
| 端点回 `_links`/`actuator`/`jolokia` | Tomcat MBean 写文件 → JSP | `actuator.py exploit` |
| `_next/static` + `Next-Action` 请求 | RSC Flight 反序列化 | `rsc.py discover/exec` |
| `/@vite/client`、`sourcesContent`、`/src/*.tsx` | dev server 源码收割 + 未注册路由 | `srcmap.py vite/routes` |
| JSON 带 `parent_ref`/`expand=members` | 引用图遍历 / 能力引用越权 | `refwalk.py` |
| `sign`/`authorization` 可复用、公开证书 | 材料当 key + 作用域仅 Host | `sigaudit.py mac/scope` |
| JWT + `ldap(s)://` + 允许列表 | alg=none / ldaps / 十进制 IP | `jwtkit --alg none` + `routebypass url` |
| 应用允许填 `base_url`/模型地址 | 伪造模型响应驱动 MCP 工具 | `templates/llm_agent_hijack.py` |
| 8545/8301 JSON-RPC 无鉴权 | 调试 RPC 直接改状态 | `evmrpc.py auto` |
| `path=`/`file=` 读资源接口 | 根目录边界用错 → 任意文件读 | `fileparam.py probe` |
| 搜索参数 + WAF（字面/UTF-8） | SQLi 编码通道 + 盲注 | `sqlchain.py waf/extract` |

## 纪律
- radar 命中 ≠ 跳过验证:每族入场仍要写**可证伪预期**;
- 命中旧战役原型时 retro 记 `--lineage carried`,吃旧账要自知;
- 本表新增条目只能来自 retro 回填,不接受"听说"。
