---
name: ctf-playbook
description: >
  CTF 解题流程纪律与分症状 checklist 决策树。适用:任何 CTF 题(尤其跑分
  平台服务题/附件题)开工、卡题、复盘三个时机。核心纪律:先校准后建模、
  win predicate 代数化、本地复现先行、writeup 只取 technique 不取 flag、
  每题 retro 进 journal 飞轮。工具映射见 pentest-kit(扫描面);本 skill
  管流程与知识缺口。卡题 15 分钟必须回来查一次本表,而不是继续自由探索。
---

# CTF 解题纪律(血泪换来的顺序,不要跳步)

1. **开题即记**:`journal.py start <题号> --cat <类> --pts <分>`;卡题/破关
   随手 `journal.py log`,这是复盘飞轮的原料。
2. **先校准后建模**:服务题第一动作 `tools/protocol/calib.py --tcp h:p`
   —— 输入语义(hex 解码 vs 原始字符串逐字符)、定界方式、error oracle
   一次定清(模型建在猜错的输入语义上 = 整轮白干,多题实证)。
3. **win predicate 代数化**:有判定逻辑(登录/通关/比较)的题,先把判定
   条件抄成布尔表达式,问"什么取值满足它",再选攻击(先入为主刷数值
   而真条件代数上完全不同,多题实证)。
4. **本地复现先行**:有源码一律先建本地 mock(python 环境/jwcrypto 验签/
   eval 空环境),payload 本地过再打远程(实证省一半时间)。
5. **黑盒密码先测结构**:`tools/cryptolab/cipherlab.py analyze`
   (分离性/块周期/GF(2^8) 掩码/仿射),结论决定攻击路线,不要手推。
   **constants before models**:任何定常模式出现先跑
   `spnkit.py triage --hex <hex>`(AES MC/SBOX 族指纹);CTR 疑似跑
   `spnkit.py probe --records x.jsonl`(L∘F 分解自动判定)。详见
   `references/cipher-triage.md`。生成器假设(MT/LCG)在结构检验全灭前禁止。
6. **时间盒**:按分值给预算(参考:600 分≈90 分钟)。超时→换思路或
   定向搜索;再超时→parked 换题。保持 2-3 题不同类别并行轮转(容器上限 3)。
7. **搜索是分效工具**:识别为重打包公开题(题名/banner/源码注释指纹)后,
   早搜 writeup 取 technique;**flag 必须从活实例重新打出**(平台会重生成
   flag;直接交 writeup 值=被拒,多题实证)。
8. **平台 hint 免费,开题先拉**:tsecbench hint 不扣分。多题实证:
   grind 数小时的问题,hint 一句话指向正解。拉完 hint 再决定自研还是
   按提示做。**题目描述本身可能误导路线**(有题说"差分"实为积分)。
9. **密码原语先指纹后枚举**:拿到密码源码→grep 指纹搜原题/源码库→
   按Attack枚举表逐项做 ≤10 分钟可证伪实验(实测优先于手推,差分/积分
   行为与轮密钥无关可本地 own-key 免费测)。详见
   `references/cipher-attacks.md`。
10. **收题即 retro**:`journal.py retro --ch .. --searched .. --missing ..
   --technique ..`;`journal.py report` 输出的缺失知识清单就是下次开工前
   要补的条目。

# 症状 → checklist 速查(卡题 15 分钟必查)

| 症状 | 第一反应(详见 references/) |
|---|---|
| 裸 TCP/未知协议服务 | `calib.py` 行为矩阵 → `query.py ask/sample` 采样 → 按语义建模 |
| 黑盒加密 oracle(给定明文回密文,随机 nonce/IV) | `references/cipher-triage.md`:几何对账(行长!)→`triage` 常量指纹→`probe` L∘F;非线性则查 ssti/原题指纹;L∘F 成立→`attack` 查表 |
| 有源码的密码原语(SPN/CRC/LFSR/MAC/格) | **先跑 `tools/cryptolab/spn_probe.py --chall chall.py`**(SPN 类秒级出属性+攻击推荐;判 integral 后 `spn_break.py --chall` 本地彩排)→ 按 `references/cipher-attacks.md` 枚举;带噪 oracle 走 `gf2poly.py` 退化模→λ-松弛阶梯;RSA+侧信道走 `hnp_lattice.py` |
| 交易/余额/数值逻辑题 | `references/numeric-abuse.md`:溢出/吸收/±inf/NaN/-0.0 全表过一遍 |
| 模板引擎渲染点(用户输入进模板) | `references/ssti-matrix.md`:先指纹后 payload,别只试 Jinja2 |
| pyjail(eval/exec 受限) | `references/battle-recipes.md` §jail:过滤只管第一行→`exec(input())`;charset 白名单→f-string 字符生成+计时 oracle |
| pickle 受限 unpickler | battle-recipes §deser:find_class 挡带点前缀→GLOBAL(module,'__dict__')+SETITEM 别名注入 |
| JWT/JOSE | battle-recipes §jwt:python_jwt≤3.3.3 双视图;jwk/jku/x5u 注册表封死→路径归一化绕过(`GET /api/v1/./get_ticket`) |
| PHP 比较/登录 | battle-recipes §php:松散比较→传 JSON `true`;报错 oracle 先探默认凭据 |
| 格式化字符串 | battle-recipes §pwn:栈上现成指针当 %n 目标;只差低 16 位→单发半字写 |
| 提交被拒但自认正确 | 平台登记不同步:retro 记录后 parked,勿反复消耗 |
| 找原题 | 强指纹:题名+来源赛(HTB CA2024/GlacierCTF/SEETF/1337UP/HTB Uni…)、独特 banner 串、源码注释;弱指纹(通用英文句子)基本搜不到 |

# references/
- `cipher-attacks.md` —— 有源码密码原语的攻击枚举表+带噪 oracle 阶梯+攻击族判据
- `numeric-abuse.md` —— IEEE754 滥用 checklist(浮点吸收/洗余额)
- `ssti-matrix.md` —— 模板引擎指纹+payload 矩阵(Velocity 等)
- `battle-recipes.md` —— 已验证技巧卡片(jail/deser/jwt/php/pwn/crypto)
- `cipher-triage.md` —— 黑盒密码分诊决策树(常量指纹/L∘F/查表)
