# 密码原语攻击路线(已知算法结构时)——枚举先于深钻

适用:拿到源码/已识别出密码原语(SPN、CRC、MAC、流密码、格/群协议)。

## 0. 铁律(违反代价已实证)

1. **题目描述会误导**:描述写"差分",正解可能是积分。任何路线深钻前,
   先按本表把标准攻击**全部枚举一遍**(每个 ≤10 分钟做可证伪的快速
   实验,不是脑内推演)。
2. **实测先于手推**:差分/积分/线性行为**与轮密钥无关**——本地用
   自己的随机密钥 + 题目自己的 encrypt 复现,即可免费测真值。
   手推 bit 序/扩散路径错误率高(P 盒 MSB/LSB 混淆、小整数溢出)。
3. **平台 hint 免费,开题先拉**:grind 数小时的问题,hint 一句话指向
   正解;拉完再决定自研还是照做。
4. **拿到源码先 grep 指纹**:错误消息/玩笑文本/独特构造(gen_sbox
   自复合、魔数常量)→ 立刻搜原题与源码库(开源 CTF 密码题大量复用
   公开模板库,库自带攻击示例)。writeup 只取 technique,flag 必须
   打活实例(平台重生成)。

## 1. SPN/分组密码 → 攻击枚举顺序(按"实验成本"升序)

| 攻击 | 10 分钟可证伪实验 | 正解特征 |
|---|---|---|
| **积分/Square** | `spn_probe.py --chall` 直接给逐块 Λ-set 命中表 | 有界扩散 P 盒:轮入块收集不齐 Λ-set 自由变量 ⇒ 必平衡(正确密钥命中 ≫ 噪声);末轮 ct=sbox(x)⊕k 时逐块猜密钥片统计 XOR 和=0 |
| 截断差分 | 同命令给块集中度 q_i | q_i ≫ 1/2^bs 即可用;歧义块换 Δin/换基补 |
| 线性 | LAT max;多轮 hull 估算 | ε²·N>20 才够 |
| 单轨迹差分 | beam/MITM 搜轨迹(求解器常要 1000s+,慎) | p·pairs>噪声地板 |
| 密钥编排 | probe 自动识别 S∘rotl 族并给出逆 | 恢复任一轮密钥即得主密钥 |
| slide/MITM/代数 | 结构对称性;SAT(python-sat)小状态≤6 轮有时直接爆 | |

实操闭环:probe 判 integral ⇒ **`spn_break.py --chall` 本地彩排**
(自选随机密钥全链路验证:Λ-set 采集→逐块 argmax→歧义回搜→逆编排)
⇒ 实弹把"采集密文"换成真服务器交互(netclient 适配菜单),统计
部分库函数原样重放。**随机基 Λ-set**:对收齐自由变量的块每次换基
独立重采样,分离度随基数线性增长(实弹按 quota 调结构数)。

## 2. 带噪 oracle(返回 k 个候选含 1 真)→ 结构化阶梯

按顺序尝试,前一级失败才升级:

1. **退化参数**(可自选模/多项式/输入时):构造真值必有、junk 均匀
   随机的结构特征。经典:g = x^(16−t)·h(h 不可约)⇒ 真 CRC 低
   16−t 位恒 0,滤掉 junk;歧义(≥2 过滤)即跳过,冗余模量足够。
   工具:`gf2poly.py`(`sieve_irreducibles` / `degenerate_g` /
   `structural_filter`)。同类思路:小象/低汉明权重/固定子空间
   成员资格。
2. **λ-松弛线性化**(选择歧义 + 冗余查询足够):候选差分 c_j⊕c_0
   每查询 k−1 列,选择指示符**松弛为 GF(2) 自由变量**;秘密的结构
   约束(deg<size、高位零)提供方程。**计数公式:模量信息 − 秘密
   尺寸 > (k−1)·n 即可高斯消元唯一解**;解在仿射空间上不变
   (核向量不改变 D-组合),秩亏无害。
   工具:`gf2poly.noisy_crt_recover`。
3. 多数投票/Wagner k-tree/MITM:知道失败模式——**过度约束系统
   (组合数≪约束空间)Wagner 不可行**;GS/KV 列表解码受 1−√R 容量
   限制,k 大时必失败,勿再走。
4. 启发:**≥3 条路线被计数论证否决 ⇒ 停止找更聪明的搜索,找线性化/
   松弛**(把离散选择变成代数变量)。

## 3. 其他已沉淀攻击族(判据 → 工具/手法)

- **截断 CBC-MAC(按对齐截半)**:tag 位数 < 块宽,且截高半/低半
  依赖 len%16 对齐 ⇒ 两条消息(同尾块的 aligned/unaligned 版本)
  分别泄漏中间块状态的两半 → 拼出完整状态 → CBC-MAC 标准长度扩展
  伪造(查询预算常 ≤3)。判据:看 mac() 源码的截断分支。
- **RSA + 小未知数 + 区间/侧信道上界**(解密 oracle 的 MSB/移位/
  清移位泄漏、计时):关系 r·m mod n < 2^bits 列表 →
  `hnp_lattice.solve_hnp`(加权 HNP 格 + LLL + drop-retry;
  假关系=声称过紧,从最紧开始丢弃)。
- **CSIDH/同源 + 密钥空间缩水**(去重/裁剪/范围限制,如安全级按
  多重集计数而群作用按集合去重):`csidh.py` 纯 python Vélu 构造
  群作用 + 小空间枚举匹配公钥 j-invariant,不依赖 Sage。
- **MT19937**:`mt.py` untemper/twist/predict;比较对象必须同层
  (tempered vs tempered,勿拿 tempered 比 untempered)。

## 4. 环境与工具(tools/cryptolab/,全部过 selftest,selftest 全合成
   不依赖任何题目数据)

- `spn_probe.py --chall <chall.py>` ← SPN 开题第一命令:属性全量
  报告 + 攻击路线推荐。
- `spn_break.py --chall <chall.py>` ← integral 判定后的彩排执行器
  (库函数可直接接实弹采集)。
- `gf2poly.py`:GF(2)[x] 全套 + 带噪 CRT 两板斧(退化模/λ-松弛)。
- `hnp_lattice.py` / `csidh.py` / `mt.py`:见 §3。
- `netclient.py`:带缓冲行协议客户端,until() 绝不丢 rest,drain()
  收尾拿 flag。
- `cipherlab.py`(黑盒结构分析:分离性/块周期/掩码/仿射)、
  `spnkit.py`(AES 族常量指纹 + L∘F 查表攻击)、`challload.py`
  (chall.py 通用加载器 + 合成挑战生成)。
- wheels 常备(bootstrap 自动装,~45M):gmpy2、python-flint、python-sat、
  sympy、numpy、pycryptodome。galois/fpylll/z3-solver 网络可用时 PyPI
  装(GF 线代 flint 已覆盖)。
- SAT 兜底:小状态(≤6 轮)密码可直接 python-sat 建模爆破,差分/
  积分全灭时先试 SAT 再想花活。
