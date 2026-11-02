# 黑盒密码 oracle 分诊决策树(crypto black-box triage)

> 实战教训:定常掩码其实是 GF(2^8) 数乘 × AES MixColumns 列,**第一天
> 就该认出**;E=L∘F 分解 1 条多块查询即可证明,却盲推了数小时代数模型
> (MT19937 流/仿射/S 盒复合/函数学习全灭)。本卡 = 以后 30 分钟内走完的顺序。

## 0. 协议几何(必须最先钉死,5 分钟)
- `calib.py --tcp h:p`:输入语义(**行=原始字节 vs hex 解码**)、定界、error oracle。
  ⚠️ 长度关系永远用**行字符数**对账:"ct=2×pt" 假象常 = 拿 hex 解码长度对账,
  真相 ct=1×行长。"响应加倍/X 部分"这类叙事先怀疑自己对账基准错了。
- ct=len? ct=2×len(两半分别当候选 KS)?块长 B(16?);nonce/IV 长度;
  banner 是否直接送 flag_nonce+flag_ct(送了 ⇒ 目标=恢复 flag 的 keystream)。
- CTR 疑似判别:同 pt 重发 ct 必变(nonce 变);KS=ct⊕pt 与 pt 内容无关。

## 1. 常量指纹 —— "constants before models"(最高优先级纪律)
任何 4/16 字节**定常模式**出现(掩码/差分模式/魔术数/置换表):
```bash
python3 tools/cryptolab/spnkit.py triage --hex <hex>
```
- GF(2^8) 数乘共轭意义下匹配 AES MC 行/列、MC⁻¹、MC^k、SBOX、Rcon、ChaCha sigma。
- 命中 MC 族 ⇒ 自定义 AES 变体,直接跳 §3;同时拿指纹 web_search 原题
  ("mixcolumns shiftrows CTF"、协议 banner 串)。
- 教训:自建模型(仿射/移位/幂映射)之前,先问"这些常数是不是别人的"。

## 2. 生成器假设的门槛(防代数模型黑洞)
- 结构检验全灭之前,**禁止**猜 PRNG(MT19937/LCG)——分组密码输出当流猜必死。
- 真要测 MT:先金丝雀(untemper/twist 自检),比较对象必须**同层**
  (tempered 预测 vs tempered 原词;拿 tempered 比 untempered 会白烧一轮)。
- B(n) 黑盒函数学习:输入不可控(nonce 服务端选)⇒ 学不了受控差分 ⇒ 先识别算法类。

## 3. L∘F 分解检验(1 条多块查询即出结论)
假设:E = 仿射层 ∘ 16 个独立逐字节置换(弱密钥编排 SPN 的通病)。
- 决定性测试:同查询多块共享 nonce 字节 ⇒ **逆线性后共享位必须相等**。
- 全自动:
```bash
python3 tools/cryptolab/spnkit.py probe --records <采样.jsonl>
```
  自动判:输入语义/ct 分半/块长/CTR 布局(nonce‖ctr_be32 vs 反序)/
  线性层族与轮数(0..12 扫描)/碰撞一致性证明(矛盾数必须为 0)。
- 数学备忘:(MC∘SR)^8 是对角映射 ⇒ 一致 r 可能 {r, r±8} 多解,
  任一全一致 r 建表皆可(forward∘inverse 恒等)。

## 4. L∘F 成立 ⇒ 查表攻击(无需恢复密钥)
```bash
python3 tools/cryptolab/spnkit.py attack --host H --port P --rounds R
```
- T_i[输入字节 i] = 逆线性输出字节 i;flag 块输入 = flag_nonce‖ctr。
- 预算:缺 k 个 nonce 字节 ⇒ 期望 ~256·H(k) 查询(实测 k=12 ⇒ 预算 ~794,实跑 400)。
- 反面教训:不要试图恢复密钥/密钥编排 —— 查表直接绕过。

## 5. 纪律(防黑洞)
- 同族假设死 2 个 ⇒ **换数据不换模型**(采新查询类型:非均匀 pt/变长 pt/多块)。
- 定常模式出现 ⇒ 立刻 triage + 指纹搜索,再谈自研模型。
- 卡 45 分钟 ⇒ 向用户/队友要**结构提示**(要方向不要 flag),附精确阻塞点描述。
- 每次结构怪象("恒定差分模式""跨查询置换")先问:这是不是某个标准组件的投影。
