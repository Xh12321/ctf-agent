# Playbooks —— 攻击家族清单库(方法论,零题目数据)

## 定位
把"想到攻击"变成"查表攻击"。每类题开打前先过对应 playbook 清单,
而不是从记忆里现拼。**搜原题 writeup 是最后手段,且必须在自试 ≥N 个
攻击族之后,retro 里标记 searched=yes。**

## 使用规则(硬纪律)
1. 开题先分类(cat),读 `playbooks/<cat>.md`,按清单逐项过;
2. 每项尝试前写下**可证伪的预期**(如"若是 X 漏洞,Y 探测应返回 Z"),
   验证不符立即换向,不恋战;
3. **连续 2 个假设被否 → 强制回到原始证据 dump**(寄存器/内存/网络流),
   重新归因,禁止第三个纯理论假设;
4. 实弹前必须本地 oracle + 本地端到端全绿(见 IMPROVE.md 三段式);
5. 解完(或卡死)后 retro,journal 的 missing/technique **必须回填**到
   对应 playbook(新增条目或修正顺序)——这是复利来源。

## 卡住时的强制三问(crypto/代数类尤其有效)
- 能不能**线性化/松弛**?(λ-松弛、换 GF(2)、特征化)
- 能不能**转格**?(HNP/CVP/SVP/隐式关系)
- **不变量重述**一遍?(win predicate、方程组、理想成员)

## 文件
- `pwn.md`     二进制利用:崩溃分类→RE 流程→staging→ROP 构建→调试
- `crypto.md`  密码:先代数化后数值化;结构→攻击族决策树
- `pyjail.md`  Python 沙箱:能力探测先行,逃逸原语枚举
- `web.md`     模板注入/认证绕过/协议滥用 payload 家族
- `lattice.md` 格攻击模板(HNP/CVP)+ fpylll 调用式

## 与工具的联动
- pwn: `tools/dbg.py`(syscall 追踪/崩溃分类/单步)+ `tools/rop.py`
  (gadget 扫描/链 DSL)+ `tools/rop.py got`(GOT 解析);
- crypto: `tools/cryptolab/*`(spn_probe/hnp_lattice/csidh 等);
- pyjail: `tools/jailbreak`、`tools/picklejail` 类工具配合探测 SOP。
