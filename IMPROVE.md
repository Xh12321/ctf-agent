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
- [ ] P4 pyjail 能力探测器工具化(probe 脚本模板,先有 SOP 后有工具)
- [ ] P4 SSTI payload 家族逐引擎回填(web.md 表格空缺列)
- [ ] P4 格攻击维表:遇到新结构回填 lattice.md 识别特征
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
