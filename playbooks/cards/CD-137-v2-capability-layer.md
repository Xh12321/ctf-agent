# CD-137 v2 能力层：按"结构谓词"选引擎（无题名，纯触发条件）

- **总原则**：先判断"手里有什么"（源码 / 二进制 / 可反复问的服务 / 单向输出），再选引擎；
  **任何结论必须带定量证据**（命中率 / 残差 / 熵上界 / 对拍一致数），否则按"未验证"处理。

| 触发条件（运行时观察） | 引擎 | 第一个动作 | 通过判据 |
|---|---|---|---|
| 有源码且能本地跑 | `spec.py` | `extract(src)` → `align(spec, 本地加密, master=自选密钥)` | 逐字节重加密一致 |
| 只有二进制 + 输入接口 | `binmodel.py` | `Harness(argv)` + `score=` 评分 → `solve(len)` | 对拍 N 组一致 + 得分达到满分 |
| 二进制里要找判定条件 | `disasm.py` | `summarize(bin, --func X)` | 四类事件表覆盖关键函数，且 ≤20 行 |
| 可反复加密/解密的黑盒 | `mine.py` | `plan()` 先算代价（rc=3 = 换题） | 重加密对拍通过 |
| 黑盒变换、目标输入被过滤 | `decomp.py` | `probe_additive()` | 加法性对拍通过 → 装配求值 |
| 客户端可控安全参数 | `entropy.py` | `audit([尺寸...])` | 熵上界 ≤ 预算，才允许暴破 |
| 观测里带噪/量化泄漏 | `relations.py` | `analyze()` 给 needed_samples 与后端 | 残差 ≤ 界 且 解唯一复验 |
| 状态机/游戏、符号语义未知 | `search.py` | 编码反推（试符号看位移） | 到达目标状态 |
| 载荷要塞进受限通道 | `dataaudit.py` | `audit_cstring` / `satisfy(gen, 约束)` | 约束逐条通过、串已 NUL 终止 |
| 群上 DH / 已知 g, g^a 求 a | `dlp.py` | 先算 g 的阶并分解，光滑则 PH | 解出的 x 回代 g^x 相等 |
| 拿到附件/流量/脚本，要先"把 flag 从一堆编码里捞出来" | `flagscan.py` | 多层解码扫描 + 候选排名 | Top-1 过 gate 且语义可读 |
| 只有 REPL、看不到过滤规则 | `jailmodel.py` | 字符/词表电池 + 内置探针 | 反推出禁用集与模式，且载荷真跑出目标 |
| 任何"我要提交了" | `gate.py` | 注册验证器 + 形态校验 | 验证器全过才出口；连续 2 败熔断 |
| 任何"我觉得没戏" | `thrash.py` | `close(family, reason, evidence=...)` | 无定量证据一律驳回；同族 2 败 BLOCK |
| 等待型任务（采样/爆破/长跑） | `scheduler.py` | `add(name, kind, fn, budget)` | 墙钟 << 串行合计，检查点可续跑 |

- **反例/坑**：
  ① 用"扩散满/非仿射/没周期"这类**定性**结论否证一族 → 账本直接驳回，必须先跑判别实验；
  ② 只测"平衡性"不测"判别力" → 结构铺满值空间时任何猜测都命中，必须量命中集大小；
  ③ 有源码却直接上网打 → 配额与可复现性双输，先建模再采样；
  ④ 采样完不落盘 → 中断即重来，`scheduler` + `query.py --out` 双保险。
- **验收命令**：`bash tools/selftest_all.sh`（全部登记工具）→ `python3 tools/accept_v2.py`（引擎 + 随机化泛化扫描）
  → `python3 tools/regress.py --manifest tools/regress_manifest.json --baseline <base>`（通过率 + 变慢检出）。
