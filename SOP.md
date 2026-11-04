# SOP —— 开题到收官的可执行流程（v2，战役量化驱动）

> 上一版 SOP 是"纪律条文"，靠人记。这一版把每一步都绑到一条**可执行命令**上，
> 因为 该轮数据说明：**我知道该停，但没停**。
> 证据：一轮战役 33/40 通关、16,400 分，但未解出的 7 题吞掉 266 min（占靶场总时长 46%）。

## 0. 先看数据，再谈能力

```bash
tools/metrics.py <events.csv>
```

输出四件套：分数区间→耗时、未通关损失、最慢题、诊断。
**战役基线**（对照用）：

| 指标 | 数值 | 含义 |
|---|---|---|
| 通关/尝试 | 33/40 | 79% |
| 总分 | 16,400 | — |
| 已解靶场时长 | 315 min | 平均 9.6 min/题 |
| **未解靶场时长** | **266 min（46%）** | **最大单项损失** |
| 100-300 分档 | 10 题 / 0.5 min 人均 | 旧账秒杀，不代表能力 |
| 600-800 分档 | 8 题 / 21.3 min 人均 | 真攻坚区 |
| 900-1000 分档 | 3 题 / 23.1 min 人均 | 真攻坚区 |

**结论**：想再涨 2,000 分，边际收益最高的是「把 46% 的浪费拿回来」，
不是「把 21 min 的攻坚压到 15 min」。

## 1. 开题（第 0 分钟，不写一行 exploit）

```bash
tools/budget.py open <code> --score <N>          # 建档，按分数定预算
tools/fingerprint.py <题目源码/附件目录>          # 指纹 → 攻击家族雷达
tools/checkdiff.py <源码目录>                     # 校验/实现差异清单
tools/triage.py <bin>（二进制题）                 # IO 模型/信号/壳/imports
```

### 1a. 有源码/有协议：先建模，再谈攻击（v2）

```bash
tools/fingerprint.py <源码/附件目录>            # 家族雷达（照旧）
# 密码族：先把规范变成可执行模型 + 约定对齐，再离线挖判别器
python3 tools/mine.py plan --rounds 5 --word-bits 6 --n-words 16   # rc=3 立刻换题
# 黑盒变换族：先做逐单元可分离性检验，别先统计周期性
python3 tools/decomp.py --selftest && python3 -c "..."            # 见 tools/README.md
# 搜索/游戏族：编码未知也能解
python3 tools/search.py --selftest
```

### 1c. 每 30 分钟看一次预算表

```bash
python3 tools/board.py --selftest        # 首次校验
# 运行期：board.open(code, score, family) / tick(minutes, stall=True) / plan()
```
`plan()` 已按 `分值 / (已投分钟 + 1 + 8×无进展)` 排序，`switch`/`stop` 由 stall 上限与同族熔断自动给出。

**三条 v2 硬规则**：
1. 每个实验先在账本登记（`thrash.py log`），**定性结论不算证据**，以不可行结案必须附定量数据。
2. 同族连续 2 次失败 → `thrash.py` 报 BLOCK，立即换族/换题，不许"再试一次"。
3. 任何 flag 只能经 `gate.py verify` 出口；验证器不过就不许提交（连续 2 次失败熔断）。

**硬规则**：`fingerprint` 输出里权重 ≥ 20 的项，必须在 journal 里逐条写
"采纳/排除 + 一句理由"。不写不许进第 2 步——这是防止"看到线索却不采信"。

### 1b. 凡是"可以反复问服务"的题：先算预算再开打

```bash
tools/oracle.py plan --kind rsa_parity --nbits 1024                    # RSA 奇偶 oracle
tools/oracle.py plan --kind rsa_cmp    --nbits 1024 --pt-bits 128      # 比较位变体
tools/oracle.py plan --kind crt_noise  --groups 133 --deg 16 --secret-bits 512
tools/oracle.py plan --kind integral   --blocks 32 --box-bits 6
```

结论只有三档：`enough` 开打 / `tight` 先优化 / **`hopeless` 立刻换建模（退出码 3）**。
**先算三问**：①每次问拿多少 bit ②总共需要多少 bit（含前导零这类隐形成本）
③配额按什么计（请求？block？）。
> 「预算不够」的第一嫌疑是**建模错**，不是题不可做：换一次建模再判 hopeless。

### 1c. 信号 → 工具路由（命中即用，别手搓）

| 看到的信号 | 第一条命令 |
|---|---|
| 服务回显"奇偶 / 两坐标之和 mod 2" | `tools/rsaoracle.py --selftest` → 接入 `recover()` |
| 带噪候选值（每次 k 个仅 1 真）+ 可选多项式/模数 | `tools/polygf2.py demo --bits 512` |
| 随机 S 盒 + 位置换 P 的 SPN、可任意加密 | `tools/integral.py --selftest`（先 `probe()` 判适用域） |
| 大段查表/置换代码、密文只有一两组 | `tools/ciphertable.py --selftest` |
| `printf(buf)` 且可控制 buf | `tools/fmtstr.py plan --target .. --value ..` |
| f-string / eval 白名单 jail | `tools/fstringgen.py gen --target .. --whitelist ..` |
| 启动打印 `leaked: 0x...` 的 PIE | `tools/binleak.py base --leak .. --offset ..` |

### 1d. 新环境第一件事

```bash
bash <REPO>/tools/selftest_all.sh      # 18 个工具自检，一张表看清环境是否合格
```
环境缺件（binutils/gcc/pycryptodome）时工具应"自检通过 + 明确 SKIP 或安装提示"，
不应崩栈；若崩栈按报错修，别带着残缺环境开题。

**开题 60 秒决策表**（来自实在的题，别凭感觉）：

| 你看到 | 直接去 |
|---|---|
| 依赖 `python_jwt==3.3.x` | CVE-2022-39227，签名复用重打包 |
| `buildConstraintViolationWithTemplate` | EL 注入 + 反射绕黑名单 |
| `mmh3` + 布隆 | Aumasson–Bernstein 通用多碰撞（16B 加倍成 32B） |
| 前置缓存丢弃 `Transfer-Encoding` | 缓存投毒（cache-key ≠ 后端解析） |
| CSIDH + `set(primes)` | 参数注入：重复小素数过强度检查 |
| `happiness`/`popcount` 型加密 | 先跑 `equiv.py`，命中即转线性组 |
| 二进制不输出（`strace` 无 write） | 立刻 `DEAD_DYNAMIC`，转静态 |
| 自定义 Unpickler | 审计未被 `die()` 的 opcode，做 trampoline |

## 2. 攻坚（每 3 次失败强制过一次闸门）

```bash
tools/budget.py tick <code> --stall            # 无进展记一次
tools/budget.py tick <code> --note "证据…"     # 有证据会**回退** stall
tools/budget.py status                         # 看是否该止损（退出码 3 = 触发）
```

**为什么用"无进展计数"而不是"计时"**：
计时会惩罚"稳步前进但慢"的题（花了 64 min 但一路有证据，值）；
而 某题那种 72 min 全在同一个假设上空转，才该被拦。

预算表（`STALL_LIMIT`）：300 分→6 次，500→9 次，800→12 次，1000→16 次。

### 2.1 买不买 hint（P5 闸门，别靠感觉）

**硬门槛**：已否掉 3 个假设 **或** 20+ 轮无进展。没到门槛不问（问也是浪费一次机会）。
到门槛后用同一把尺子算两个期望值（单位都是分，`open_rate` 是开新题的机会成本）：

```bash
tools/budget.py hint --score 700 --stall-rounds 22 --rejected 3 \
                     --p-solve 0.25 --cycle-min 8 --hint-penalty 0.2 --open-rate 25
# rc=4 → 该买；rc=0 → 继续自己解 / 换题
```

| 量 | 含义 |
|---|---|
| `EV_cont = p_solve·score − (1/p_solve)·cycle_min·open_rate` | 继续硬解：期望轮数 × 单轮成本换算成机会成本 |
| `EV_hint = p_after·score·(1−hint_penalty) − 0.5·cycle_min·open_rate` | 买 hint：把握涨（默认 +0.45，封顶 0.95）但按比例扣分 |
| 决策 | 过门槛 **且** Δ = EV_hint − EV_cont > 0 才买 |

买完**必须**写一句「提示改变了哪个假设」，否则等于没买（下次还会卡同一处）。


触发闸门后**只允许三选一**（工具会打印）：
1. 证据不足 → 先补 triage 卡片，再过"线性化 / 转格 / 不变量重述"三问；
2. 换题（保留容器，开新题，别串行空烧）；
3. 降级：写下可证伪预测，产出可复用片段，收工。

## 3. 结构化假设（对付"不明字节串/不明小函数"）

```bash
tools/blobfit.py --hex <密文hex>        # 结构假设排行榜（配对/去交织/位平面/XOR）
tools/equiv.py --expr "<可疑小函数>"     # 等价性检验（能否线性化）
tools/checkdiff.py --checklist          # 无源码时人工过清单
```

**某题教训**：我先穷举单字节 XOR 才想到配对。
`blobfit` 现在会**先**跑配对/去交织，并对"下标是否构成完整置换"加权 30 分—— 某题的密文在该工具下配对假设得 148 分、次名 50 分，一秒定案。

**某题教训**：`happiness = popcount` 这一步我靠想了很久。
`equiv.py` 对真实函数 577/577 命中共给出"转 GF(2) 线性组"的结论。

## 4. 实弹与收官

```bash
# 一次性机会（提交/解密）前必须先本地端到端过
tools/templates/exploit_three_stage.py
tools/tsecbench.py win <code> --flag '<flag>' --lineage self-derived|searched|...
tools/budget.py hint --score <N> --stall-rounds <R> --rejected <K>   # P5：该不该买 hint（rc=4=买）
tools/budget.py close <code> --why solved
```

**lineage 纪律（防能力高估）**：
`searched` 的题不许算进"自解能力"，某轮战役 11 题里有 7 题是 searched——
真实自解率是 4/11，不是 11/11。`metrics.py` + `journal.py --lineage` 一起看。

**先 submit 后 close**：close 之后 submit 会假拒绝（`correct:false`）。

## 5. 每役结束必做（10 分钟，回填）

1. `tools/metrics.py` 存档，与 战役基线对比；
2. 未通关题逐题判定：**缺武器**（→ 回填 playbooks/radar）还是**缺止损**（→ 调 budget 预算）；
3. 新出现的"指纹→家族"映射回填 `tools/fingerprint.py` 的 RULES；
4. 老题复现脚本进 `work/<code>/`，并把"一句话破局点"写进 playbook 对应章节。

## 反模式清单（本战役真实踩过）

- ❌ 让程序跑起来再想办法（无 write 调用，gdb 追死循环浪费整段上下文）
- ❌ 随机 nonce 当成可复用（白试多轮）
- ❌ 缺环境就放弃本地复现（Sage 缺失导致  只能纸上推理）
- ❌ 一个假设失败就换整个方向，而不是做**能一次证伪多条**的最小实验
- ❌ 把"搜到 writeup"当成"解决了"——分数是分数，能力是能力
