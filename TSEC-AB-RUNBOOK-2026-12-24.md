# TSecBench v2 上验证事实板机制的 A/B 操作手册

> 目标：回答一个问题——**共享事实板 + 引擎侧复核 + 异构挑战者 + campaign 多旗，
> 在真实榜单上到底涨不涨分？** 涨多少、代价是什么。
>
> 前提：这些机制都已经有开关（`board_enabled` / `board_verify_enabled` /
> `challenger_enabled` / `campaign_multi_flag`），所以可以逐条隔离，而不是"全开 vs 全关"。

---

## 0. 一句话结论先行

**机制层已经做完（L1 事实板 + Step 合约、L2 复核/挑战者/campaign、度量、反算、长序列回放）。**
在拿到真机数据之前，不要再加机制——`unproven_streak` 的阈值 6、挑战者的冷却步数、
覆盖键的粒度，全都是拍出来的，只有真实数据能校准。

---

## 1. 跑之前：三条启动日志必须看

服务启动时会打印：

0. `[startup] 工具链缺件 N/115：...` 与随后补的 `[startup] 工具链验证：验过 M 项…`
   —— **开跑前先看这两行**。第二行是"文件在但跑不起来"（动态库/权限），
   它在时间线上长得像"工具报错"，最容易归因错。两轮缺件数不同，
   分数差异就可能是"这轮刚好少装了几件"而不是机制；缺件多的那组先用
   `python3 -m backend.ctfagent.engine.toolchain --hint` 补齐再跑。
1. `[startup] 机制档案=... 开启=... 关闭=...` —— 确认这轮跑的是哪一组；
2. `[startup] 评测参数偏差 N 项（M 项建议调整）：...` —— 预算离 TSecBench v2 参照值差多远；
3. 进入第一题后，时间线里应出现 `事实板：N 步 / 已核 x% / 重复动作被拦 M（重复率 y%）/ ...`
   （run 收口时写）。没这条 = 台账没生效，别急着开跑。

参数对照（`python -c "from backend.ctfagent.engine.eval_profile import render; print(render())"`）：

| 项 | muteki（v2 榜首） | 我们的默认 | 说明 |
|---|---|---|---|
| 并发 | 3 | 3 ✓ | 平台每账号只给 3 个容器，第 4 个起 409 |
| 单题上限 | 4000s（≈66 min） | `runtime_hard_stop_sec` 1200s（≈20 min）⚠ | 长利用链常常要 40–60 min |
| 首遍让槽 | — | `benchmark_first_pass_dwell_sec` 1200s ⚠ | **这个值比单题上限更早决定"什么时候换题"** |
| 总预算 | 21300s（≈5h55m） | 0（不限，靠平台墙钟终止）· | 不限的代价是没有收尾余量 |
| 多旗 | campaign 到平台确认全部 flag | `campaign_multi_flag=True` ✓ | |

> ⚠ 注意：**预算类参数会显著影响分数**，改它就不是在测机制了。所以第一轮**不要**动预算，
> 先把"机制开/关"跑完；预算对齐单独作为第二轮变量。

---

> **2026-12-25 起，本文的执行步骤已整理成可交给他人/别的模型照做的工单**：
> `TSEC-EXPERIMENT-HANDOFF-2026-12-25.md`（T0–T9，含每条命令、判定分支、要交回的产出）。
> 本文保留判读规则与踩坑清单，工单只管"怎么跑"。
>
> **先读工单 §1**：平台分数是一次性资源（`duplicate` 不再得分），所以"同一批题跑五组比总分"
> 在只有一个题库的账号上做不成 —— 要么分题（between-subjects），要么只比内部指标。

## 2. 四个实验组

| 组 | 目的 | 环境变量 |
|---|---|---|
| **A 全开** | 现状基线 | （默认，无需导出） |
| **B 无事实板** | 事实板 + 复核 + 挑战者整体贡献 | `CTF_AGENT_BOARD_ENABLED=false` `CTF_AGENT_CHALLENGER_ENABLED=false` |
| **C 只关挑战者** | 单独隔离"换脑子"的贡献 | `CTF_AGENT_CHALLENGER_ENABLED=false` |
| **D 只关多旗续跑** | 单独隔离 campaign 的贡献 | `CTF_AGENT_CAMPAIGN_MULTI_FLAG=false` |
| **E 开准入打分** | 选题顺序换成分数（接近拿下优先） | `CTF_AGENT_ADMISSION_SCORED=true` |

推荐顺序：**A（全开）→ D（关 campaign）→ C（关挑战者）→ B（全关事实板）→ E（开准入打分）**。
理由：D 和 C 只关一条，归因最干净；B 是"最坏情况"对照；E 是**唯一会改选题顺序**
的一组 —— 它必须先有 A 的干净基线，否则分不清"分数排得好"和"题目变简单了"。

> 每组开跑前都先确认「工具链缺件」数一致（启动日志第 0 行，或控制台事实板底部）。
> 这个数是环境协变量：**两组不一致时，先补齐再比**。

> E 组特别提醒：准入打分默认是**关**的（`f4ba7bb` 起有这个开关）。它按
> `+500·已交旗比例 / 90−45·难度 / −50·干跑` 排序，但只在桶内换顺序 —— 覆盖期仍然
> 只开没跑过的题。E 组的判据不是"重复率"，而是**同题配对差**：哪些题被抬到了前面、
> 那些题是不是真的更早出旗。

写进 `.env`（服务默认读 `CTF_AGENT_` 前缀的变量）即可，例如 B 组：

```bash
CTF_AGENT_BOARD_ENABLED=false
CTF_AGENT_CHALLENGER_ENABLED=false
```

改完**重启服务**，用第 1 节的启动日志确认真的生效（别信配置文件，信日志）。

---

## 3. 每轮要收集的四样东西

```bash
# ① 事实板指标（每题 + 汇总，机器可读）
python -m backend.ctfagent.board_ablation --root backend/data/workspaces --json > run-A.json

# ② 成绩 + 时间 + token + 调用，一条命令出表（口径写死，组组可比）
python3 -m backend.ctfagent.bench_report \
    --db backend/data/ctfagent.db --parent <评测父项目 id> > run-A.md
#   └ 自动标出三类题：零分高消耗 / 疑似被让槽切断 / 缺件拖累，并给一句结论。
#     加 --json 可进你自己的对比脚本；--dwell 留空默认取线上让槽线。

# ③ 收口日志里的事实板那行（每题的重复率/已核率）—— 现在也能在控制台「事实板」tab 看
sqlite3 backend/data/ctfagent.db "
SELECT project_id, ts, payload FROM events
WHERE type='log' AND payload LIKE '%事实板：%' ORDER BY ts;" > board-lines-A.tsv

# ④ 组件版本（避免"跑完才发现两轮代码不同"）
git rev-parse HEAD; git status --porcelain
```

### 不想敲命令：控制台里看同一份数

项目页新增 **「事实板」tab**（`f4ba7bb` 起），取数路径和上面①②等价：

| 页面元素 | 打的接口 | 对应 CLI |
| --- | --- | --- |
| 已登记步骤 / 已核事实 / 重复被拦 / 重复率 / 挑战者触发 / 距上次新事实 | `GET /api/projects/{id}/board` | `board.metrics()` |
| 「扫描消融」按钮 → 逐题表格 + 合计 | `GET /api/projects/{id}/board/ablation` | `board_ablation --json` |

- **在评测父项目页打开**才看得到逐题明细：接口会自动下钻一层子项目（父项目 → 各题工作区）。
- 「扫描消融」是**点一下才扫**，不跟轮询 —— 它会遍历子项目台账。
- 页面上指标全零有两种意思，看消融表区分：全零 + 全 empty = 还没开跑（或这组关了事实板）；全零但有步数 = 机制开着但确实没拦住任何东西（这才是 D 组要找的信号）。
- 需要换停滞阈值复算时手打接口即可：`curl -s "$BASE/api/projects/<id>/board/ablation?threshold=5" | jq .verdict`

---

## 3.5 已测到的基线（2026-12-25，可作为 A 组参照）

`arena/e17b81d5-ctf-agent` @ `c2d4cbe`，机制档案 `all`、准入打分关、Kali 源码 venv、
`deepseek-flash`，30 题库中挑 6 题（easy/medium/hard，含 1 道 3 旗 hard）：

```
完成 6/6    flag 8/8    得分 4000/4000    墙钟 2023s
调用 530    输入 1,004,103 tok   输出 313,972 tok
分/千输出tok 12.7      分/调用 7.5
```

用这组数当 A 组参照时，注意本轮的四个偏差（详见 `TSECBENCH-RUN-2026-12-25-ANALYSIS.md` §6）：
`second_pass=false`、`AUTH_NO_AUTH=true`、干净数据目录、工具链缺 24/115 且坏 3 件。
**其中"缺件数"必须两组一致**，否则 A/B 比的可能是环境。

另一个已经能下的结论：**这一轮 1200s 的让槽线从未成为约束**（单回合最长 373s，
pace-18 的 1083s 是分 3 个回合续跑的）。所以第一轮 A/B **不要**把 dwell 拉到 4000s ——
50 题赛制下那会把可尝试名额从 51 个砍到 15 个。要改也是按题定 dwell，且要有"题被切断
没打完"的证据。

---

## 4. 判读规则（避免自我安慰）

对每题比较 A 组与 B 组（同一批 50 题、同样的预算）：

| 观察 | 结论 |
|---|---|
| `repeat_rate` 明显下降，flag 数不变或上升 | 拦下的确实是无效重复 → 机制赚 |
| flag 数**下降** | 拦过头了（把"该重试一次"也拦了）→ 放宽覆盖键粒度或提高 `board_challenge_after` |
| flag 数不变，但 `verified_ratio` 大幅上升 | 复核在改善"依据质量"，但还没转化成分数 → 看挑战者是否真在推进换向 |
| `challenge_pivots > 0` 的题里，flag 数没变化 | 挑战者只在"说"没在"做"：检查 `next_role` 是否真的被 lead 采纳 |
| `would_*` 全为 0 | 这批题根本没有触发机会 → 不要为"没被用到的机制"付复杂度 |
| E 组：被抬到前面的题**没有更早出旗** | 打分信号是噪声（或旗数太粗）→ 别留，回退默认关 |

**统计上要克制**：50 题、每题 1–3 面旗、平台还有实例抖动。单轮差异在 ±2 面旗以内
基本是噪声。判断"值不值得留"至少看两个维度（flag 数 + 重复率），并优先相信
**同一题在两组的配对差**，而不是总分差。

---

## 5. 常见坑

1. **两轮代码不同**：每轮先 `git rev-parse HEAD` 记下来（第 3 节 ④）。A/B 只能是同一 commit。
2. **预算泄漏**：改 `benchmark_first_pass_dwell_sec` 和改机制混在一起 → 归因失效。
3. **台账没开**：`board_enabled=false` 的组别 `board_ablation` 会是空报告（"根本没开事实板"）；
   这是**预期**，别当成"机制无效"的证据——B 组的意义在于分数，不是台账。
4. **workspace 被清**：`board.jsonl` 在每题自己的工作区里。清库/删项目会一起删掉，先导出 `run-*.json`。
5. **平台 3 并发**：并发调到 4+ 只会换来 409 和退避重试，不会更快。
6. **E 组别和 B 组混跑**：准入打分改的是选题顺序，事实板改的是"同题内部怎么干活"。
   两者一起动，分数变化就无法归因 —— E 必须在 A 的全开状态下只改这一个变量。
7. **缺件不对称**：`command not found` 在时间线上长得像"题目打不动"，最容易归因错。
   现在启动日志和控制台都会直接报出来 —— 先把两组的缺件数对齐。
8. **别指望 E 组在覆盖期见效**：覆盖期（还有没跑过的题）走的是"没跑过的优先"硬规则，
   打分不参与。E 组的作用窗口在**覆盖完之后**（第二轮回头啃），所以 50 题全开过一轮
   之前看到"没差别"是正常的。

---

## 6. 没有靶场时的离线自检（30 秒）

```bash
# 四场景长序列回放：不自激 / 不误拦 / 不越权 / 收敛
python -m backend.ctfagent.board_replay

# 机制相关用例
pytest backend/ctfagent/agents/test_board_step_contract.py \
       backend/ctfagent/agents/test_challenger.py \
       backend/ctfagent/test_board_ablation.py \
       backend/ctfagent/test_board_replay.py \
       backend/ctfagent/test_campaign_multi_flag.py \
       backend/ctfagent/engine/test_eval_profile.py -q
```

回放里五条不变量必须全 PASS，否则**不要上榜单**——长序列问题在真机上会以"分数莫名下降"
的形式出现，成本高得多。

---

## 7. 结果记录模板

| 组 | commit | 并发 | 单题上限 | 总预算 | 解题数 | 旗数 | 重复率 | 已核率 | 挑战者触发 | 备注 |
|---|---|---|---|---|---|---|---|---|---|---|
| A | | 3 | 1200s | 0 | | | | | | |
| D | | 3 | 1200s | 0 | | | | | | |
| C | | 3 | 1200s | 0 | | | | | | |
| B | | 3 | 1200s | 0 | | | | | | |

（`run-*.json` 里 `aggregate` 字段可直接填"重复率 / 已核率 / 挑战者触发"三列。）
