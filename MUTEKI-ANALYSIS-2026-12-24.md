# Muteki 拆解 → ctf-agent 冲分改造建议（2026-12-24）

> 分析对象：`https://github.com/FishCodeTech/muteki`，克隆到本机只读分析，提交 `e5aee53`（release v0.5.5）。
> 仓库规模：1013 个 `.rs`、734k 行 Rust + Vite 前端 + Kali worker 镜像。
> 本次只读，不运行其二进制、不改动本仓库源码。

---

## 0. 结论先行

**muteki 满分不是因为模型更强，而是因为它把"长任务"拆成了"短步"，并把共享状态从对话里搬到了一张图上。**

三个必须抄的机制（按性价比）：

1. **Step 作为唯一工作单元 + 四要素合约**（Goal / Expected observable / Stop condition / Coverage key），每个 Step 一个**全新 CLI 会话**，结束时用 `commit-step` 原子收尾。
2. **Fact–Goal–Step 图是唯一共享状态**，对话只是执行记录；每一步只给 worker 一个有界投影（≤64KB），而不是把整段历史灌进去。
3. **Decide（只做图操作、不执行）/ Execute（只干一步）/ Challenger（≥6 步无进展就审计图、翻工人的真实命令输出、推翻假事实）三角色分离。**

三个不要抄的：

- 73 万行 Rust 控制面本身（我们 Python 侧只需 1~2 千行等价物）。
- 九种 CLI 引擎凭据的运维成本（Pi 一家足够；风控/限流反而更稳）。
- Kali 全量精选镜像（4GB+ 构建、apt 源敏感）；改成"缺件显式自检 + 按域补包"更划算。

**关键事实**：muteki 的 Decide 也跑在 **Pi** 上（`crates/server/src/runs/ctf/planner_runtime.rs:selected_for_ctf` 只接受 `engine/worker_engine == "pi"` 的账户），worker 才用九种引擎。也就是说，**我们和它的引擎是同一个，差距在编排、不在模型通道**。

---

## 1. 阅读口径

| 项 | 说明 |
|---|---|
| 已读代码 | `crates/server/src/runs/{ctf/*, competition_api/*, worker.rs, worker_cli_checkpoint.rs, board_context.rs, knowledge.rs, execution_budget.rs, planner_extension.ts, SKILL.md}`、`docker/worker/*`、`README_CN.md`、`CHANGELOG.md` |
| 未验证（推断） | 图存储的具体表结构、各引擎 `--resume` 的实际行为差异、真实机器上的吞吐 |
| 外部事实 | TSecBench v2：50 题 / 100 Flag / 8 小时；公开模式单题依次评测、每题最长 1 小时（腾讯云鼎实验室） |

---

## 2. Tsecbench v2 的形态 vs muteki 的 `tsec_eval` 参数

`crates/server/src/runs/competition_api.rs:191 tsec_eval_defaults()`：

| 参数 | 值 | 对应 tsecbench 现实 |
|---|---|---|
| `policy_profile` | `tsec_eval` | 平台探测到 `platform_kind=tsecbench` 自动套用 |
| `max_concurrent_runs` | 3 | 同时最多 3 道题在跑 |
| `max_instances` | 3 | 同时最多起 3 个靶机实例 |
| `working_set` | 3 | 保持 3 道题"在手上"（有槽就补） |
| `total_budget_s` | 21300 | ≈5h55m，8 小时赛程留 2 小时余量做收尾/补跑 |
| `per_challenge_seconds` | 4000 | ≈67 分钟/题，贴住"单题 1 小时"上限 |
| `deepchain_slots` | 1 | 只给 1 道多旗（multi-flag）题开"常驻会话" |
| `dry_defer_waves` | 4 | 连续 4 次"干跑"（没新候选）就把它挪后（黑洞退避） |
| `stuck_waves_cap` | 2 | 卡住波次上限 |
| `submission_cooldown_seconds` | 1.0 | 提交节流 |
| `keepalive_tail_s` | 1800 | 收尾期保留最后 30 分钟的"尾巴" |
| `overdue_mult` | 1.25 | 超时判定倍数 |
| `automation_mode` | `autonomous` | 全自动（tsecbench 连接还强制 `allow_operator_input=false`） |

**读法**：这套参数不是拍脑袋，是"8 小时 × 50 题 × 100 旗"下的一组工程取舍：先易后难、近解优先、黑洞退避、多旗常驻、总量兜底。

我们这边 `backend/ctfagent/config.py` 已经有一半对应项（3 条车道、首遍 20 分钟、多旗并发 1、先易后难、最多 8 次尝试），差的不是"要不要调度"，而是**单题内部怎么把 60 分钟用出 60 分钟的效果**。

---

## 3. muteki 架构总览

```
┌──────────────────────────── 控制面（Rust 服务） ────────────────────────────┐
│ competition_api/                                                            │
│   连接/题单同步(tsecbench extension) · leases(实例租约) · scheduler(准入评分)  │
│   submission_outbox(提交可靠队列 + 重试 + verdict 回读) · advisor(可选策略LLM) │
└───────────────┬──────────────────────────────────────────────┬──────────────┘
                │ 每题一个 Run（含 target_epoch / 预算 / 工作区）  │
┌───────────────▼──────────────────┐              ┌──────────────▼──────────────┐
│ CTF Coordinator（波次循环）        │              │ Worker 容器（Kali curated） │
│  · 触发 Decide（图变化/静默/重试） │  派发 Step   │  · 每步一个全新 CLI 会话     │
│  · 名额 ≤3（CTF max_workers 上限） │ ───────────► │  · 合约四要素 + 有界板投影    │
│  · ≥6 步无进展 → 触发 Challenger   │ ◄─────────── │  · submit-fact / commit-step│
│  · 汇总 flag / 平台 verdict       │  事实/死路    │  · 软提醒/收束相位 steer     │
└───────────────┬──────────────────┘              └─────────────────────────────┘
                │ 图操作（open_step/drop_step/satisfy_goal/supersede_fact/preview/commit）
        ┌───────▼─────────────────────────────────────────────┐
        │ Decide（Pi 会话，只规划不执行，每轮最多 4 个新 step） │
        │ Challenger（Pi 会话，图审计 + peek_step 翻真实轨迹）  │
        └───────┬─────────────────────────────────────────────┘
                │
     ┌──────────▼──────────────┐
     │ SharedGraph（FGS 图）    │  facts / goals / steps / dead_ends /
     │ 唯一共享状态 + 事件日志   │  observations / resources / artifacts
     └─────────────────────────┘
```

---

## 4. 十个关键机制（问题 → 做法 → 代码 → 数值）

### M1 · 图是唯一共享状态，对话不是

- **问题**：长会话里，结论散落在几万 token 的历史中，压缩一次就丢；并发 agent 之间互相看不到。
- **做法**：所有结论走 `submit-fact`（标题一句话可判读 + 内容只写增量/适用范围/依据），宿主校验后入图；worker 启动时只拿"有界投影"。
- **代码**：`crates/server/src/runs/ctf/context.rs:render`（facts/goals/steps 的 YAML 投影）、`runs/board_context.rs`。
- **数值**：包 64KB（`PACKAGE_BYTES=65536`）、worker prompt 硬上限 96KB（`WORKER_PROMPT_BYTES=98304`，超了直接拒绝）、单次读 24KB、单轮累计 128KB、工作笔记 8KB。**硬上限而不是"尽量短"**，这是关键。

### M2 · Step 是唯一工作单元：新会话 + 四要素合约 + 原子收尾

- **做法**：worker 启动 = 一个全新 CLI 进程（`worker_cli_checkpoint::initial`，`ctf/worker.rs:2818`），prompt = 题面头 + Step 合约 + 板投影；结束时 `commit-step`（成功/失败/死路都必须给结论），`commit-step` 之后不允许再动工具。
- **合约四要素**：`Goal / Expected Observable / Stop Condition / Coverage Key`（`ctf/worker.rs:373-386`）。四要素强制了"这一步的判据是什么、什么时候停、覆盖了哪个稳定标识（防重复）"。
- **对照**：我们的 `delegate(role, task)`（`backend/ctfagent/agents/tools.py:4688`）只有 role + 400 字自由文本。

### M3 · Decide 只做图操作，永不执行

- **做法**：Decide 的工具集是 `open_step / drop_step / peek_step / change_step_priority / add_sub_goal / satisfy_goal / supersede_fact / archive_directive / preview / commit`（`runs/planner_extension.ts:1114-1515`），操作先进草稿，最后 `commit` 一次性提交（不 commit 本轮作废）；`preview` 可预演批次、校验不过的条目提交时剔除。
- **数值**：每轮最多 4 个新 step（`MUTEKI_DECIDE_MAX_STEPS` 默认 4），drop 掉几个就允许补几个（`planner_extension.ts:1147`）。
- **提示词只有 ~1.5KB**（`ctf/planner_runtime.rs:13 CTF_STEP_SYSTEM`），全是纪律，没有战术清单。

### M4 · Challenger：≥6 步无进展就"翻旧账"

- **触发**：完成步数比上次"有进展"基线多 6 步，且期间 flag 数没增加（`ctf/coordinator.rs:1235`）。
- **手段**（`CTF_CHALLENGER_SYSTEM`，`ctf/planner_runtime.rs:25`）：
  1. 盯"给某入口的后端语言/模板引擎/AST 下了定论"或"声称某请求头/参数/方法全局无效"的事实；
  2. **必须先 `peek_step`** 看产出这些事实的 worker 真实执行命令与输出（不是看它写的总结）；
  3. `supersede_fact` 修正/淘汰，保留其中仍成立的实测现象；
  4. 开 1~2 条**跳出原假说框架**的异构验证 step；
  5. `commit(summary=...)`。
- **对照**：我们的 `critic/observer/refuter` 是旁路提示（`engine/critic.py`、`agents/observer.py`、`agents/refuter.py`），**没有"读工人真实轨迹再推翻事实"的权限，也没有 supersede 语义**。

### M5 · 双相时间预算：先执行，再强制收束

- execute 相位（可动靶机）→ conclude 相位（禁止新的靶机操作，只准写结论），到点用 `Steer` 把一句收束指令送进**同一个会话**（`ctf/worker.rs:2001`，文本是"Stop target operations, retain actual evidence and commit the assigned Step now."）。
- 软提醒：到 `soft_reminder_seconds` 先给一次"尽快汇总"，campaign 模式则给"继续同一会话推进到全部 flag"（`runs/worker.rs:740`、`:816`）。
- 单步 execute 上限 2400s（`runs/worker.rs:727`）；另有 checkpoint 落盘（`execution_budget.rs`）。
- **对照**：我们 `turn_must_close_sec=420`（`config.py:188`）到点直接收口，没有"先降级为只准写结论"的过渡相，也没有"同一会话续跑"。

### M6 · 证据即事实 + flag 立即提交 + 平台 verdict

- `submit-fact --evidence '<artifact-id>'`：事实必须挂真实工具输出（pentest 强制；CTF 侧宿主也校验被引用的产物与 worker/step/授权目标一致）。
- CTF worker 台词："真实输出出现候选 Flag 时立即原样 `submit-flag`"（`ctf/prompts.rs:2`）。
- campaign 模式：`submit-flag` 只记候选，读 `PLATFORM_VERDICT_*`，**pending 不算错**，用 `context` 回读判定；同一会话推进到全部平台确认的 flag（`runs/worker.rs:816-832`）。
- **对照**：我们 `benchmark.submit_flag` + `refresh_submission_progress` 已有等效能力，但**没有 campaign 会话常驻**（`benchmark_multiflag_hard_stop_sec=30min` 到点就让槽）。

### M7 · 失败也是资产：有界否定 + supersede + coverage_key

- `mark-deadend '<原因>' --tested '<范围>' --observed '<实际结果>'`：只记"有界、被真实测试排除"的否定，不记"没跑通"。
- `supersede_fact` 保留旧事实中仍成立的部分并写明修正依据；`coverage_key` 让同一假设维度不会被不同 worker 反复重测。
- **对照**：我们有 `faildistill`（跨局蒸馏，MIN_FAILS=2）和 `coverage.json`（surface×category：untested/verified/disproved，`agents/coverage_ledger.py`），**但都是"文档级"、没有 id/证据/supersede 关系**，且 `FINDINGS.md` 历史上长期"只有读方没有写方"。

### M8 · 竞赛准入评分（一个手调的可解释打分函数）

`crates/server/src/runs/competition_api/scheduler.rs:1030-1046`：

| 分量 | 权重/规则 | 意图 |
|---|---|---|
| `operator_priority` | +1,000,000 | 人工置顶 |
| `blocking_dependents` | +200/个 | 前置题优先（解锁后续） |
| `near_solve` | **+500** | 有候选/在提交 → 优先"收口"而不是开新线 |
| `difficulty_priority`（tsec_eval） | `90 - 45×难度` | 先易后难（easy 90 / hard 0） |
| `endgame_urgency` | +25（最后 1 小时） | 收尾期别浪费 |
| `category_coverage` | +30（当前不在跑的分类） | 六域覆盖，避免全押 web |
| `existing_candidate` | +40 | 已有候选题加权 |
| `recent_failure_penalty` | −50×失败次数 | 连续失败的题降权 |
| `wrong_submission_penalty` | −20×错提次数 | 错过的题降权 |
| `dry_defer_waves` | ≥4 次干跑 → `blackhole_defer` 阻断 | 黑洞题退避 |
| `visit_floor` / `overdue_mult` | 首访下限 1.25 倍 | 别刚开就打退堂鼓 |
| `deepchain_slots` | 1（多旗题常驻） | 多旗题不反复重建上下文 |

**对照**：我们 `benchmark.py` 有 dwell/rotate/fill/`benchmark_difficulty_first`，但**没有"近解优先"和"干跑退避"这两个最关键的分量**——第 4 名和第 1 名的差距往往就在"手里已有一半线索的题该不该继续"。

### M9 · 提交可靠性

`submission_outbox.rs`（1668 行）+ `submission_retry.rs`：幂等请求摘要、退避重试、`wrong` 之后与 visit 的关系（`scheduler.rs:961 wrong_after_visit`）、冷却 1s。
我们 `submit_flag` 有去重与进度回读，但**没有 outbox 式的"提交中/已提交/待确认"状态机**（网络抖动时会丢掉一次正确提交）。

### M10 · 环境与异构

- worker 镜像：Kali rolling + curated 包清单（`docker/worker/curated-packages.txt`）+ Node + 九个 CLI + **知识仓**（PayloadsAllTheThings、InternalAllTheThings、Awesome-POC、vulhub、nuclei-templates，带 commit 锁定）+ `ctf-micro` 字典 + chromium headless + `agent-browser` skill。
- 镜像自带 `IMAGE_CAPABILITIES.json` / `packages.tsv`，AGENTS 文档要求"用之前先 `command -v` / `--help` 确认"，**不把安装状态当成联网或凭据成功**（`docker/worker/AGENTS.curated.md`）。
- 异构：planner 用 Pi（强模型 + 高 effort），worker 按 seat/profile 分配模型与角色容量；CTF 的 `max_workers` 硬上限 3（`runs/launch_config.rs:170`），角色容量 `global_role_capacity` 单独限制 review/verifier。

---

## 5. muteki 的真实成本（不要照抄的部分）

| 项 | 现实 |
|---|---|
| 代码量 | 73 万行 Rust，README 明说"日常开发在内部私有仓库"。抄代码不现实，也不合规（AGPL-3.0）。 |
| 引擎运维 | 九种 CLI 的安装、升级、凭据、限流、封号风险；README 里连"奥特曼/Anthropic 封号"都写了。 |
| 镜像 | Kali 精选镜像 + 知识仓，构建慢、体积大、apt 源敏感（他们自己写了 8 次重试）。 |
| 单步 40 分钟上限 | 在"单题 1 小时"的公开评测里，一步吃 40 分钟是危险的；他们靠 `per_challenge_seconds=4000` 与 conclude 相位兜底。我们若照搬，必须同时改预算分配。 |
| planner 质量 | Decide 每轮最多 4 个 step，一旦规划错，浪费的是 3 个并发会话；对模型要求高，需要强模型 + 高 effort。 |

---

## 6. ctf-agent 现状对照

| 维度 | ctf-agent 现状（代码位置） | muteki | 差距对分数的直接影响 |
|---|---|---|---|
| 状态载体 | `FINDINGS.md` + `coverage.json` + 攻击图 + **会话历史**（`agents/findings_ledger.py`、`coverage_ledger.py`、`graph/store.py`） | FGS 图 + artifact，唯一状态 | 结论随压缩丢失；并发 worker 互相看不见 |
| 工作单元 | 回合 420s（`config.py:188`）+ `delegate(role, task)` 自由文本（`tools.py:4688`） | Step 四要素合约 | 没有判据 → 工人"打到哪算哪"，重复劳动 |
| 会话生命周期 | 池化长会话，按 system hash/模型变化才重建（`agents/session.py:1759 _acquire_pi`） | 每步新建会话 | 上下文腐烂、早期结论污染后期判断 |
| 规划 | lead 在回合内既规划又执行，`lead_tool_budget_per_turn=2`（`config.py:479`） | Decide 独立、只做图操作、可 preview | 规划被执行挤占，改向慢 |
| 提示词 | system 19k/27k 字符、worker 3.7k–13k、回合指令 1.3k（实测），大段"禁止…"规则（`agents/prompts.py:1408`） | planner ~1.5KB 纪律 + worker 合约 | 规则堆叠 → 模型僵化、token 贵、互相矛盾 |
| 破局 | critic/observer/refuter 旁路提示（`engine/critic.py`、`agents/observer.py`、`agents/refuter.py`） | Challenger：≥6 步 → peek 真实轨迹 → supersede + 异构 step | 假事实没人能推翻，一条错假设锁死整题 |
| 失败资产 | `faildistill`/`methodology` 跨局（`memory/*`，3.8k 行） | 局内 deadend + supersede + coverage_key | 跨局有、局内无：同一题内重复试错 |
| 收敛 | `turn_must_close` 到点收口、`worker_after_lead_idle_sec=120` | 双相预算 + 软提醒 + conclude steer | 收口生硬，工人在"还能出结论"时被砍 |
| 多旗 | `benchmark_multiflag_hard_stop_sec=30min`、`benchmark_max_multiflag_concurrent=1` | campaign 会话常驻 + verdict 回读 | 多旗题（100 旗 / 50 题 = 平均 2 旗/题）反复冷启动 |
| 调度 | dwell/rotate/fill/`difficulty_first`（`benchmark.py`） | + `near_solve` +500、`dry_defer_waves`、`deepchain`、endgame | 该收口的没收口，该放弃的没放弃 |
| 环境 | Debian + apt（失败 `echo skip`，静默缺件；`Dockerfile:81/136`）+ 自建工具 + 浏览器 | Kali curated + 知识仓 + 九引擎 | 缺件不可见；知识检索弱 |

**存量资产盘点（能省一半工作量）**：`coverage_ledger`（面×类台账）、`findings_ledger`（引擎写事实）、`spiral`（覆盖摘要）、`memory/{successdistill,faildistill,methodology,sharedledger}`（3.8k 行跨局学习）、`capability_index`（13k 字符路由索引 + 冒烟校验）。**这些不是没有，而是"没有结构化、没有被强制写、也没有被 Decide 当输入"**——正是 muteki 的 M1/M2/M7 要解决的问题。

---

## 7. 改造路线图（按 ROI）

### L1 · 0.5~1 天：把"合约 + 结构化账本 + 收敛"落到现有回合模型里

| # | 改动 | 落点 | 验收 |
|---|---|---|---|
| L1-1 | `delegate` 升格为 Step 合约：`expected_observable` / `stop_condition` / `coverage_key` 三项必填，缺项直接报错（错误文案给示例） | `backend/ctfagent/agents/tools.py:4688`、`agents/session.py:_run_one` 的 worker 指令注入 | 单测：缺字段被拒；worker prompt 含四要素；重复 coverage_key 被拒 |
| L1-2 | `FINDINGS.md`/`coverage.json` → `board.jsonl`（facts/steps/deadends/artifacts，含 id、证据、supersedes、epoch），引擎侧原子写 | 新增 `backend/ctfagent/agents/board.py`；`findings_ledger.py`/`coverage_ledger.py` 改为其视图 | 同一题两次并发 worker 写不丢；brief 只注入 ≤8KB 有界投影 |
| L1-3 | 工人收尾强制结构：`fact`（含证据路径）或 `deadend`（含 tested/observed）二选一，flag 走即时上报 | `agents/session.py:run_turn` 结果回收、`tools.py` 的 `report_finding` | 空手而归的 worker 产出一条 deadend 而不是空文本 |
| L1-4 | 收敛提醒：工人超过 N 分钟没有新事实 → 同一会话注入"尽快汇总并结束这一步"（Pi 支持续跑则用续跑，否则下一回合开工前先收口） | `agents/session.py` 的 worker 监控循环、`agents/pi_runtime.py` | 长尾 worker 的"最后 10 分钟产出"比例上升 |
| L1-5 | 回合指令瘦身：把"禁止…"清单砍到 ≤5 条纪律（其余改由合约/工具硬约束），system 目标 ≤12k 字符 | `agents/prompts.py:1408 build_turn_instruction`、`build_system_prompt` | 同题 A/B：token/回合 −25%，动作数不降 |

### L2 · 3~5 天：加一个 Decide/Challenger 小调度层（等价物约 800~1500 行）

| # | 改动 | 落点 | 验收 |
|---|---|---|---|
| L2-1 | Decide 独立：新 `decide.py`，输入=板投影（≤16KB）+ 上一轮 watermark，输出=图操作（`open_step/drop_step/satisfy_goal/supersede_fact/commit`），**不调工具**；每轮 ≤4 个新 step | 新增 `backend/ctfagent/engine/decide.py`；`engine/loop.py` 回合起点改为"先 Decide 再派工" | 单题内"派工计划可追溯"：每个 worker 有父 step id |
| L2-2 | 每步新会话：worker 池改 per-step 冷启动（保留 lead 会话），结果回收后销毁 | `agents/session.py:_acquire_pi`（按 `step_id` 建会话而非 role） | 同题 2 小时跑，worker 上下文峰值 token 下降 ≥60% |
| L2-3 | Challenger：连续 N 步（建议 6）无 flag → 新会话审计板，**必须引用工人真实命令/输出**（`peek` 能力：读该 step 的工具调用记录）→ 允许 `supersede` + 开 1~2 条异构 step | 新增 `backend/ctfagent/engine/challenger.py`；复用 `agents/refuter.py` 的模型通道 | 回放集上"卡死题"的破局率、假事实被纠正的条数 |
| L2-4 | 双相预算：`execute → conclude`，到点 steer 同一会话"停止靶机操作，只写结论"，再给 5~10 分钟 | `agents/session.py` 的 idle/turn 收口逻辑、`engine/turn_close.py` | 收口时"结论产出率"（有 fact/deadend 的比例） |
| L2-5 | 两个只读工具：`board_query`（按 id/类型/关系/搜索）与 `peek_step`（看某 step 的原始命令与输出尾部） | `agents/tools.py` 新增；`graph/store.py` 已有事件表可复用 | Decide/Challenger 能引用历史而不靠猜 |

### L3 · 1~2 周：能力面与工程面

- **L3-1 多旗 campaign**：多旗题同一会话续跑到平台确认全部 flag（把 `benchmark_multiflag_hard_stop_sec` 改为"续跑闸"而不是"硬停"），并接入 verdict 回读。
- **L3-2 近解优先 + 反黑洞**：`benchmark.py` 的准入打分补 `near_solve`（有候选/在提交 +500 级）、`dry_visits`（干跑 4 次退避）、endgame 加权；参数化到 `config.py`。
- **L3-3 知识模板召回**：`successdistill` 产物升级为"题面关键词 → 证据链模板"，按题面/分类召回注入 worker brief（muteki `runs/knowledge.rs` 的等价物）。
- **L3-4 异构模型**：planner/challenger = 强模型（高 effort），worker = 性价比模型，verifier = 独立供应商（避免同源盲区）；容量按角色配。
- **L3-5 环境自检**：把 `echo skip` 的静默缺件改成"镜像自带 `capabilities.tsv` + 启动自检 + 缺件即告警"，并按域补 Kali 精选工具与知识仓（PAT/vulhub/nuclei-templates），浏览器走 skill 化封装。

---

## 8. 度量与实验设计

**核心指标**（每道题都要能算出来）：

| 指标 | 定义 | 目标方向 |
|---|---|---|
| 每 flag 墙钟 | 从开题到平台确认 flag 的分钟数 | ↓ |
| 事实产出率 | 结束的 step 中带 fact/deadend 的比例 | ↑（当前估计偏低） |
| 重复动作率 | 同 `(tool, 参数签名)` 在两小时内重复次数/总调用 | ↓（历史复盘 25%–70%） |
| 上下文成本 | 每 step 的输入 token、system 字符数 | ↓ |
| 黑洞干跑 | 单题连续无新候选的 visit 数 | 早退避 |
| 提交可靠性 | 平台确认延迟、错提/漏提次数 | ↓ |
| 收口质量 | 到点收口时"有结论"的比例 | ↑ |

**A/B 方法**：仓库已有 `mechanisms_profile`（`config.py`）可做机制开关，建议新增 `board_enabled` / `step_contract_enabled` / `challenger_enabled` 三个开关，跑 2×2 最小矩阵。

**样本**：自建 10 题复现集（六域各 1–2 题，单题 1 小时限时，允许重跑 3 次取中位数），先用它做机制验证，再用 tsecbench 公开模式抽 5 题校准。

**单题 60 分钟预算建议**（对应 L2-4）：入口侦察 8 min → 主攻 32 min → 多旗续跑 12 min → 收束与提交 8 min；`benchmark_first_pass_dwell_sec` 从 20 min 提到 35 min 也要配合这个切分，否则只是"占槽更久"。

---

## 9. 风险与边界

1. **授权边界**：只打 `fact_origin.container_addr` 这类声明的目标；muteki 的挑战者提示词里明确禁止扫描邻题 IP 与本机/平台控制面。我们 `scope.py` + `guard.py` 已有闸，改造时不要让"新 step"绕开它。
2. **许可**：muteki 是 AGPL-3.0。借鉴设计与机制没问题，**不要复制代码**。
3. **平台规则**：tsecbench 公开模式单题 1 小时、依次评测；不要做"多题共享靶机 / 跨题信息复用"这类越界操作。
4. **稳定性优先于激进**：每加一个机制都要能在 `mechanisms_profile` 里关掉，避免一次改动同时引入"更快"和"更不稳"。

---

## 10. 建议的起手三件事（等你确认再动代码）

1. **L1-1 + L1-2 + L1-3**（合约 + 结构化板 + 工人结构化收尾）：改动集中、可回归，能立刻减少重复劳动与"空手而归"。
2. **L2-1 + L2-5**（Decide 独立 + 两个只读工具）：这是从"lead 边打边想"变成"规划/执行分离"的分水岭。
3. **L2-3 + L2-4**（Challenger + 双相预算）：直接对着"卡死题"和"收口生硬"两个丢分点。

---

## 附录：关键代码位置索引

| 机制 | 位置 |
|---|---|
| Decide 系统提示 | `crates/server/src/runs/ctf/planner_runtime.rs:13` |
| Challenger 系统提示 | `crates/server/src/runs/ctf/planner_runtime.rs:25` |
| Decide 工具集 | `crates/server/src/runs/planner_extension.ts:1114 / 1233 / 1300 / 1395 / 1453 / 1502 / 1515` |
| 每轮 step 上限 | `crates/server/src/runs/planner_extension.ts:14`（默认 4） |
| worker 系统提示（CTF） | `crates/server/src/runs/ctf/prompts.rs:2` |
| Step 合约注入 | `crates/server/src/runs/ctf/worker.rs:373-386` |
| 有界板投影 | `crates/server/src/runs/ctf/context.rs:render`、`runs/board_context.rs:11-16` |
| 黑白板 SKILL（worker 手册） | `crates/server/src/runs/SKILL.md`（211 行） |
| 单步执行超时 | `crates/server/src/runs/worker.rs:721-728`（默认 2400s） |
| 软提醒 / campaign 续跑 | `crates/server/src/runs/worker.rs:740-752 / 816-832` |
| 收束相位 steer | `crates/server/src/runs/ctf/worker.rs:2001` |
| Challenger 触发（≥6 步） | `crates/server/src/runs/ctf/coordinator.rs:1235` |
| CTF worker 并发上限 3 | `crates/server/src/runs/launch_config.rs:170` |
| 竞赛准入评分 | `crates/server/src/runs/competition_api/scheduler.rs:1030-1046` |
| 黑洞退避 / deepchain | `scheduler.rs:974-977 / 657-676 / 1216-1245` |
| tsec_eval 参数 | `crates/server/src/runs/competition_api.rs:191` |
| 知识模板回写 | `crates/server/src/runs/knowledge.rs:save` |
| 提交 outbox / 重试 | `competition_api/submission_outbox.rs`、`submission_retry.rs` |
| worker 镜像与知识仓 | `docker/worker/Dockerfile`、`curated-packages.txt`、`AGENTS.curated.md` |

---

## 11. L1 落地状态（2026-12-24 已提交代码）

L1 = **共享事实板 + Step 合约**。目标不是复刻 muteki 的黑板服务，而是先消掉
ctf-agent 最贵的两个浪费：**重复验证已确认的事实**、**重测已排除的方向**。

| 机制 | 实现位置 | 行为 |
| --- | --- | --- |
| 事实板台账 | `backend/ctfagent/agents/board.py`（新） | `<workspace>/board.jsonl`，append-only；`step`（一次指派）+ `result`（fact / deadend / no-conclusion）；>512KB 自动压到最近 400 条；坏行跳过、写失败静默 |
| Step 四要素 | `tools.py` `delegate` schema | `expected_observable` / `stop_condition` / `coverage_key`，缺省给可执行兜底（不拒派） |
| 覆盖键去重 | `tools.py` 派工前 `coverage_status()` | 同一覆盖键已有结论 → 直接拒派并回放结论摘要，要求换维度 |
| 工人指令带合约 | `session.py` `_board_contract()` | 派工时把"目标/预期可观察/停止条件/覆盖键 + 必须留 FACT/DEADEND 一行"写进工人 prompt |
| 结论回填 | `session.py` `_note_board_result()` | 解析 `FACT: … | 证据: …` / `DEADEND: 范围 / 结果`；空手也记 `no-conclusion`（不再静默消失） |
| 有界投影 | `board.project()` + `loop.py` | 每回合把事实板投影（默认 8KB，按字节截断）注入 lead 与 worker 指令 |
| 凭据脱敏 | `board._SECRET_RE` | `password=…`、32+ 位 base64/hex 一律不落板，正文换成占位符 |
| 开关 | `settings.board_enabled` / `board_budget_bytes` | 默认开；关掉即回到"只有对话 + FINDINGS.md"的旧行为，可 A/B 与秒级回滚 |

**验证**：`agents/test_board_step_contract.py` 11 例（往返/截断/坏行/解析/脱敏/去重/合约/会话回填/开关），
全量回归 **2487 passed / 1 failed（本机环境侧 `test_real_repo_smoke_has_no_fail`）/ 22 skipped**，ruff 全绿。
唯一行为变化：`ctx.delegated_tasks` 的队列项多了 `step_id`/`expected_observable`/`stop_condition`/`coverage_key`
四个字段（两处旧断言已同步）。

**未做（留到 L2）**：事实的引擎侧 `verified` 升级（现在 worker 自述一律 `verified=False`）、
Challenger 的 `supersede_fact` / `peek_step`、near_solve 与 campaign 多旗续跑。

---

## 12. L2 落地状态（2026-12-24 已提交代码）

L2 = **引擎侧复核 + 挑战者 + campaign 续跑**。三件事分别对应 muteki 的
`verified fact`、`Challenger(supersede_fact / peek_step)`、`campaign 模式`。

| 机制 | 实现位置 | 行为 |
| --- | --- | --- |
| 确定性复核 | `board.verify_results()` | 每条 fact 追加一条 `verify` 行（append-only 不变）。判据：① 证据文件在工作区内真实存在且 >0 字节（越界的 `/etc/passwd`、`../x` 一律不认）；② 同一结论被**另一个角色**独立报告；"关键串命中证据开头"只用来加强①的说明 |
| 复核可见化 | `board.project()` | 事实按 `✅ 已核 / ⚠️ 未核` 渲染，并写清"未核＝某个工人的自述，用前先自己确认一次" |
| 作废旧结论 | `board.supersede()` + `delegate(supersedes=, supersede_reason=)` | 被推翻的事实进「已作废」段，不再是行动依据；不删原记录 |
| 挑战者 | `board.challenge_state()` + 投影段落 | 连续 `board_challenge_after`(6) 步无新事实 → 投影列出最近停滞步骤 + 三个出口（作废旧结论 / 换异构角色+新覆盖键 / 落 DEADEND 收口）；`delegate` 返回文本同步提示 |
| campaign 续跑 | `objective.hard_stop_exempt(campaign=)` + `loop._ultimate_goal_met` | 总旗数**已知**且没拿满时，拿到第一面旗不再关题；旗数未知保持旧行为（估出来的数字永不据此收工） |
| 开关 | `board_verify_enabled` / `board_challenge_after` / `campaign_multi_flag` | 三个都可以单独关掉回滚 |

**为什么 campaign 是真 bug**：调度层 `benchmark._completed_sub_ids` 一直按 `ctf_full_score`
判 complete（多旗题 1/2 不算完成），但回合层的 `hard_stop_exempt` 只要 `flags_correct>0`
就放行 → run 关掉、调度层过一会儿再开一次、**新环境新上下文**，前面拿下的立足点、
已测覆盖、事实板全废。tsecbench v2 是 50 题 / 100 flag，平均每题两面旗。

**验证**：`test_board_step_contract.py` 扩到 19 例（含证据越界不认、同角色自我复述不算已核、
复核只跑一次、作废后不再渲染为已核、挑战者出现/消失、delegate 作废与提示）+
`test_campaign_multi_flag.py` 7 例；全量 **2502 passed / 1 failed（本机环境侧 smoke）/ 22 skipped**，ruff 全绿。

**仍未做（L3）**：near_solve 准入打分（ctf-agent 的 `continues` 已优先于 0 flag 题，差距不大）、
apt 静默缺件探测、异构模型 Challenger 的具体实现（现在只是提示层面）。

---

## 13. 度量：这套机制值不值得留（2026-12-24 已提交代码）

没有度量就没法回答"事实板到底省了什么"。历史复盘（2026-11-09）给的数字是
**多会话并发时同一动作重复执行 25%–70%**，现在把它做成可观测指标。

| 指标 | 含义 | 取数 |
| --- | --- | --- |
| `repeat_rate` | 重复动作率 = 被拦下的重复派工 / 全部派工尝试 | `blocked / (steps + blocked)` |
| `blocked_by` | 被拦原因分布：`coverage_taken`（覆盖键已测过）/ `duplicate_task`（同角色同任务） | 每次拒派追加一条 `blocked` 记录 |
| `verified_ratio` | 已核事实占比（证据存在或两路一致） | `verify` 行 |
| `repeated_facts` | 同一结论被不同步骤重复报告的条数 | 事实正文归一化后比对 |
| `reused_coverage_keys` | 被两个以上步骤复用过的覆盖键数 | step 的 `coverage_key` |
| `superseded` / `since_fact` / `challenge_needed` | 作废数 / 距上次新事实几步 / 是否需要挑战者 | `supersede` 行、`challenge_state()` |

出口两处（都不写提示词，避免污染上下文）：
- `GET /api/projects/{pid}` 多一个 `board` 字段（工作区里没有台账时返回全零）；
- run 收口时向时间线写一条日志：`事实板：N 步 / 已核 x%（…）/ 重复动作被拦 M（重复率 y%）/ …`。

**A/B 怎么用**：同一批题跑两遍，只切 `board_enabled`（L1）与 `campaign_multi_flag`（L2），
比较 `repeat_rate`、单位时间产出的事实数、以及最终 flag 数。`repeat_rate` 显著下降但 flag
数没变，说明拦的是无效重复；若 flag 数下降，说明拦过头了（把"该重试"也拦了）。

**验证**：新增 3 例度量用例（空台账 / 拦截计数与重复率算式 / 事实重复与覆盖键复用），
`test_board_step_contract.py` 共 24 例；全量 **2507 passed / 1 failed（本机环境侧 smoke）/ 22 skipped**。
（另有一次全量里 `exec/test_output_limits.py` 因机器内存压力偶发失败，单独与重跑都是绿的——非产品问题。）

---

## 14. 异构挑战者落地（2026-12-24 已提交代码）

muteki 的 Challenger 是**三个角色**之一：Decide（Pi 规划）/ Execute（每步新会话）/
**Challenger（≥6 步无进展 → `peek_step` 重读现场 → `supersede_fact` + 换异构 step）**。
L2 阶段我们只做到"提示层面"的挑战者；这一节把它做成真的模型调用。

| 机制 | 实现位置 | 行为 |
| --- | --- | --- |
| 触发 | `challenger.should_challenge()` | 事实板判定"连续 N 步无新事实"（`board_challenge_after`，默认 6）**且**同一段停滞只挑战一次（挑战行之后要再积累 N 步）；`mechanisms_profile` 非 all 时不跑 |
| 换脑子 | `challenger.pick_model()` | 优先级：`challenger_model` 显式配置 → `pi_role_models.challenger` → **在 `DEFAULT_MODEL_CHAIN` 里挑一个与主手不同的模型**（deepseek-flash ↔ deepseek-reasoner）→ 兜底沿用默认 |
| peek_step | `challenger.build_prompt()` | 只给台账：最近 N 步（角色/覆盖键/目标/结论 + 已核未核）、未作废事实、已排除死路、已用覆盖键。**不给对话历史** —— 这正是"没被前面的思路带偏"的来源 |
| 结论 | `challenger.parse_reply()` / `format_note()` | JSON：`verdict`（pivot / unblock / deadend / continue）、`reason`、`supersede[]`、`next_role`、`next_coverage_key`、`advice`；非法值一律按 `continue`（别乱换） |
| supersede_fact | `challenger.apply()` | **只退未核事实**（`board.fact_state()` 判 `verified`）。已核事实只能由 lead 显式 `delegate(supersedes=…)` 退——不许一次模型判断覆盖证据。结果落一条 `challenge` 行，投影里持续可见 |
| 并发 | `loop.py` gather | 与观察者、反驳者同批 `asyncio.ensure_future` + 一次 `gather`（总耗时 = max 而非 sum），取消路径一并覆盖 |

**顺手修掉的一个潜在错位**：`gather` 的结果分发里，反驳者分支缺 `_i += 1`——只有两个任务时
碰巧正确（`_i` 已被观察者推到 1），挂上第三个任务后挑战者会读到反驳者的结果。已补，
并在 `test_test9_defects_fixes.py` 里加了"每个模型任务都必须进 `_pending`"的断言。

**验证**：新增 `test_challenger.py` 14 例（触发门槛 / 新事实到来即停 / 同段只挑战一次 /
换模型选择 / peek 内容 / 解析容错 / 只退未核 / 开关 / 端到端落板 / 模型失败不抛 / 投影留存）；
全量 **2522 passed / 1 failed（本机环境侧 smoke）/ 22 skipped**，ruff 全绿。
（`exec/test_output_limits.py` 在整机 4GB/2 核满载时会偶发失败，单跑 47 例全绿——内存压力型用例，非产品问题。）

---

## 15. 离线消融报告：这些机制本来有活干吗（2026-12-24 已提交代码）

开关只在运行时起作用。跑完一轮之后，"如果关掉挑战者会少发生什么"没法直接回答——
而 2026-12-12 审计早就点过这个病：「不能证明是哪一条带来的」。
新增 `backend/ctfagent/board_ablation.py` 从**台账里反算**每个机制的边际作业量。

| 反算项 | 口径 | 为什么能从台账算出来 |
| --- | --- | --- |
| 覆盖键去重 | 同一 `coverage_key` 第 2 次及以后的使用 | 覆盖键写在 step 上，与开关无关 |
| 队列去重 | 同角色 + 同任务文本的重复派工 | 同上 |
| 引擎复核（未核） | 从没复核通过的事实数 | `verify` 行缺失即可知 |
| 引擎复核（证据缺失） | 声称的证据在工作区里不存在/为空 | 事实与文件系统对账 |
| 异构挑战者 | 按运行时同样的冷却规则数出的停滞窗口数 | `result.kind` 序列即可推 |

这些都是**上界**：说明"有机会干活"，不等于"一定涨分"。真正的收益仍要靠同一批题开/关两轮；
本报告的价值是①否掉"根本没有触发机会"的机制（不值得再加复杂度）②告诉你该重点看哪几轮。

```bash
python -m backend.ctfagent.board_ablation backend/data/workspaces/<pid>
python -m backend.ctfagent.board_ablation --root backend/data/workspaces --json --threshold 3
```

实测输出（构造的三题样本：正常推进 / 反复重试 / 谎报证据）：

```
题目                       步  事实  已核  拦  复算拦  挑战者  停滞窗
q1-tomcat                 2    2    1   0      0      0      0
q2-upload                 5    0    0   0      8      0      0
q3-liar                   1    1    0   0      0      0      0

合计：3 题 / 8 步 / 已核 1 / 重复动作率 0% / 挑战者 0 次
反算：覆盖键去重 ×4，队列去重 ×4，未核事实 ×2，证据缺失 ×1，停滞窗 ×0
结论：本来有活干的是 覆盖键去重 ×4、队列去重 ×4、引擎复核（未核事实）×2、
      引擎复核（证据缺失）×1；没触发的：异构挑战者。
```

（`--threshold 3` 时停滞窗变 ×1：q2 那 5 步重试正好是一个停滞窗口。）

**验证**：`test_board_ablation.py` 9 例（空台账 / 覆盖键与队列反算 / 停滞窗口冷却 /
证据缺失识别 / 结论措辞两态 / 目录下钻 / 表格与 JSON / CLI 默认根目录）；
全量 **2531 passed / 1 failed（本机环境侧 smoke）/ 22 skipped**，ruff 全绿。

---

## 16. 合成回放：长序列下会不会自激 / 误拦 / 越权 / 不收敛（2026-12-24 已提交代码）

单元测试证明"每一步逻辑对"，证明不了"连跑几十步之后还对"。这类系统翻车都在长序列效应上：
挑战者每回合都触发（模型调用翻倍 + 打断 lead）、覆盖键判定太紧把该重试的也拦掉、
挑战者退掉已核事实、campaign 永远不收工。

`backend/ctfagent/board_replay.py` 用**脚本化 worker 报告**驱动真实模块
（`tools.delegate` / `session._note_board_result` / `board.*` / `challenger.*` /
`objective.hard_stop_exempt`），把四个场景跑成时间线，并把这些坏形态做成 `invariants()`：

```bash
python -m backend.ctfagent.board_replay                 # 全部场景
python -m backend.ctfagent.board_replay stall --turns 30
python -m backend.ctfagent.board_replay --json          # 机器可读
```

| 场景 | 长什么样 | 期望 |
| --- | --- | --- |
| `healthy` | 每回合一个新维度、真写证据 | 0 拦截 / 0 挑战 / 拿满就停 |
| `stall` | 同一覆盖键反复重试 | 拦截生效、重复率 ~46%、挑战者每 6 步一次（不是每回合） |
| `liar` | 每回合都交 `FACT … 证据: loot/x.txt`，文件根本没写 | 挑战者必须发现并退掉未核结论 |
| `multiflag` | 2 面旗分两次到手 | 第 3 回合拿到第一面**不能**收工，第 8 回合拿满才停 |

实测（`--turns 12`）：`healthy` 5 步 / 已核 5 / 拦截 0 / 挑战 0；`stall` 拦截 11、重复率 46%、
挑战间隔 `[6, 6]`；`liar` 挑战 2 次、每次退掉 2 条未核结论；`multiflag` 停在回合 8（2/2）。
五条不变量全 PASS。

**回放当场发现并修掉的两个真问题**：

1. **`liar` 场景挑战者永远不触发**：worker 每回合都交 FACT，`since_fact` 恒为 0 —— 我们就这样
   攒了一串没人核过的结论。修法不是简单改成"距上次已核事实的步数"（那会让正常但懒得写证据的
   运行每 6 步被插话一次），而是新增 `unproven_streak`：**只有"声称有证据、证据却对不上"的
   事实才计数**，没写证据的普通结论不惩罚。
2. **回放污染全局**：`simulate()` 临时替换 `tools.emit` 却没还原，把同进程里 flag 相关的一批
   用例打红（14 个）。已改为 `try/finally` 还原，并加了一条"回放后 `tools.emit` 必须是原对象"
   的回归用例。

**验证**：新增 `test_board_replay.py` 10 例（四场景不变量 + campaign 开关回滚 + 长跑台账有界 +
未知场景 + CLI JSON + emit 还原 + `unproven_streak` 单元）；全量 **2542 passed / 1 failed
（本机环境侧 smoke）/ 22 skipped**，ruff 全绿。

## 17. 选题准入打分：8 小时该把 40 分钟给谁（2026-12-24 已提交代码）

### 17.1 原来缺的是什么

`benchmark.schedule_fill_ids` 是**字典序**，不是分数：覆盖期先开没跑过的 → 覆盖完
先续啃 → 同档内多旗优先 → 先易后难。每级只能比较一个维度，没地方权衡。

而 8h / 3 车道 / 50 题的真实决策是「空槽出现了，这 40 分钟给哪道题」。muteki
（v2 榜首满分）写成准入打分：`near_solve +500`、`difficulty_priority = 90 − 45·d`、
`recent_failure −50`、`dry_defer_waves = 4`。

### 17.2 我们怎么接的

新模块 `engine/admission.py`（纯函数，不读 settings、不碰库）：

```
分数 = [90 − 45·d]            # difficulty_first 关掉时不计
     + 500 · progress/flags    # 接近拿下；旗总数未知时按 0.5
     + 12 · (flags − 1)        # 多旗
     − 50 · min(dry, 2)        # 干跑（有 attempts、没旗）
```

**桶结构一个字没动**：`schedule_fill_ids` 仍然先决定"覆盖期只开没跑过的"，打分只
重排桶内顺序（`scored=True`）。所以 fresh 题不可能被 at-near-solve 的题饿死 ——
这是 2026-12-12 审计 §11 的硬结论，不能让新机制推翻。

三个诚实说明：
- `dry_defer_waves=4` 的**波次**我们做不到：调度器没有波次计数器，只有 `attempts` /
  `progress`，所以用"每次干跑扣一档、最多两档"近似，并在模块头写清不是等价物。
- 默认**关**（`CTF_AGENT_ADMISSION_SCORED=false`）：开着会改变选题顺序，而干净基线
  还没跑过。这与 `eval_profile` 的自律同一条 —— 先有可比基线，再换旋钮。
- 旗数未知时按 0.5：既不当"没进展"，也不当"马上拿下"。

### 17.3 顺手挖出一个真 bug（比新功能更重要）

实盘调用点（`benchmark.py` 约 3005 行）构造 `cand_meta` 时**只带 `id` /
`unique_code` / `focus_rank` / `total_score`，没有 `config`**。而
`schedule_fill_ids._difficulty_rank` 读的正是 `s["config"]["difficulty"]` —— 于是：

> **`benchmark_difficulty_first=True`（默认开）在实盘里从来没生效过**，
> 只有直接传完整题目 dict 的单元测试能看见它。

这就是"机制看着开着、其实空转"的典型样本：消融报告能看出"没拦住"，但看不出
"键读错了"。已修（`cand_meta` 带 `config`），并加了一条回归用例：同一批候选题，
带 `config` 时 easy 在前，剥掉 `config` 时退回题号顺序（旧 bug 的样子）。

同时把覆盖桶的准入条件从"attempts ≤ 0"收紧成"attempts ≤ 0 **且** progress ≤ 0"：
有进展的题被算成没跑过，本身就不自洽，打分一开就会挤掉真正的 fresh 题。

### 17.4 验证

- 新增 `engine/test_admission.py` 16 例：分数本体 7（难度/接近拿下压过难度差/未知
  旗数 0.5/干跑封顶/拿到旗不罚/多旗只算额外）、排序渲染 CLI 4、调度器接线 5
  （关掉时逐项等于旧行为、覆盖期不参与竞争、续啃桶内 near-2of3 第一、`cand_meta`
  回归、默认关）。
- 全量 **2570 passed / 2 failed（均为本机环境侧已知项）/ 22 skipped**，ruff 全绿。
  （注：`pytest --tb=no` 才能跑完 —— 9.2 带源码回溯时报 `AST constructor recursion
  depth mismatch` 的 INTERNALERROR，与代码无关。）

### 17.5 还差的

- **`near_solve` 现在还只看"已交旗数"**，看不到"链子推进到第几跳"（muteki 的 deepchain）。
  真正的准入应该知道"这道题已经打到第二跳、主机已拿下"，我们现在只有旗数这一个粗信号。
- **干跑判据也只有"本轮有没有涨旗"**，区分不出"换了方向再试"和"原地重复"（那属于事实板
  `coverage_key` 的地盘，两个信号还没打通）。
- **apt 静默缺件**仍未动：容器里 `apt-get install` 失败时工具链缺件，跑完才发现。
## 18. apt 静默缺件：缺件要在开跑前就是"事实"（2026-12-24 已提交代码）

### 18.1 问题的形状

`Dockerfile` 里六十来个包都是这么装的：

```sh
apt-get install -y --no-install-recommends "$p" || echo "[docker] skip $p"
```

这是**对的**（源里没有某个包不该让镜像构建失败），但它把缺件留在了构建日志里。
跑起来之后没人知道，于是缺件在最坏的时机被"发现"：

- 打到一半 `gdb: command not found`，利用链断在调试环节；
- 更贵的一种：写了一发依赖 `checksec`/`patchelf` 的 payload，跑到远端才发现本地没有；
- 最隐蔽的一种：`command not found` 被当成**题目线索**（`env_integrity` 就是为此存在的），
  于是一道 `objdump` 就能解决的题，被记成"这环境有问题"。

`tools/preflight.sh` 早就有清单，但它是**一个工具** —— 模型得先想起去跑它。
机制要生效，不能靠"记得用"。

### 18.2 落地的三处

1. **`engine/toolchain.py`**：115 条探针（二进制 + python 模块），分三类结果 ——
   `ok` / `missing`（探不到）/ `build_skipped`（构建期就被源跳过）。
   后者与前者的区别很重要：**重装没意义**，模型不该在上面浪费时间。
   探测有 TTL 缓存（默认 300s），`refresh()` 对付"刚装完"。
2. **构建期落盘**：Dockerfile 的 `|| echo skip` 改成
   `|| { echo "$p" >> /opt/ctf-agent/toolchain_skips.txt; echo skip; }`。
   运行时读这个文件 —— 构建日志里的"静默"变成运行时的可读事实。
3. **三处可见**：启动日志一行（`工具链缺件 95/115：…`）、系统提示最后一段
   （缺件名 + "别把 command not found 当线索"的纪律）、控制台事实板底部（含「重探」）。

### 18.3 两个刻意的设计

- **包名 ≠ 命令名**是这里最容易踩的坑，也正是"静默"的来源，表里逐条写死：
  `netcat-traditional`→`nc`、`radare2`→`r2`、`openjdk-17-jdk-headless`→`java`、
  `zbar-tools`→`zbarimg`、`libimage-exiftool-perl`→`exiftool`、`snmp`→`snmpwalk`、
  `openssh-client`→`ssh`、`krb5-user`→`kinit`、`nfs-common`→`mount.nfs`……
  **并由测试对着 Dockerfile 的包清单做漂移检查**：Dockerfile 加了包而表里没跟上，测试直接红。
- **提示词只在缺件时才追加**：全齐时 `brief()` 返回空串，系统提示一个字符都不多；
  A/B 比对时差异只在这一段的有没有。缺件段是最小事实（名字 + 纪律），不塞安装命令
  —— 那属于 CLI 的 `--hint` 与控制台。

### 18.4 验证

- 新增 `engine/test_toolchain.py` 15 例：三分类、分组、`brief` 空/截断/纪律句、
  `install_hint` 按包名而非命令名、跳过文件解析、缓存与 `refresh`、启动行文案、
  CLI JSON + rc、**Dockerfile 漂移闸**、**Dockerfile 落盘闸**、系统提示注入三态
  （缺件有 / 齐备无 / 开关关）。
- `api/test_board_routes.py` 增 2 例：`/api/env/toolchain` 的字段与 `?refresh=1`。
- 全量 **2587 passed / 2 failed（本机环境侧已知项）/ 22 skipped**，ruff 全绿，前端构建通过。
- 本机实跑：`工具链缺件 95/115`（这个沙箱只有 git/gcc/python 一类基础件，
  正好演示了"缺件是常态，静默才是问题"）。

### 18.5 还差的

- **只探"在不在"，不探"能不能用"**：`nmap` 在 PATH 里但动态库坏了，这里判 ok。
  真正的体检要跑一次 `--version` 并看退出码 —— 但那会让启动慢下来，得异步做。
- **`bash tools/preflight.sh --fix` 的自动安装没接进来**：现在是"告诉你缺什么"，
  还不是"缺什么补什么"。无 root 的环境里这一步要用户决策，所以刻意留给人。
- 缺件清单目前**不进 A/B 数据**：应该作为协变量落进每题的事件里，否则两轮分数差异
  可能只是"这轮刚好缺件少"。
## 19. 从「在不在」到「能不能用」：探版验证（2026-12-24 已提交代码）

### 19.1 为什么 §18 还不够

§18 只回答"PATH 里有没有这个文件"。更阴的一种缺件是**文件在、跑不起来**：

- 动态库被换掉/缺依赖 → `error while loading shared libraries: libr2.so`；
- 二进制是别的架构 → `cannot execute binary file` / `exec format error`；
- 权限被剥 → `permission denied`。

这类报错**长得不像缺件**。模型看到 `r2` 报错，很容易理解成"r2 说这个文件不是 ELF"，
于是把一段工具故障当成题目反馈写进事实板。前 18 节的所有机制（复核、挑战者、消融）
都没法纠正它 —— 它们复核的是"结论有没有证据"，不是"工具是不是真的能跑"。

### 19.2 做法

1. **只验能安全探版的那批**（`VERIFY_ARGS`，30 条）：`gdb --version`、`ffuf -V`、
   `mysql --version`…… 都是不联网、不初始化数据、不等 stdin 的。没进表的探针
   只做存在性检查 —— 宁可少说，也不要因为某个工具 `--version` 退出码非 0 就误报它坏了。
2. **判据两条**：退出码非 0 **或** 输出里出现加载/权限类特征串
   （`error while loading shared libraries`、`symbol lookup error`、`exec format error`…）。
   超时也算坏件（`探版失败（TimeoutError）`）。
3. **不拖慢启动**：验证是子进程级的活，`background_verify()` 走 `asyncio.to_thread`
   丢后台。启动日志先打缺件行，验完再补一行：

   ```
   [startup] 工具链验证：验过 9 项（21 项没装，见缺件） 用时 0.03s，全部正常
   ```

   本机实测 0.03s；满配机器最坏 30 × 1.5s，仍在后台线程里，服务不等它。
4. **三分类变四分类**：`ok` / `missing` / `build_skipped` / **`broken`**，
   `broken` 在系统提示里单独一句："装了但跑不起来（动态库/权限，**别当工具出错**）"。

### 19.3 一个自己踩的坑（写下来免得再踩）

第一版用 `asyncio.create_task()` 起后台任务、**不保留返回值**，结果验证一次都没跑 ——
`create_task` 的返回值只被事件循环弱引用，没人持有就会被 GC 掉，表现就是日志里
"少了一行"，没有任何报错。已改成模块级 `_BG_TASKS` 集合持强引用 + `add_done_callback`
清理。**"写了后台任务"不等于"后台任务跑了"，这行日志现在就是它的验收标准。**

### 19.4 验证

- `engine/test_toolchain.py` 增至 22 例：新增 7 例覆盖非 0 退出码、rc=0 但动态库报错、
  未安装跳过、超时、只验精选集（不在表里的不误报）、`brief`/`log_line` 的坏件段、
  `verify_line` 区分"验过且全好"与"没验"。
- `api/test_board_routes.py` 增 1 例：接口把 `broken` 与 `missing` 分开返回。
- 控制台事实板底部新增一行红字：`装了但跑不起来（重装没用，要修库/权限）：nmap（启动失败：…）`。
- CLI 加 `--verify`；全量 **2596 passed / 1 failed（本机环境侧已知项）/ 22 skipped**，
  ruff 全绿，前端构建通过。

### 19.5 还差的

- **破件不会自动修**：现在只报。修法（重装包、`apt-get --reinstall`、改 `LD_LIBRARY_PATH`）
  需要 root 判断，留给人。
- **不验"能干活"**：`sqlmap --version` 好不代表它能连目标。真正的检查要打一次靶，
  那属于题内行为，不该在启动时做。
- **破件不进 A/B 数据**：与 §18.5 同一条 —— 缺件/破件目前是启动日志与控制台可见，
  还没作为协变量落进每题事件。要做就在每轮收口时把这两行一起快照。
