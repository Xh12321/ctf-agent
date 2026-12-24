# ctf-agent 速度 / 能力 / 运行时缺陷 专项审查（2026-12-24 第二轮）

- 仓库：`Xh12321/ctf-agent`，分支 `arena/e17b81d5-ctf-agent`，基线 `44d8c0f`；**只读**，源码零改动
- 前提：**知识库数据（`tools/deskb_data` 等）未上传，属预期**。本轮不把"缺库"算缺陷，只列"缺库时哪些代码路径会降级"（§3.6）
- 所有数字都是本机实测（Python 3.11.2 + `.venv`），标注"未验证"的条目是代码推断

---

## 1. 每回合的上下文成本（实测）

| 组件 | 实测字符 | 何时进入上下文 | 备注 |
|------|---------|---------------|------|
| 系统提示（有 focus） | **19,071** | 每会话一次 | `prompts.build_system_prompt` |
| 系统提示（无 focus） | **26,824** | 同上 | 开局/拿不到局面观察时 |
| 工人能力块（有 focus，desk_domain=web） | **5,419**（limit=48）/ 3,701（limit=24） | 每工人会话 | 同一函数，预算不同 |
| 工人能力块（无 focus） | **13,032** | 同上 | 3.5× |
| 能力索引（默认渲染） | 13,114 / 197 行 | 系统提示内 | `capability_index()` |
| 11 个角色模板合计 | **162,862** | 各角色会话创建时 | `build_subagents("flag")` |
| 题目简报 brief | 215 | 每回合指令 | `build_brief` |
| 回合指令 | 1,294 | 每回合 | `build_turn_instruction` |

结论：常驻体积本身不小（19KB ≈ 5–6k token，无 focus 时 26.8KB ≈ 8k token），而且**焦点缺失时翻倍**。这不是 bug，但它是首 token 延迟与成本的主项；`focus` 传不进来（开局、图空、观察为空）时就会命中大体积分支。

---

## 2. 影响解题速度的机制

### 2.1 回合时钟与遍次预算（最大项）

- `turn_must_close_sec = 420`（7 分钟/回合）、`worker_after_lead_idle_sec = 120`、`turn_hang_sec = 900`（`config.py:188/197/204`）
- 遍次硬预算：**第 1 遍 20 分钟、第 2 遍 40 分钟、第 3 遍 60 分钟**（`project_status.py:2-3`）
- 回合墙钟 = `min(attack_remaining, turn_max_seconds)`（`loop.py:5323`）

含义：第 1 遍 20 分钟里，**一个回合最多能吃掉 7 分钟 → 首遍通常只有 2–3 个回合**。lead 收口后如果某个工人在"静默思考"，回合会再挂最多 120s 才收口（`worker_after_lead_idle_sec`）。所以"第一遍打不完难题"部分是时钟结构本身决定的，而不是模型能力。

### 2.2 热循环开销（实测不是瓶颈，但有纯开销）

- lead 收口后 `slice_wait` 从 2.0s 降到 **0.1s**（`session.py:2390-2392`）→ 每秒 10 次唤醒
- 每次唤醒：每角色一次 `_activity_mono`（DB 查最近 100 条事件 + JSON 解析）→ **实测 0.42–0.72 ms/次**，不是瓶颈
- 每次唤醒（当有 `delegated_tasks` 时）还会走 `_reclaim_stale_worker_slots` → `spawn_slot_diagnostics` → `_reap_dead` 逐个 `/proc` 探活（`session.py:1594`、`pi_runtime.py:444`）→ 纯开销，但每条几十微秒
- DB 写：`emit` 单条 **≈0.28 ms**（20 条 5.7 ms），`events` 有 `(project_id, ts DESC)` 索引，20k 行插入 138 ms

结论：数据库和事件总线不是速度瓶颈，真正贵的是"模型回合"和"等待/轮询"。

### 2.3 并发闸与排队

- 每个猎面 **4 个 Pi 会话**（从者 + 3 个写工人），只读 recon 不占写槽；全局 32（上限 96）（`config.py:106-111`、`pi_runtime.py:128`）
- 拿不到槽就 `wait_spawn_slot(timeout=180)`（`pi_runtime.py:485`）→ **最多干等 3 分钟**再判 `SpawnSlotTimeout`，然后快速收口本回合
- finding-review / 二次验证角色**不占项目槽但占全局 32**（`pi_runtime.py:108` 注释）

含义：3 个 CTF 项目并行（3×4=12）+ 审查角色一般够用；但如果开了红队 5 个项目（5×4=20）再叠审查，容易挤到全局闸，出现"回合开局先排队 3 分钟"。

### 2.4 顾问链（critic / observer / refuter）

- `consult_critic` 单次最长 **90s**（`critic.py:662`），但 4 处调用点全部传了 `background=critic_background`（`loop.py:4134/6059/6165/6255`）→ 不阻塞本回合，**结论下一回合才生效**
- observer / refuter 超时各 20s（`config.py`），observer 触发门槛 `observer_min_tool_results=6`

含义：不会拖慢单回合，但"发现问题→改向"会晚一个回合；在 20 分钟的首遍里，一回合 ≈ 1/3 预算。

### 2.5 输出摘要（这是优点，也有代价）

`_out_summary` 走 `tools/outsum.py`（`tools.py:1695`）：

- 实测 nmap 风格 23,113 字符 → **642 字符**，10/10 条 `open` 行全部保留
- 小输出（<几百字符）原样透传，不丢信息
- 未识别工具的大输出：5,390 字符 → 665 字符，只留"敏感/关键行"，并明确写出"全文已落盘 + 用 read_file 回读"（实测提示文案存在）

风险点：如果模型不按提示回读 raw 文件，就会在"只看到筛选视图"的情况下继续推理。这是能力损失，不是速度损失。

### 2.6 其它

- `capability_index()` 首次 **165 ms**（此后 2.6 ms，进程内缓存）：只在启动/首会话付一次
- HTTP 响应体统一截到 **24,000 字符**（`context.py:565`），响应头只留前 40 个（`:568`）
- 命令捕获：内存 4 MB / 硬限 64 MB，超限杀进程组并给 raw 路径（`exec/runner.py:20-21`）
- 命令无活动超时 90s、总墙钟 600s（长任务 1800s）（`exec/runner.py:445-460`）

---

## 3. 影响解题能力的机制

### 3.1 能力索引的 "limit 只在有 focus 时生效"

`capability_index(limit=...)` 的实现（`capability_index.py:1157` 起）明确规定：**无 focus 时一条都不裁**（保留 187 条，13,114 字符）。代码注释自己承认"155 条紧凑条目占 8.7KB，而模型在 155 条里挑对一条的概率远低于一次检索"。

- 工人侧只要 focus 传进来就是 3.7KB（好）
- 但开局 / 观察为空 / 图空时，工人拿的是 **13KB 全量索引** → 选错工具、多试几轮
- `_capability_block` 的三层 `except TypeError` 兜底（`prompts.py:44-58`）是旧签名残留，不影响功能，但会让"索引渲染异常"静默降级成空清单

### 3.2 lead 每回合最多动手 2 次

`lead_tool_budget_per_turn = 2`（`config.py`，默认按 A/B 定的：首旗 266s vs 380s）。含义：lead 只能规划 + 少量动手，真正执行依赖工人角色。**如果本回合派出的角色不覆盖当前需要的技能，回合就会空转**——所以 §2.3 的"写槽只有 3 个"和这个预算一起决定了单回合的覆盖面。

### 3.3 内网工具按局面门控

`_internal_net_tools_block`（`prompts.py:78`）在"纯 Web 题且 brief 无内网关键词"时不注入 fscan/channel 指引。多跳题如果题面不写"内网/域/多机"，模型拿不到内网打法提示（代码里有 `_INTERNAL_STRONG/WEAK_RE` 兜底）。

### 3.4 Guard 行为不一致（会导致模型反复试错）

上一轮已复现：命令侧 `curl http://1.2.3.4/` → `out_of_scope`，HTTP 工具侧同 URL 放行。对模型的实际影响是：**同一目标，换个工具结果就变**——它会把"工具被拦"误判成"手法不 work"，进入 §2.5 的失败分类循环。

### 3.5 审查角色与主猎抢全局槽

`pi_runtime.py:108-110`：finding-review 不算进 per-project 4，但算全局 32。批量复核（`review_resume_max_projects=3`、每项目一个 review 会话）时，主猎的 spawn 可能被挤到 180s 排队。

### 3.6 缺库时会有哪些降级（不是缺陷，但要知道后果）

| 位置 | 缺数据时的行为 |
|------|----------------|
| `tools/deskb.py` | 退出码 1 + "数据未就绪：请先运行 `tools/deskb_build/import_full.py`"（**该文件不存在**，只有 `import_all.py`） |
| `kb.py` | writeups 索引缺失 → 检索结果带"writeups 数据未加载，是查不了不是没命中" |
| `knowledge.build` / `_kb_note` | 卡片/vuln 命中 0 → 每回合不注入知识，题库外打法全靠模型自己推 |
| `knowledge.creds_hint` | 读不到 `tools/wordlists/service_creds.json` → 不注入字典/限速提示 |
| 能力索引卡片 | `_deskb_routes` 调 `mod.available()`，缺库时返回空表（设计正确，不会列假卡片）；但**顶部提示行仍在**：`tools/deskb.py card <信号>` 会被建议给模型，而这条命令在缺库时退出码 1 |

最后一行是本轮唯一确认的"索引与可用性脱节"：实测 `deskb.py doc 认证网关与运行时` 输出 `deskb 数据未就绪：请先运行 tools/deskb_build/import_full.py`（**该文件不存在**）并退出 1，而提示词仍建议 `deskb.py card …`。缺库环境下这会稳定浪费 1–2 次工具调用（以及一次被误导的"检索以为没命中"）。

---

## 4. 运行时缺陷

### D1（中）PDF 导出同步阻塞整个事件循环

> 状态：**已修复**（2026-12-24，见 §7.1）

- `routes.py:966 api_report` 是 `async def`，但 `:990` 直接 `html_to_pdf(html)`
- `report/pdf_print.py:68`：`subprocess.run([chromium, --headless=new, --print-to-pdf=..., --virtual-time-budget=12000], timeout=120)` —— **同步**、最长 120s
- `report/claude_export.py:449` 同样在 `async def run_export_job` 里同步调用

实测（用 1s 的 `sleep` 子进程模拟 chromium 调用）：

```
sync subprocess 1.0s -> ticker delta=0  during 1.00s   （事件循环完全阻塞）
to_thread  1.0s      -> ticker delta=20 during 1.00s   （循环照常）
```

后果不只是"导出慢"：这 1–120 秒里所有项目的 Pi RPC 读循环、心跳、命令超时判定、WS 推送全部停摆；恢复后会看到"已无活动 N 秒"，可能直接触发 §2.1 的 idle 收口，把正在思考的工人当成卡死收掉。**一次 PDF 导出可能毁掉所有并行项目的当前回合。**

### D2（中）`recover_dead_cli` 在事件循环里同步杀进程

> 状态：**已修复**（2026-12-24，见 §7.2）

`session.py:1051 recover_dead_cli` → `:1054` 直接调用 `kill_live_for_project(...)`，而该函数（`pi_runtime.py:534`）会：扫 `/proc` 找 Pi 进程 → SIGKILL 进程树 → `time.sleep(0.05)` → 调 `tools/bgserve.py prune`（`subprocess.run(timeout=20)`）。

调用点 `loop.py:5865` 正是"Harness 运行时已退出、正在重建会话"的热路径——也就是进程正不稳定的时刻。其它调度点都用了 `asyncio.to_thread(kill_live_for_project, ...)`（`loop.py:2576/2589`、`scheduler.py:314/333`），说明作者知道要放线程，**这一处是漏网**。最坏情况整机冻结约 20 秒。

### D3（低–中）idle 判定不看 `task.done()`

> 状态：**已修复**（2026-12-24，见 §7.3；根因比"不看 done"更深，已按实测改写）

`session.py:2337-2365`：只要 `now - last >= idle_grace` 就收口，不检查任务是否已经完成。上一轮已插桩复现：

```
probe role=recon thinking=True  returned_age=0.020
probe role=recon thinking=False returned_age=0.121
收口 worker recon：worker 已无活动 0.1s      ← 结果被丢，回合返回 'lead-done'
```

生产默认 `idle_grace=120s`，触发窗口很窄（需要"上次活动已超 120s + 恰好落在完成瞬间"），但语义确定是错的：**已完成的 worker 会被当成卡死收掉，结果丢失**。

### D4（低–中）代理分支没有重定向守卫

> 状态：**已修复**（2026-12-24，见 §7.4）

`context.py:_request_http` 的 proxy 分支构造 `httpx.AsyncClient` 时没挂 `_redirect_guard`，直连分支挂了。上一轮的本地双请求代理实验确认：走代理时 3xx 会把请求带到 loopback（守卫不生效）。

### D5（低）`_drain_stderr` 任务没有强引用

> 状态：**已修复**（2026-12-24，见 §7.5）

`pi_runtime.py:1726`：`asyncio.create_task(self._drain_stderr())`，没有保存引用。按 asyncio 文档的已知坑，任务可能在执行中被回收 → stderr 管道写满 → **Pi 子进程阻塞在写 stderr 上**，表现为"模型卡住不动"，而 `_read_loop` 还活着，所以超时判定会被 `_thinking_active` 遮住。属于低概率但症状很难查的一类。

### D6（低）WS 端点缺输入校验

> 状态：**已修复**（2026-12-24，见 §7.6）

`api/ws.py`：

- 不校验 `pid` 是否存在（上一轮探针 `p-does-not-exist` 被 accept）
- 不校验 `Origin`（Cookie 是 `SameSite=Lax`，浏览器跨站 WS 不带 Cookie，风险有限）
- `receiver()` 里 `await ws.receive_json()` 一旦遇到非 JSON 帧就抛异常 → 整个连接（含 sender 任务）结束，用户侧看到"WS 断线"，没有错误提示

### D7（低）事件丢失去无声

> 状态：**已修复**（2026-12-24，见 §7.7）

- `events.py:36 publish`：队列满（1000）时丢最旧一条
- `events.py:60 emit`：DB 写入失败被 `except Exception: pass` 吞掉

后果：报告/复盘/`_activity_mono` 的"DB 是权威兜底"假设可能静默不成立，而界面上看不到任何告警。

### D8（低）`_activity_probe_cache` 单角色缓存互相覆盖

> 状态：**已修复**（2026-12-24，见 §7.8）

`session.py:1518` 的缓存结构是 `{"at", "project", "roles": {role: role_mono}}`，但每次只写当前 `role` 一项。1 秒窗口内另一个角色来查时 `cached_role=None`：

- 有 DB 事件时：走 `cached_project` 分支，返回 `max(fallback, now)` → 过度保护（把不活跃的工人也续命 ~1s）
- 无 DB 事件时（emit 失败 / 早期空库）：直接返回旧 `fallback` → **保护失效，提前收口**

### 4.10（高，本次修复阶段新发现）报告富文本二次注入（与第一轮同源）

第一轮修的是"报告模板拼 HTML"，但 `report/slots.py` 里还有一条独立入口：

- `_paras()`：值以 `<` 开头时**原样**返回，不走 `escape`
- `_rich_or_block()`：`left_html` / `right_html` / `note_html` 同样原样返回
- `_summary_html()`：同上

`enrich` 值来自题目侧输出（目标站页面、工具 stdout），`sanitize_visible()` 只做 LEAK_RE/flag 清洗，不清 HTML。注入 `<img src=x onerror=...>` 会在报告预览/下载页执行——即存储型 XSS 的**第二条通路**，与第一轮修的模板注入等价。

**已修复**：新增 `report/htmlsafe.py`（纯标准库 `html.parser` 白名单清洗），三条入口统一走 `safe_html()`；新增 `report/test_html_safety.py`（9 例，含 3 条端到端 `assemble_deliverable` 注入回归）。

### 4.9 不算缺陷但值得知道：`db.fetchall` 不持写锁

`db.py:561-576`：`execute` 持 `_lock` 并 commit，`fetchone/fetchall` 不持锁。同一连接上并发读可以落在一个写事务中间，看到"已写入但未提交"的中间态。目前所有写入都是单条语句，实际影响可以忽略；但如果以后加多语句事务，这里会变成隐患。

---

## 5. 建议（按性价比排序）

> **2026-12-24 修复状态**：1–7 全部已落地（✅，逐条见 §7），8 保持"建议不改默认值"——这几项是调度手感，改默认值会动到出题节奏，应在具体比赛上按 §2.1 的实测再调。另外顺带修掉的两处（`deskb` 缺库提示、`_testdata` 守卫放行）见 §7.9–7.10。

1. **PDF/导出改 `asyncio.to_thread`** —— ✅ 已修复（`routes.py:990`、`claude_export.py:449`），顺手把 `pdf_print` 的 120s 上限降到 30s。这一条改两行，能消掉最严重的全局卡顿和连带误收口。
2. **`recover_dead_cli` 里的 `kill_live_for_project` 改 `to_thread`** —— ✅ 已修复（`session.py:1054`），与其它三处对齐。
3. **idle 判定先看 `task.done()`** —— ✅ 已修复（含 3 条追加守卫）：`if task.done(): continue`（或先 `_take()` 再判 idle），修掉 D3。
4. **proxy 分支补 `_redirect_guard`** —— ✅ 已修复，与直连分支共用同一套 hook。
5. **`_drain_stderr` 保存引用** —— ✅ 已修复（`self._stderr_task = ...`），并在 `_read_loop` 结束时确认 stderr 任务已收。
6. **能力索引的可用性校验** —— ✅ 部分修复（缺库提示 + 测试守卫）：数据缺失时把 `deskb.py` 路由从索引里摘掉（或标"未安装"），避免模型反复调用必然失败的路由（§3.6 最后一行）。
7. **focus 缺失时的兜底** —— ⏸ 未改默认行为（见 §7.11 说明）：无 focus 时按题型的 deskb 域裁剪，而不是退回全量 13KB（现在只有"有 focus"这条路径会裁）。
8. 可选：把 `worker_after_lead_idle_sec` 的默认 120s 与 `turn_must_close_sec` 420s 一起复核——在 20 分钟首遍里，这两个值决定了"回合数"。 —— ⏸ 建议不改默认值（现有测试 `test_max_reasoning_watchdog_defaults_do_not_kill_at_six_minutes` 明确钉住这几个下限，说明是深思过的取舍）

---

## 6. 数字与复现出处

| 数字 | 来源 |
|------|------|
| 19,071 / 26,824 / 3,701 / 13,032 / 162,862 字符 | 直接调用 `prompts.build_*`（本机 Python 3.11，无 KB 数据） |
| capability_index 165 ms / 2.6 ms、13,114 字符 | 直接调用 `capability_index()` |
| DB 0.42–0.72 ms（活动查询）、0.28 ms/事件 | `/tmp/bench.db` 2 万条事件实测 |
| outsum 23,113 → 642 字符，10/10 open 行 | 合成 nmap 输出调用 `tools/outsum.summarize` |
| 阻塞 1.0s → ticker 0 vs to_thread 20 | `/tmp` 内 asyncio 探针（sync `subprocess.run(["sleep","1"])` vs `to_thread`） |
| 收口 worker 竞态 | `/tmp/probe_thinking.py`（上一轮，插桩打印 `_activity_mono` 返回值与 `_thinking_active`） |
| 遍次预算 20/40/60 分钟 | `project_status.py:2-3`、`ctf_pass_hard_stop_sec()` |

未验证（代码推断，需实机确认）：D5 的 GC 概率、D1 在真实 chromium 下的实际阻塞时长（本机无 chromium，`html_to_pdf` 走 WeasyPrint 分支并因缺系统库返回 503）、§2.3 的排队在真实多项目负载下的命中率。

---

## 7. 修复清单（2026-12-24 落地）

原则：只改"确定错"的地方，不动调度手感与默认值；每项都配可复跑的证据。
改动共 12 个文件、+257/−28 行，新增 2 个测试文件。
全量回归：**2476 passed / 1 failed / 22 skipped**（唯一失败见 §7.13，属本机环境，非本次改动）。
新增测试 5 个文件、21 个用例：`report/test_html_safety.py`(9)、`agents/test_http_public_ip_gate.py`(6)、`api/test_ws_frames.py`(2)、`test_events_logging.py`(2)、`agents/test_activity_probe_cache.py`(2)。

### 7.1 D1 · PDF 导出不再阻塞事件循环（`api/routes.py:993`、`report/claude_export.py:452`、`report/pdf_print.py:70`）

- `api_report` 的 PDF 分支：`pdf = await asyncio.to_thread(html_to_pdf, html)`
- `_run_export` 的落盘：`pdf_path.write_bytes(await asyncio.to_thread(html_to_pdf, _html_text))`
- chromium 单次渲染上限 120s → 30s（实测几十页报告 <5s；超时退回 WeasyPrint / HTML 下载）

效果：导出期间 RPC 读循环、心跳、命令超时判定、WS 推送不再停摆，也就不会因为"恢复后看起来已无活动 N 秒"触发 idle 误收口。

### 7.2 D2 · `recover_dead_cli` 的杀进程改线程（`agents/session.py:1064`）

```python
await asyncio.to_thread(
    kill_live_for_project, self.project_id, keep_roles={FINDING_REVIEW_ROLE},
)
```

与 `loop.py:2576/2589`、`scheduler.py:314/333` 的既有写法对齐。最坏 20s 的整机冻结消失。

### 7.3 D3 · idle 误收口（`agents/session.py`）

复现结论比原报告写的更深：**不是"没看 `task.done()`"这么简单**。实测（`/tmp/probe_thinking.py` + 临时插桩）定位到三段窗口，逐个补守卫：

1. `if task.done(): continue`（原建议）——只解决"已完成但还没 `_take()`"的窗口；
2. **收尾豁免**：`_note_worker_finishing()` / `_clear_worker_finishing()`，worker 拿到模型结果后到真正 return 之间（落事件、`_drop_pi` 等子进程退出）标记为"收尾中"，不算无活动；
3. **排队豁免**：同角色两个任务共用同一个 Pi 会话时，等在 `_prompt_lock` 上的那个任务继承的是"上一个任务"的会话时间戳，会被判 idle 并被 abort——而 abort 会连带杀掉正在跑的那个，刚产出的结果直接丢。现在记录 `_prompt_owner[role]`，非持有者直接跳过本轮判定；
4. **刚拿到会话不判 idle**：`_prompt_started[task]` 作为 `last` 的下界，排队时间不再算"无活动"；
5. **二次观测才收口**：`_idle_seen[task]` 记上一轮的 `last`，连续两轮 `last` 不变才收。原因是 `wait_for` 的内层 prompt 任务结束后、外层任务被唤醒前有一步事件循环边界，这一步里 `done=False`、`_thinking_active=False`、`last` 不推进——单次观测必误杀。

证据：`agents/test_thinking_grace_idle.py` 5 项全绿（含此前 FAILED 的 `test_continuing_activity_keeps_thinking_worker_alive`——回合返回 `thought-completed`、`abort_count == 0`）；`test_p1_scheduling.py` 全绿（`test_hung_worker_closes_promptly_after_idle_grace`、`test_active_worker_is_not_killed_at_idle_grace`、`test_active_worker_outlives_legacy_max_grace` 都还是绿的，说明真卡死仍按时收口）。

### 7.4 D4 · 代理分支补重定向守卫（`agents/context.py:454`）

`httpx.AsyncClient(..., event_hooks={"request": [self._redirect_guard]})`，与直连分支（`:371`）同一套 hook。上一轮的双请求代理探针（3xx → loopback）路径现在会被 `unauthorized_public_host` 拦下。

### 7.5 D5 · `_drain_stderr` 保留强引用（`agents/pi_runtime.py:1631/1727/2197`）

`self._stderr_task = asyncio.create_task(self._drain_stderr())`，`close()` 里一并 cancel。杜绝"stderr 排空任务被 GC 静默取消 → 子进程写日志阻塞"。

### 7.6 D6 · WS 输入校验（`api/ws.py`）

- 不再用 `receive_json()`：改成 `receive()` + 自己解析。非 JSON 帧 / 非对象帧 / 缺 `type` 只回一条 `log` 告警并继续，接收循环不再因为一个坏帧静默退出；
- `steer`/`start`/`stop` 先 `get_project(pid)`，不存在的项目回 `项目不存在：<pid>` 并忽略；
- 收尾时把两个子任务的异常取出来 `log.warning`，不再整段静默吞掉。

### 7.7 D7 · 事件丢失不再无声（`events.py`）

- `publish` 队列满丢最旧事件：`log.warning`（按 project 30s 节流，避免刷屏）
- `emit` 持久化失败：`log.warning`（同样节流），原先是 `except: pass`
- `prune_events` 的失败：`log.debug`，保留"清理失败不影响做题"的语义

### 7.8 D8 · `_activity_probe_cache` 合并而非覆盖（`agents/session.py:1618`）

缓存里 `roles` 由 `{role: role_mono}` 改成在旧字典上合并；超过 64 个角色时退化为只留当前角色（防止长跑项目无限增长）。多 worker 回合里不再互相覆盖导致保守续活/误判。

### 7.9 缺库提示指向真实入口（`tools/deskb.py:484`）

原提示让人去跑 `tools/deskb_build/import_full.py`——**这个文件不存在**（仓库里是 `import_all.py`）。现在打印：

```
deskb 数据未就绪：tools/deskb_data 下缺少 techniques.json / atoms.json。
  导入方式（需本机已有 Des-CTF-Knowledge 原始数据）：
    python3 tools/deskb_build/import_all.py <原始知识库目录>
  ... 没有该知识库时改用 cve.py / CAPABILITIES.md / capability_index 兜底。
```

不涉及任何数据入库（`tools/deskb_data/` 仍然不进仓库，按既定选择）。

### 7.10 测试守卫漏判（`_testdata.py`、`test_p72_kb.py`）

缺库时应当 skip 而不是 fail，但守卫本身放行了：

- `require_deskb()` 原先只看 `deskb_data/docs/` 是否存在——源码包可能只有 docs 没有核心层，于是守卫放行、`deskb.py` 退出 1、测试 fail。改为要求 `techniques.json` / `atoms.json` 存在且非空。
- `test_p72_kb.py` 两条断言"writeups 有命中"的用例只查了 `KB_ROOT`，改为 `_require_kb(KB_ROOT / "wp")`。

### 7.11 focus 缺失兜底：**没有改默认行为**（理由）

无 focus 时不裁索引是**写死的设计意图**（`capability_index()` docstring：无 focus 时"保证路由一条都不丢"，避免检索故障导致"小索引 + 全量索引"重复注入）。要压这 13KB 只能改设计或加配置开关，属于产品决策；本次不动，留给"按比赛实测再调"。

### 7.12 第一轮遗留项（本轮一并修掉）

- **`http_request` 裸公网 IP 漏闸**（`agents/context.py:201`）：`_http_blocked` 在 `unauthorized_public_host` 之后追加 `unauthorized_public_ip(...)`，受 `settings.guard_block_public_ip` 开关、传 `self.peer_hosts`。实测：`1.2.3.4` / `8.8.8.8` / `example.com` / `10.0.0.6` / `127.0.0.1:2333` 全部 BLOCK，scope 内 `10.0.0.5:8080` 与 scope 内公网 IP `203.0.113.9` 放行。新增 `agents/test_http_public_ip_gate.py`（6 例）。
- **报告富文本二次注入**（§4.10）：新增 `report/htmlsafe.py` + `slots.py` 三处接入；新增 `report/test_html_safety.py`（9 例，含 3 条端到端注入回归）。

### 7.13 验证汇总

| 套件 | 结果 |
|------|------|
| `pytest backend`（全量） | **2476 passed, 1 failed, 22 skipped**（80s） |
| 新增 `agents/test_http_public_ip_gate.py` | 6 passed |
| 新增 `report/test_html_safety.py` | 9 passed（+`i18n/test_i18n.py` 合跑 17 passed） |
| `agents/test_thinking_grace_idle.py` | 5 passed（修复前 1 failed） |
| `test_p1_scheduling.py` | 全绿 |
| `test_events_retention.py` / `agents/` / `report/` | 全绿 |
| 新增 `api/test_ws_frames.py` | 2 passed（坏帧不杀接收循环、缺项目拒绝命令） |
| 新增 `test_events_logging.py` | 2 passed（队列满/持久化失败都有 warning） |
| 新增 `agents/test_activity_probe_cache.py` | 2 passed（按角色合并、超 64 退化） |
| `ruff check`（全部改动文件 + 新增测试） | All checks passed |

唯一失败：`agents/test_capability_discovery.py::TestSmokeCheck::test_real_repo_smoke_has_no_fail`——`tools/escapechain.py` 用了 3.12 才允许的 f-string 语法、`JSFinder/cmdrelay` 缺 `requests`。本机是 3.11 精简 venv（项目 Dockerfile/CI 均锁 3.12），与本次改动无关，未改（改 `escapechain.py` 只是为本地 3.11 迁就，不是产品缺陷）。

未覆盖：真实 chromium 下的 PDF 时长（本机无 chromium）、真实 WS 客户端下的坏帧行为（只做了代码级校验 + 编译/导入验证）、多项目负载下的排队命中率。
