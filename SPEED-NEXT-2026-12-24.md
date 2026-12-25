# 提速第一步：把"开局四连"合并成一发，并把两笔隐性成本变成数字

日期：2026-12-24 · 基线：首跑 6/6 题、8/8 旗、2023s、530 次调用、**66 次调用/旗**、3.8s/调用

五项改动，都围绕同一件事：**调用次数是速度的主变量**（每次调用 3.8s，且要重发一遍
19–27KB 系统提示），所以先砍调用，再把砍不动的成本量化出来。

---

## 1. `entry_probe`：开局 4–6 发 `http_request` → 1 发

**问题**：每题开局都在重复同一套确定性动作——取 `GET /` 看头和标题、读 `/robots.txt`、
试 `/sitemap.xml`、再从首页源码里扒链接和表单。这些不需要判断，纯粹是取数，
却每次都花 4–6 次模型调用。

**做法**：新工具 `entry_probe`（`agents/tools.py`），解析层是纯函数
`agents/entry_digest.py`：

- 一发打 3 个约定路径（`/`、`/robots.txt`、`/sitemap.xml`）+ 可选 ≤6 条自定义路径；
- 输出：状态/大小/引擎、指纹（`Server`/`X-Powered-By`/generator）、`<title>`、
  同源链接（有先验的 admin/login/api/upload/.git/swagger 等排前面，滤掉静态资源，封顶 12）、
  表单（method + action，封顶 6）、robots 关键行、**扫到的 flag**；
- 单发失败不毁整发（404/超时/异常各记一行）；被 scope 拦的照实写"被拦"，不当成打到了；
- 进 `FLAG_SCAN_TOOLS`（扫到就自动交旗）、`EVIDENCE_TOOLS`（进证据语料）、
  给 `[ev:…]` 收据；只在 recon / web-exploit / reverse / protocol-model / other 面上出现，
  research（只读）不给。

**代价**：全局工具面 35 → 36。这条**故意钉在测试里**（`test_p72_registry`、
`test_schema_cache_regression`、`test_interactive_role_security`、
`test_r4_reserved_and_m7_tools`），每多一个工具每次调用都要多背 schema token，
加工具得是决定，不是顺手。

**引导**：`prompts.py` 三处开局纪律改成"先 `entry_probe` 一发收齐，别为这几样连打 4–6 发"。

**验证**：
- `agents/test_entry_probe.py`（10 条）：链接过滤/排序/封顶、表单解析、robots 行、
  `probe_targets` 去重封顶、blocked 渲染、单发异常不中断、flag 汇总、角色可见性；
- mock 闭环实跑 3/3：`e2e_demo` 新增核对项 —— **真实链路里** entry_probe 跑过并吐出摘要
  （`入口探针 http://127.0.0.1:PORT（3 发请求，1 次工具调用）`），剧本第一步也改成它。

**预期**：每题省 3–5 次调用 ≈ 每题 12–19s，6 题约 1.5 分钟；顺带减少"看了首页就忘了看
robots"这类漏项。

---

## 2. `rotation_census`：轮换到底多付了多少

**问题**：首跑有 **20 次会话轮换**。轮换本身是对的（上下文满了就换干净的），但它的代价
在任何现有读数里都看不见——调用数正常、token 看着也不多，真正的成本是**新会话要把
19–27KB 系统提示重发一遍、KV 缓存全部作废**。

**做法**：`backend/ctfagent/rotation_census.py`，把 `session_rotation` 与前后各 3 次
`usage` 对齐（**只按 role 对齐**，轮换是按角色发生的）：

```
python3 -m backend.ctfagent.rotation_census --db <db> [--project <pid>] [--json]
```

输出每次轮换的"命中率 X% → Y%、首次未命中 tok、多付 tok、handoff 字数"，以及一句结论：
冷启动税占全部输入 ≥5% 就值得先压轮换次数/缩提示，否则瓶颈在调用次数。

口径上守住两条：没有 `cache_read` 字段时**明说"没采集到"**，不拿 0 冒充"缓存没生效"；
没有轮换前基线时不猜冷启动税（记 0）。

复盘表 `bench_report` 里也加了一行 `**轮换**：N 次会话重开，冷启动多付 X 输入 tok`——
放在人会看的地方，否则没人会去点明细。

---

## 3. `missing_tools`：缺件是环境账，不是能力账

**问题**：复盘里"某题失败"和"某题因为没装 `r2` 才失败"混在一起读，结论就会跑偏成
"模型不行"，下一轮就去改 prompt——改错了地方。

**做法**：`backend/ctfagent/missing_tools.py`，只认**高精度**信号（shell 的
`command not found`、python 的 `No module named`、动态库 `cannot open shared object file`、
`Exec format error`），且**只数 `tool_result`**（模型在 thought 里复述报错不算又绊一次）。
输出：哪些题被缺件绊了、绊了几次、白烧了几次调用、补哪件最划算（对回 `toolchain` 的
包名清单，能给出 `apt-get install -y …`）。

`bench_report` 原来的"缺件拖累"标记用的是粗信号（整段 payload 找 `no such file`），
404 页面正文一个 `Not Found` 就能记一笔，于是这个标记最后没人信——已换成新口径。

**立场**（沿用既有约定）：缺件不算 agent 的缺陷；碰过缺件的题失败**先记环境账**，
不计入能力评估；但白烧的调用照常计入速度成本。

---

## 4. 开跑快照 × 交叉核对：分清"缺了没用上"和"缺了且真绊到"

只有事后账本还不够：看到"这题缺 `r2`"，仍然分不清是**开跑前就缺**（环境账）还是
**跑到一半才坏/被删**（真问题）。

- `POST /start_all` 起题那一刻拍一张快照（`toolchain.snapshot()`），落成 **`env` 事件**
  —— 用事件而不是 config：config 是整篇 read-modify-write，会被 hunt/benchmark 状态
  互相覆盖；"当时是什么样"这种事实是 append-only 的；
- 复盘表把快照和账本**交叉核对**（`missing_tools.cross_check`）：
  - `hit`：开跑前就缺（`radare2`）且本轮真绊到（`r2` 报 not found，别名表负责对上）
    → **这几题的失败有权记环境账**；
  - `pre_only`：开跑前缺但本轮压根没碰 → "环境不干净"不等于"这题被它拖累"，别当借口；
  - `unlisted`：本轮绊到、开跑清单里没有 → 快照被截断/别名没对上/运行期才坏，最值得查；
- 探针自己坏了**不许挡住起题**（快照是账本，不是闸门）。

---

## 5. 能力口径：环境受限的题不进分母

有了"缺了且真绊到"（`hit`）这个判定，复盘表就能给出**两个数**：

```
**合计**：6/7 通关，8/9 旗，4000/4400 分 …
**能力口径**：扣除 1 道环境受限题（pace-41），其余 6 题通关 6/6，得 4000/4000 分（100% 满分）—— 环境账不进能力评估。
```

- 判定条件严格：**没做出来** 且 **本次真被缺件绊到**（不是"环境不干净"就算，`pre_only` 不算）；
- 只**换分母**，不改分数：不编"这题本该得多少分"，那没有依据；
- 开跑清单不干净但一次没绊到 → 一道题都不扣，失败照常算能力账（有用例钉死这条）。

---

## 验证

```
.venv/bin/python -m pytest backend -q          # 2724 passed, 27 skipped（除下列已知 flaky）
.venv/bin/python tools/local_range/e2e_demo.py --timeout 90   # 闭环跑通
```

e2e 新增两条核对项，都是"真链路"证据而不是函数级：
`开局探针 entry_probe 真跑过且吐了摘要`、`复盘表带上开跑环境快照`
（实测输出：`开跑环境：115 项里缺 94 件：xxd、file、nasm、tmux、nmap、ncat 等 94 件`）。

顺手修掉的两处测试/依赖债：
- `engine/test_toolchain.py` 的 `_VERIFY` / `_CACHE` 是进程级状态，verify 的用例会把
  "坏件"留给后一个用例（顺序一变就红）——加了 autouse fixture 做隔离，产品行为未改；
- `backend/requirements.txt` 里 `networkx==3.7` 在 PyPI 上不存在（最高 3.6.1），
  全新环境 `pip install -r` 会直接失败 → 改为 `3.6.1`。

跨用例污染**已定位并修掉**（这条债原来让每次全量都随机红一片）：

- 症状：同一份代码不同顺序下 0–28 条失败；失败全是
  `AttributeError: _FakeDB object has no attribute 'execute'/'ensure_alive'` 这种
  毫不相干的报错，单独跑那个文件又是绿的；
- 根因：`test_t13b_scheduler_completion.py` 里 `bm.db = _FakeDB()` 改的是
  **`benchmark` 模块全局**且从不还原，于是同进程后面所有用 `benchmark.db` 的用例
  都拿到了那个只有 `fetchall` 的假库；顺序一变就中招；
- 修法：该文件加 autouse fixture 在每个用例后还原 `bm.db`（产品代码一行没动）；
- 结果：连跑两遍 → **2730 passed / 0 failed**、**2728 passed / 2 failed**，
  剩下的 2 条是宿主相关（见下）。

仍存在的已知噪声：
- `exec/test_output_limits.py` 的两条：墙钟硬上限 / 内存上限的命中路径依赖宿主
  （容器里 `setrlimit` 与进程组回收行为不同），改动前也一样红，单独跑也一样；
- 全量 pytest 偶发 `INTERNALERROR: AST constructor recursion depth mismatch`：Python 3.11
  在**格式化某条失败用例**时踩到 AST 递归上限 —— 它只是在给上面那类失败写报告时被触发，
  失败消失它就不出现。

## 下一步（按优先级）

1. 用真跑数据填 `rotation_census` 与 `missing_tools`，决定"压轮换"和"补件"各自值多少；
2. 把 `hit`（真被绊到的缺件）直接写进失分归因，跑分表里给出"扣掉环境账后的分数"——
   现在只是并列展示，还没参与判定；
3. PACEbench MIP/WAF 接入（多主机题型的样本还太少）。
