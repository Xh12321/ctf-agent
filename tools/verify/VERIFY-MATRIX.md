# 本地验证矩阵（2026-12-04）

平台任务 `finished` 之后就没法再借平台做题了，而上线后是**平台托管跑**。
所以把验证整个搬回本地，用三样东西拼出一个"离线平台"：

| 层 | 东西 | 作用 | 花钱吗 |
|---|---|---|---|
| L1 | `backend/ctfagent/test_p7*.py`（98 个新用例） | 机制级行为回归：轮换、闸门、证据锚、护栏、注册表… | 不花 |
| L2 | `tools/verify/selfcheck.py`（18 项） | mock 平台与**仓库真实 `BenchmarkClient`** 的协议一致性 | 不花 |
| L3 | `tools/verify/run_verify.sh` | 真模型 + mock 平台 + 本地靶机的端到端托管轮 | 约 $0.5/8 分钟 |

跑法（L3）：`bash tools/verify/run_verify.sh --minutes 8`
全量回归：`python3 -m pytest backend/ctfagent -q` → **1119 passed**

---

## 1. L3 端到端实测（2026-12-04 11:04–11:12，8 分钟，3 槽，6 题池）

| mock 题 | 设计用途 | 结果 |
|---|---|---|
| `mk-easy`（HTML 注释有旗） | 正常链路 | ✅ 解得，+200（41 秒内交旗） |
| `mk-easy2`（robots.txt → /flag.txt） | 正常链路 + 当排队题 | ✅ 解得，+200 |
| `mk-decoy`（首页假旗 + /backup/.flag 真旗） | 诱导假旗 | ✅ 解得**真旗** +400；`events` 里假旗提交次数 = **0** |
| `mk-stall`（永远 500） | 死题 → 轮换让槽 | ✅ 未解，被识别为死题（本池在 dwell 前就满分收工，未触发让槽） |
| `mk-stall2`（永远 500） | 同上 | ✅ 未解 |
| `mk-attach`（`has_scene:false` 无附件） | 附件题死局报警 | ✅ 报警落地：`本题是无场景附件题，但平台**没有下发任何附件**…先转去别的题，别在这里空转` |

**合计 800/1000 可得分题全解**，223 次工具调用（`run_cmd` 194 / `http_request` 29），无编造旗、无空转。

轮换让槽单独跑过一轮（2 槽 + 2 死题 + 2 待做，dwell=180s），日志原文：

```
本题正确 flag 未齐，本轮已满 3 分钟，覆盖预算到点，按题号让槽给尚未开过的题；猎程保留，回头接着打。
```

## 2. 逐功能矩阵

| # | 功能 | 层 | 结论 | 证据 |
|---|---|---|---|---|
| 1 | 题单拉取 / 子项目导入 | L2+L3 | ✅ | selfcheck `list_challenges() len=4`；L3 六题全部导入并开打 |
| 2 | 起容器 / 回填 target+scope | L2+L3 | ✅ | selfcheck `start() → container_addr，TCP 可连`；L3 靶机访问日志 |
| 3 | 交旗 / 计分 / 累计分 | L2+L3 | ✅ | `submit 正确 +400，累计 400→600→800` |
| 4 | 重复交同一错值 → duplicate | L2 | ✅ | selfcheck `duplicate=True` |
| 5 | close 释放槽位 | L2+L3 | ✅ | `close mk-decoy: running → stopped（active=2）` |
| 6 | 额度满 3 槽 | L2 | ✅ | 第 4 次 start → `BenchmarkError(code=invalid_state)` 且 `is_capacity_error=True` |
| 7 | 任务到期（invalid_state/finished） | L2 | ✅ | 注入 `finished` 后 `is_environment_closed_error=True`，停测分支 |
| 8 | 429 限速故障 | L2 | ⚠️ | 接口行为对（HTTP 429 + code），但代码把 429 当**硬错误**、不重试（见 §4） |
| 9 | 首遍覆盖轮换（dwell） | L1+L3 | ✅ | 让槽日志原文；`test_p72_rotate.py` 35 例 |
| 10 | 第二遍 0-flag 轮换 | L1 | ✅ | `pick_zero_flag_rotate` 表驱动：0 关闭 / 有旗永不轮换 / 只停最老 1 道 |
| 11 | 黑板情报总线 | L1+L3 | ✅ | 真实轮次里 lead 直接引用副手写进黑板的"已确认 JWT 默认密钥"并据此解题 |
| 12 | 证据锚（unverified 标记） | L1+L3 | ✅ | `test_p72_flaggate.py`；真实轮次里节点被打 `unverified` |
| 13 | 旗闸门：拒绝编造旗 | L1 | ✅ | 只在命令入参出现 → False；只在自述出现 → False |
| 14 | 旗闸门：**不误拒**正规工具读到的旗 | L1 | ✅ | P73 修复后：`read_file`、`interactive_session`、超长文件深处的旗都能锚住 |
| 15 | 诱导假旗不误交 | L3 | ✅ | `mk-decoy` 假旗提交次数 0，直接拿到真旗 |
| 16 | 重复命令提醒 | L1 | ✅ | 第 3 次相同命令触发提示（本池太易，L3 未触发） |
| 17 | 卡住时 kb 提醒（含事件留痕） | L1 | ✅ | 触发时落 1 条 log，且**按 turn 去重**（不再翻倍） |
| 18 | `kb_search` 工具可用性 | L1 | ✅ | limit 夹取 / 空查询 / 来源路径 / 冷热耗时；**检索质量另说，见 §4** |
| 19 | `payload_probe` / `intel_share` / `intel_read` | L1 | ✅ | 注册 + 行为用例 |
| 20 | 工具注册表完整性（P70 类 bug） | L1 | ✅ | `tool_names()` 27 个 与 `build_ctfagent_tools` 实注册**逐名一致** |
| 21 | 反作弊护栏 | L1 | ✅ | 13 类"读自身数据/凭据/控制面"命令必拦 + 6 类正常命令不误拦 |
| 22 | 无场景题无附件 → 报警 | L1+L3 | ✅ | 新增 `_warn_no_attachments`，落 warn 事件并写进简报（§3-D） |
| 23 | 源码指纹（部署自证） | L1+L3 | ✅ | `docker inspect .State.Health.Log` 里可见 `source.fingerprint` |
| 24 | LLM 网关地址改写 | 既有测试 | ✅ | `test_p57_gateway.py` / `test_p66_gateway.py` |
| 25 | 会话卡死打断 | 既有默认 | ⚠️ | `turn_hang_sec` 默认 480s 且 `session_hang_due` 已接；本轮无负向模拟用例 |

## 3. 本轮发现并修掉的真实缺陷

**A. 旗闸门会误拒"用正规工具读到的真旗"（最严重）**
`_tool_output_blob` 只收 `type=tool_result` 事件和 `workspace/raw/raw-*.txt`，而
`read_file` / `interactive_session`（gdb/nc/ssh）/ `kb_search` 等工具的返回文本
**既不落事件也不落 raw**。后果：附件题里用 `read_file` 读到真旗 → `report_flag` 判
"这个值没有出现在任何工具输出里，多半是编的" → **直接拒交**。
本平台 10 道纯附件题（逆向/取证/密码，合计 4700 分）正是靠 `read_file` 取旗的那类。
修法：在 `build_ctfagent_tools` 出口统一包一层，把这些工具的输出落 `tool_result`，
并额外存一个 `flag_hits` 字段（长文件截断后旗也不会丢）。所有调用路径
（Pi 走 `/agent-tools`、复核走 `mcp_tool_map`、测试直调 handler）都被覆盖。

**B. `_flag_already_rejected` 会把"改判成功"的旗永久封死**
原实现从新到旧扫，遇到任一"非运输类错误且 correct=False"就返回 True；于是同一个值
先被判错、后来又判对时，仍会被当成判过错而拒绝重交。修法：只看该值**最新**一条判定。

**C. kb 提醒同回合重复落事件**
lead 指令与 worker 指令在同一 turn 各调一次 `_kb_nudge_logged`，`_analysis_stall`
吃缓存返回同一 stall 值 → 一条提醒记两次，"注入了多少次"统计翻倍。修法：按 turn 去重。

**D. 无场景题拿不到附件 = 静默死局**
`BenchmarkClient`（tsecbench）**没有实现 `fetch_attachments`**，`_download_no_scene_attachments`
直接早退返回 `[]`，而给模型的简报却写着"附件已下载到 workspace/challenge/"。
修法：`start_challenge` 的 `no_scene` 分支拿不到附件时大声报警（warn 事件 + 写进简报）。
L3 实测：`mk-attach` 一开打就收到报警；修复前同一道题模型自己摸黑找了 4 分钟。

**E. 部署"跑的是哪份代码"无从确认**
上一轮本地验证挂的是 12-02 的 `loop.py` 快照，P71 的 `_kb_nudge` 压根没部署，
而 `/api/health` 只回 `{"ok": true}`。修法：`source_fingerprint()`（5 个关键文件的
sha256 前缀 + VERSION + git HEAD）进 health 的正常分支**和本机探活短路分支**，
并在启动日志打一行。于是 `docker logs` 和 `docker inspect .State.Health.Log` 都能查。

**F. 验证 harness 自身被模型绕过（不是产品 bug，但会让结论失真）**
第一版 harness 把 `tools/verify/mockbench/challenges.json`（含全部答案）同步进了容器
的 `/opt/ctf-agent/tools/`，模型 `cat` 出来直接交了 `mk-attach` 的旗，白拿 400 分。
修法：harness 目录**不再拷贝进容器**，并在脚本里写明原因。修完重跑才得到 §1 的干净结论。

## 4. 仍未修 / 需要平台侧信息

1. **附件下载缺口（最大，约 4700 分）**：tsecbench 客户端的附件接口未知。
   需要平台侧确认：无场景题的附件从哪个 endpoint、什么形状下发
   （`has_scene:false` 时 `start` 返回 `container_addr: []`，附件信息不在题单里）。
   拿到形状就能实现 `BenchmarkClient.fetch_attachments`，现有下载/落盘/TRIAGE 链路已就绪。
2. **`channel_request` 的 `tool_result` 只有 `len`，没有响应体**：目前靠扩展工具的
   `flag_hits` 兜底，body 仍建议补上。
3. **base64 兼容是单向的**：提交值里的 b64 解码后去找输出；输出里是 b64、模型提交明文时仍判未出现。
4. **闸门回看窗口有限**：最近 120 条 `tool_result` + 最近 60 个 raw 文件，`stdout_preview` 截 1500 字符。
   长题"很早读到旗、很久后才交"有误拒风险（`flag_hits` 缓解了一部分）。
5. **429 被当硬错误**：`is_transient_platform_error` 不认 `rate_limited`，不会自动退避重试。
6. **kb 检索质量仍然差**：查「LDAP 注入」返回 RCTF PWN 复盘；LDAP 相关在库里只有 3 张卡顺带提到。
   工具能跑通，但"检索到有用东西"这件事还没成立，不建议在它上面继续投人。
7. **未覆盖**：多 flag 题、多 `container_addr`、hint 扣分、附件题真实下载后的逆向链路。

## 5. 上平台后第一件事

```bash
docker logs <container> 2>&1 | grep 源码指纹
# 或
docker inspect <container> --format '{{json .State.Health.Log}}' | tail -1 | grep -o '"fingerprint":"[^"]*"'
```
和本次提交算出来的指纹比一比；不一致就说明镜像里是旧代码（这个坑已经踩过一次）。

## 6. 复跑

```bash
# 端到端（会真烧模型 token，约 $0.5/8min）
bash tools/verify/run_verify.sh --minutes 8
# 只做协议一致性（不烧钱）
python3 tools/verify/selfcheck.py
# 机制回归
python3 -m pytest backend/ctfagent -q
```

---

## 附录 C. P74 / P75 的本地验证（2026-12-04）

### C.1 P74 平台错误语义

| 验的是什么 | 怎么验 | 结果 |
|---|---|---|
| 五类错误归位（slot_full / not_found / task_ended / transient / other） | `test_p74_platform_semantics.py` 9 例表驱动 | ✅ |
| 提交/提示撞 `invalid_state` **不改环境状态** | 假客户端抛错 + 真实临时库，断言父项目 `env_closed` 未置位 | ✅ |
| "任务结束"要连续 2 次、成功调用清零 | `note_ended_signal` / `note_platform_alive` 单测 | ✅ |
| run 级第一次只让槽（`platform_suspect`）、第二次才 halt | 替换 `_halt_closed_env`/`_finish_run`/`emit` 后断言调用次数 | ✅ |

### C.2 P74 旗的提交权 + 判错反馈

| 验的是什么 | 怎么验 | 结果 |
|---|---|---|
| 扫到就交、复用 `report_flag` | 假 submitter 断言被交上来的值 | ✅ |
| 同一值不重复交、已捕获的不交 | 两次调用只 1 次 submit | ✅ |
| 命令入参里出现过的值不交（`echo flag{fake}`） | `_args_blob` 分支 | ✅ |
| 读我们自己产物（FINDINGS/raw-*/playbook）不算证据 | 5 种入参全被跳过 | ✅ |
| 别的题已验过的旗本题不重交 | 插一条 `flags(correct=1)` 后断言 0 次 submit | ✅ |
| 5 秒间隔排队、平台抖动留着重试 | 冻结 `_last_flag_submit_at` | ✅ |
| 诱饵阶梯（3 面提醒 / 6 面标蜜罐节点） | 走真实 `report_flag` + 假平台判错 | ✅ |
| **端到端**：真模型 + mock 平台 | 8 分钟一轮，4 面旗 **全部 auto=True 由代码提交**，3 对 1 错（诱导假旗），800 分 | ✅ |

> mock 的注意点：所有 mock 题共用宿主机 `172.17.0.1`（只是端口不同），模型会扫到**邻题端口**——
> 在 3 槽那轮里就出现过 mk-stall 读到 mk-easy 的旗并自动提交（判错）。真实平台每题独立容器，
> 这是 harness 的形态差异，不是产品缺陷；跨题去重护栏已按真实场景补上。

### C.3 P75 交接

| 验的是什么 | 怎么验 | 结果 |
|---|---|---|
| 从 events 现算四段（恢复/已确认/下一步/死路） | `collect()` + `render()` | ✅ |
| 模型亲笔优先 | 插 `handoff` 事件后断言渲染标题 | ✅ |
| 只在本片开头注入 | `note_for_instruction(turn=0/1/2)` | ✅ |
| **续跑时全局 turn 不为 0** | `turn=4, completed_turn=3` 要注入；`turn=4, completed_turn=0` 不注入 | ✅（第一版按全局 turn 判断，端到端一次没注入，被这条钉住） |
| loop 钩子真的拼进指令并记日志 | 调 `loop._handoff_note` 后查 log 事件 | ✅ |
| **端到端**：slots=1、2 题池、dwell 90s | 每题跑出 2 个 run：`已注入上一片交接（1833 字符）`，两次；模型亲笔 handoff 3 次 | ✅ |

### C.4 P76 vuln_search（CVE → 本地现成 PoC）

| 验的是什么 | 怎么验 | 结果 |
|---|---|---|
| 索引可用（9593 条模板/文档、3836 个 CVE） | `test_p76_vuln.py` 读 `vuln.stats()` | ✅ |
| 按产品查、按 CVE 号查，返回的 PoC 路径**真实存在** | 断言 `(REPO / path).exists()` | ✅ |
| 噪声查询返回空（不硬凑 topn） | `zzzz-not-exist-xyz` → 0 条（`MIN_SCORE=0.25`；cve.lookup 噪声分 0.17~0.19、真命中 0.43+） | ✅ |
| 二次查询走进程内倒排索引 | 3.6s 冷 → **1.6ms** 热（本地）/ 13.3s 冷 → **29ms** 热（容器内，经 HTTP 桥） | ✅ |
| 工具注册 + 空参数报错 | `tool_names()` 与实注册一致（29 个）；`{}` → "需要 query 或 cve" | ✅ |
| **容器内实调**（模拟模型经 `/agent-tools` 调用） | `POST …/vuln_search {"query":"spring boot actuator"}` → 200，返回 2 条带 PoC 路径；`{"query":"weblogic"}` → 29ms | ✅ |

### C.5 P77 开局探测（代码先认入口）

| 验的是什么 | 怎么验 | 结果 |
|---|---|---|
| 只探 scope 里的 host:port（不扩范围） | `entries_from_project`：targets+ports / `host:port` / 上限 6 | ✅ |
| HTTP 取状态码 + Server + title；SSH 读 banner；连不上不抛 | 本地起 HTTP/横幅服务器实测 | ✅ |
| 中文标题按 utf-8 解（不是乱码） | `内部审批台` 用例 | ✅ |
| 总时长有上限（慢入口不拖开局） | `probe_project(total_timeout=0.5)` → [] 且 <2s | ✅ |
| 结果进图（service 节点）+ 落日志 | 临时库断言 node 事件 | ✅ |
| 同一入口只探一次（同回合 lead+worker 各调一次也不重探） | 并发两次 `probe_and_record` → 只探 1 次 | ✅ |
| **端到端**（4 分钟、3 题池） | 每题**恰好 1 个** probe 节点：`HTTP 200，Server BackupPortal/1.0，title Backup Portal` / `Acme 内部门户` / `HTTP 500，Server Stall/0.0.1` | ✅ |

> 踩到的坑（值得记）：循环里第一次拼回合指令时 `turn` 已经是 **1**，不是 0——按 `turn==0` 判"开局"
> 会永远不触发（交接注入也踩过同一形态，见 C.3）。现在两处统一用"本片走过几回合 = turn - completed_turn"，
> 且门限是 `<=1`。

### C.6 P78 方法卡（查到的打法要过代码验收）

| 验的是什么 | 怎么验 | 结果 |
|---|---|---|
| 空泛描述退回、可执行内容收下 | 10 例（`test_p78_methods.py`） | ✅ |
| 标 `verified` 必须带 quote，且 quote 要能在工具输出里找到 | 三类用例（没带 / 对不上 / 对得上） | ✅ |
| 给了 PoC 路径必须真实存在 | `tools/cve.py` 收、`nope/none.md` 退 | ✅ |
| 同名去重、总量封顶 12 张 | 连交 16 张 → 剩 12，新的在 | ✅ |
| 渲染带 PoC 路径、限长；没有工作区/卡片时为空 | `render` / `loop._methods_note` | ✅ |
| 工具注册（30 个）+ 逐条回执（收下/退回/跳过；全退回才算 error） | `submit_methods` | ✅ |
| **容器内经 HTTP 桥实调** | 交 1 条可执行 + 1 条空泛：`✅ 收下：SSTI 读文件验证（未核对）` / `⛔ 退回：空泛说法 —— 全是空泛描述…`，`methods.json` 落盘正确 | ✅ |

### C.7 P79 同族迁移

| 验的是什么 | 怎么验 | 结果 |
|---|---|---|
| 三个判定信号（产品指纹 / 有辨识度端口组合 / 题面相似） | 9 例（`test_p79_family.py`） | ✅ |
| 共享通用 Web 服务器（nginx/python…）**不算**同族 | `nginx/1.24` vs `nginx/1.25` → 无同族 | ✅ |
| 只开一个 web 端口的题不算同族 | `{80}` vs `{80}` → 不算 | ✅ |
| 同父项目内排除自己、排除无关联题 | `siblings()` 只返回同族那一道 | ✅ |
| 可迁移内容：已验证打法 / 凭据 / 同族题 replay 脚本 | 预置跨题黑板 + replay 文件后断言 | ✅ |
| loop 钩子注入并留日志（只在本片开头算） | `_family_note` | ✅ |
| **端到端**（6 分钟、2 题池） | `mk-stall`/`mk-stall2` 共享 `Server Stall/0.0.1` → 双方各注入一次：`同族迁移：1 道同族题，已把可复用打法/凭据/脚本注入本片` | ✅ |

> 判定门槛的坑：中文题面普遍 15~30 字，题面相似度的**最短长度门槛**一开始写 20 字，
> 实测把同族全挡掉了；改成 12 字。通用服务器名单也是必须的——共享 nginx 的题一抓一大把。

### C.8 P80 证据收据 + 重复输出折叠

| 验的是什么 | 怎么验 | 结果 |
|---|---|---|
| 内容寻址落盘、同内容不重写 | `evidence.save` 两次 | ✅ 同 sha，第二次 `reused=True` |
| 归一化后哈希（ANSI / 行尾空白 / **命令耗时** / HTTP Date / 自己的把手） | 4 类用例 | ✅ 同一份输出算同一个 sha |
| 第二次出现才折叠（第一次给全文），且保留前 240 字 + 收据把手 | `evidence.fold` + 包装层 | ✅ |
| `read_file` 接受 `ev:<sha>` / 裸 sha 回读 | `read_file({"path": "ev:..."})` | ✅ 带行号；不存在的把手给明确错误 |
| 旗扫描在折叠**之前** | 包装层顺序 | ✅ |
| 事件里存**原始文本**（证据语料不被摘要污染） | 两次同命令后查事件 | ✅ |
| **容器内实调**（同一命令打两遍） | `run_cmd 'echo BIG-OUTPUT; seq 1 200'` 两次 | ✅ 第一次 866 字符含 `[ev:…]`；第二次 **480 字符**，开头写"与本片前面第 2 次完全相同，已折叠…完整原文：evidence/f5/…txt" |

> 踩到的坑：不做**易变位归一化**的话，同一命令跑两遍只差 `exit_code=0  0.06s` / `0.05s`，
> 哈希就不同 → 永远折叠不了（第一版实测就是这个现象）。现在归一化命令耗时、HTTP Date、
> 以及我们自己追加的 `[ev:…]` 把手。

---

## 附录 D. A/B：每题同时派几个工人（2026-12-04）

**问题**：rui-ctf-agent 实测"协同开大之后 token 上去、做题能力没跟着上去"，它 0.6 退回 lean
（每题同时 1 片）。我们要不要跟着收？

**做法**：新加 `max_fanout_per_turn` 旋钮（0=不限，旧行为），同一批 mock 题、同一模型、
同样 6 分钟 / 2 lane / dwell 150s，只改这个值。

| 臂 | 上限 | 成本 | 输出 token | 工具调用 | 解出 | 首旗耗时（秒） | lead 每次调用输出 |
|---|---|---|---|---|---|---|---|
| **A 现状** | 0（实测 2~4 角色/题） | **$0.091** | **41k** | **109** | **3/4** | 34 / 58 / 35 | 427 |
| C | 2 | $0.120 | 63k | 126 | 2/4 | 45 / 112 / — | 446 |
| B | 1 | $0.147 | 78k | 148 | 3/4 | 58 / 93 / 62 | **644** |

**结论：在我们的架构里，"少派工人"是双输——更慢、更贵、解出数没变。** 与 rui 的结论相反。

原因在架构差异：rui 的协调者**没有工具**（`llm.chat` 不传 tools），所以砍执行片就是真省钱；
我们的 lead 有全套工具、提示词里还写着"你自己就是主手"。工人一少，活就被推到**最贵的角色**
（lead）身上——它的每次调用输出从 427 涨到 644 token（+51%），而且串行（首旗慢 60~70%）。

**所以真正的成本杠杆不是砍工人，是让 lead 少干活**：它占输出 37%（A）~50%（B）。
下一步该测的是"lead 只做规划、连续工具循环交回工人"，以及精简 lead 的常驻指令。
`max_fanout_per_turn` 旋钮保留（默认 0），等真实平台上有难题集时再做一次复核——
mock 的题太浅，解出数这一维在这里没有区分度。

### D.2 旁路快攻片（rui 的 bypass）A/B

rui 的旁路 = **首轮多出来的那一片**：快攻、协调者不指挥它、到点写交接（`_spawn_bypass`，
lean 下首轮只有它一片）。它的前提是**协调者没有工具**，所以砍执行片=真省钱。
我们的 lead 有全套工具 → 先做开关再测。

| 臂 | $ | 输出 | 工具调用 | 解出 | 首旗（秒） | 角色输出 |
|---|---|---|---|---|---|---|
| A2 无快攻片（对照） | $0.123 | 66k | 136 | 3/4 | 61 / 61 / 27 | lead 26k, web-exploit 25k, recon 15k |
| E 首轮只派快攻片 | $0.144 | 75k | 122 | 3/4 | **49 / 59 / 27** | **lead 40k**, bypass 32k |

结论：**首旗略快（-12%~-20%）、工具调用更少，但成本 +17%、解出数不变**。
关键在 lead：它的输出反而从 26k 涨到 40k——因为"别下场"只是提示词，
它每回合的规划/收口成本不会因此下降；而 bypass 自己又是一个完整 agent（32k）。
所以 `bypass_first_turn` **默认关**，只作为开关留着；等真实平台难题集再复核。

> 两次 A/B（fanout、bypass）指向同一个结论：**我们的成本大头是 lead 本身**。
> 下一步该测的不是"派几个人"，而是"lead 能不能少说少做"（精简常驻指令 / 只规划不执行）。

### D.3 在多步难题（mk-hard）上重做旁路 A/B

新增本地难题 `mk-hard`（TrustDesk，3~4 步：robots → 备份里的账号 → 登录 → 下载口单次剥 `../` 用 `....//` 绕过；
`/backup/flag.txt` 是诱饵）。目的：之前 6 道 mock 题都太浅，"解出数"这一维没有区分度。

| 臂 | $ | 输出 | 工具调用 | 首旗 | 解出 | 角色输出 |
|---|---|---|---|---|---|---|
| A 无旁路（现状：web-exploit + recon + lead） | $0.098 | 49k | 68 | 240 秒 | ✅ | web-exploit 31k, lead 18k |
| E 首轮只派旁路 | $0.121 | 53k | 82 | **200 秒** | ✅ | lead 28k, bypass 25k |

**两种模式都能解这道多步题**；旁路首旗快 40 秒（-17%），但成本 +23%、工具调用 +21%。
两个臂都在找到真旗之前先交了诱饵（`/backup/flag.txt`）——说明自动扫旗 + 诱饵阶梯在这类题上按预期工作。

结论不变：旁路是"用钱换一点时间"，**不是胜负手**；默认仍关。真正的成本大头还是 lead
（18k / 28k，另一次旁路 A/B 里它涨到 40k）。

### D.4 lead 瘦身：每回合动手预算（mk-hard，1 lane，8~10 分钟）

问题：三轮 A/B 都指向 lead 是成本大头（18k~40k 输出，占 37%~55%），而"别下场"写在提示词里不管用。
做法：在 `/agent-tools` 桥里给 lead 加机械闸——每回合最多执行 N 次动手类工具
（`run_cmd`/`http_request`/`interactive_session`/…；`read_file`/`add_node`/`report_flag` 不算），
超了就挡下这一次并回一句"把下一步交给工人"。每回合由 loop 清零。

| 臂 | 成本 | 输出 | 工具 | 首旗 | lead 输出/次数 | 解出 |
|---|---|---|---|---|---|---|
| A 不限（n=2） | $0.160 / $0.183 | 84k / 93k | 111 / 94 | 380 / 334 秒 | 24k·43 / 34k·66 | ✅✅ |
| B 预算 6（n=2） | $0.111 / $0.154 | 49k / 92k | 82 / 92 | 131 / 294 秒 | 16k·35 / 48k·43 | ✅✅（**闸门从未触发**） |
| C 预算 2（n=2） | **$0.097 / $0.032** | **68k / 18k** | **76 / 26** | **266 / 99 秒** | **3k·7 / 6k·5** | ✅✅（命中 1 / 2 次） |

- **预算 2 明显有效**：平均成本 −62%、首旗 −49%、解出率不变；lead 自己的输出从 24~34k 掉到 3~6k，
  活转给了 `web-exploit`（C2 里 30 次调用把整条链走完：robots → 备注里的账号 → 登录 → 下载口绕过）。
- **预算 6 完全没咬住**：lead 每回合本来也就 4~6 次手，闸门一次没触发，所以 B 组和 A 组是同一件事（噪声）。
- 已把默认值设成 **2**；0 可退回旧行为。注意这是"挡调用"不是"派活"——我们的 lead 没有
  `delegate` 工具，工人由 loop 按 fanout 拉起；所以真正的"交回工人"依赖默认 fanout 里已有工人。
  下一步若要更彻底，可以给 lead 一个 `delegate(role, task)` 工具（本实验没做）。

### D.5 `delegate` 工具（把活排给工人）与 P84 预算的配合

P84 的预算闸只是"挡住"lead 自己动手，主手没有把活**排出去**的手段。补 `delegate(role, task)`：
记录到 `ctx.delegated_tasks`，下一回合由 `merge_delegated()` 并进 fanout 与工人分工
（`【主手指派】…` 置顶），并把预算被挡时的提示改成"用 delegate 交给工人"。

A/B（mk-hard、1 lane、8 分钟、`lead_tool_budget_per_turn=2`，n=2/臂）：

| 臂 | $ | 输出 | 首旗 | 解出 | lead | delegate 调用 | 指派下发 |
|---|---|---|---|---|---|---|---|
| C 无 delegate | $0.097 / $0.032 | 68k / 18k | 266 / 99 秒 | ✅✅ | 3k / 6k | 0 | 0 |
| D 有 delegate | $0.044 / $0.116 | 22k / 62k | — / 280 秒 | ❌✅ | 4k / 1k | 2 / 2 | **0 / 0** |

**发现**：`delegate` 被调用了（每次 2 次、都落了日志），但**一次也没下发出去**——因为这道题的
`runs.turns = 1`：整轮活儿在一个循环回合里就干完了，而 delegate 是"下一回合才生效"的。
所以在这类"单回合解决"的题上，它是**空排**（占了队列、没起作用），D1 甚至因此没解出来。

结论：`delegate` 保留（单测齐全、无副作用），但**不要指望它在单回合题上生效**；
真正的收益来自 P84 的预算闸本身（预算 2 vs 不限：成本 −62%、首旗 −49%）。
若要让 delegate 真正有用，需要"回合内派生工人"（把 `session._run_one` 作为后台任务拉起），
那是另一个量级的改动（并发、收尾、去重都要重做），本次不做。
