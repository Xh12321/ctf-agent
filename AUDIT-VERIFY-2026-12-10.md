# 审阅/运行时报告的独立核验（2026-12-10）

对两份外部审计报告（《审阅报告-ctf-agent.md》《运行时问题-ctf-agent.md》）逐条核对当前源码，
口径分三类：**实测复现**（在仓库里跑出来的）、**代码确认**（读代码 + ruff/AST 佐证）、
**证伪或口径需修正**。

核验对象：`/home/kali/Desktop/ctfer/bak/ctf-agent`，ruff 0.17.4，pytest 2121 passed 那棵树。

---

## 0. 总评

两份报告**主体可信**：我实测复现了它最重的三条（`payload_probe` NameError、Scope 守卫放行
裸公网 IP、并发 `connect()` 打架），ruff 的 F821 数量也**精确命中 10 条**。

但有 **5 处需要修正**，其中 2 处会影响修复优先级排序：

| # | 报告的说法 | 核验结果 |
|---|---|---|
| 1 | 「源码包无法按文档构建（缺 `deploy/hosted-seed/ctfagent.db`）」 | **对 zip 成立，对仓库不成立**。zip 里确实没有；仓库里该文件在（2.2 MB），我用同一个 Dockerfile 连建了 agent7/8/9 三个镜像全部成功 |
| 2 | 「能力索引 27 条路由指向不存在的工具」 | 同上：**zip 缺 `tools/recon` 等目录**（导出脚本只带 `brute/cloudprobe/cryptolab/webprobe` 四个子目录 + 根目录文件）。仓库里 `tools/recon` 存在 |
| 3 | 「一局 events 到 100~300 MB 是必然」 | **方向对，量级夸大 ~50 倍**。实测两局：3,577 条 / 1.9 MB payload / DB 5.5 MB；4,864 条 / 2.9 MB / 7.7 MB。平均 0.5~1.4 KB/条，不是 5.2 KB。20 KB 的路径确实存在（`tools.py:5891`），但常用 `run_cmd` 路径上限是 1500 字符 |
| 4 | 「`selftest` 9/75 失败，其中 evmrpc 的 selector 兜底有 bug」 | **bug 在，但 selftest 是过的**。`python3 tools/evmrpc.py --selftest` → 「全部通过」（selector `0x64d98f6e`）。该 bug 只在 `selector()` 返回 None 的兜底分支：`"0x" + (sel or "c2b3e2f4")[2:]` → `0xb3e2f4`（3 字节） |
| 5 | 「`spawn_slot_diagnostics()` 全仓没人调，槽位满了没有任何日志」 | **证伪**。`session.py:1583` 在 `_reclaim_stale_worker_slots()` 里调用它，并在接近 per-project 上限时主动回收旧 worker。只是它管的是**项目级**名额，**全局 32** 的漂移确实没人管 |

---

## 1. 实测复现（我跑出来的）

### 1.1 `payload_probe` 100% NameError —— 报告正确

```
payload_probe 是否注册: True
抛出: NameError name 'settings' is not defined
```

根因也确认：`tools.py` **模块顶层没有** `from ..config import settings`，但 `settings` 被裸用 6 处。
AST 逐个函数核对（「函数内是否有本地 import」）：

| 函数 | 行 | 本地 import | 结果 |
|---|---|---|---|
| `_land_shell` | 881 | 有 | 正常 |
| `_is_self_endpoint` / `_platform_graph_pollution` | 1615/1636 | 有 | 正常 |
| `build_ctfagent_tools` / `_flag_auto_regex` / `delegate` | — | 有 | 正常 |
| **`http_request`** | **2238** | **无** | 被 `try/except: pass` 吞掉 → 「探索 20 轮提醒」永不触发 |
| **`payload_probe`** | **4301** | **无** | 工具直接抛 NameError |

### 1.2 Scope 守卫可绕过 —— 报告正确（12 条用例逐条对上）

| 命令 | 实测 |
|---|---|
| `curl http://evil.com/` | **BLOCK**（越界公网） |
| `curl https://tsecbench.zc.tencent.com/…` | **BLOCK** |
| `curl http://169.254.169.254/latest/meta-data/` | **BLOCK**（无前置条件） |
| `curl http://8.8.8.8/` | **ALLOW** ← 裸公网 IP |
| `curl http://1.2.3.4/` | **ALLOW** |
| `python3 -c "urllib.request.urlopen('http://evil.com')"` | **ALLOW** |
| `nc 8.8.8.8 80` | **ALLOW** |
| `cat /proc/1/environ` | **ALLOW** |
| `env \| grep -i token` | **ALLOW** |
| `cat backend/data/ctfagent.db` | **ALLOW** |
| `sqlite3 data/ctfagent.db "select value from flags"` | **ALLOW** |
| `curl http://target.example/` | ALLOW（授权目标，符合预期） |

即：域名字面量走 `unauthorized_public_host` 拦截，**裸 IP 不进入这个判定**；
`/proc`、`env`、`ctfagent.db` 没有任何路径级禁令（只有提示词写着）。

### 1.3 并发 `ensure_alive()` → 双连接 —— 报告正确（R1）

```
并发 connect 实际次数: 2 （理想 1） ['ok', 'OperationalError']
```

`db.py:349-353` 是「先挂 `self._conn`，再跑 `PRAGMA journal_mode=WAL`，最后才 `busy_timeout`」，
且没有 `_connect_lock`，`ensure_alive()` 也不持 `self._lock`。

### 1.4 `close()` 与在飞查询无屏障 —— 报告正确（R2）

4 个并发读者 + 一次 `close()`：

```
错误样本: ['0: ProgrammingError: Cannot operate on a closed database.', …] 共 4
```

（报告里是 `AssertionError: Database not connected`，我是 `ProgrammingError`；
两者都说明「在飞读者在 close 之后必然失败」，结论一致。）
`record_flag()` 确实**没有任何 try**，写库失败会直接抛给 `report_flag`。

---

## 2. 代码确认（读代码即成立）

| 项 | 结论 | 证据 |
|---|---|---|
| P0-3 events 永不清理 | **成立** | 全仓 `grep "DELETE FROM events"` = 0 命中；`VACUUM` 也没有 |
| P1-1 `_recent_events_rows` 的 `json` | **成立** | `loop.py:1022` 在 `try/except` 里 → payload 退化成 `{"message": <原始串>}` → antispin 的重复命令检测变瞎 |
| P1-2 `set_node_channel` 的 `json` | **成立** | `store.py:4082/4091` → 抛 NameError 被 `except: return False` 吞 → **通道状态永远写不进去** |
| F821 总量 | **精确 10 条** | ruff 0.17.4：tools.py:2238/4301、loop.py:1022/6126/6663/6712/6716/6719、store.py:4082/4091 |
| P1-4 默认口令 admin | **成立** | `auth/bootstrap.py`：口令为空就写 `admin`；`config.py:268 auth_no_auth` 可整体关认证（默认空=开） |
| P1-5 容器 root | **成立** | `Dockerfile.tsecbench:12 USER root` |
| P1-6 `session_token_budget=250000` | **成立** | `config.py:289`，`session_max_rounds=10` |
| P2-5 无 pyproject/CI | **成立** | 无 `pyproject.toml`/`ruff.toml`/`.github/workflows` |
| P2-8 `effective_challenges` 只写了配置 | **成立** | 建子项目的循环是 `for ch in challenges or []`（原始列表），`effective_challenges` 只进了 `_merge_parent_config` |
| P2-3 selector 优先级 bug | **代码成立** | `tools/evmrpc.py:45` |
| R3 `kill_challenge_procs` 同步阻塞 | **成立** | `process_reaper.py:164/180/184` 三处 `time.sleep`，函数是 `def` 不是 `async def` |
| R4 `_RESERVED` 漂移 | **成立** | `pi_runtime.py:512-526`：`.remove(rec)` 失败就 `pop(0)` |
| R5 `_drain_stderr` 无引用 | **成立** | `pi_runtime.py:1722 asyncio.create_task(self._drain_stderr())` |
| R9 卡死 worker 收不掉 | **成立** | `session.py:1550 return max(fallback, role_mono or project_mono)` |
| R6 超时互相打架 | **成立** | `turn_must_close_sec=900`、`cmd_long_wall_timeout=1800`、首遍 1200（3 旗题 1800） |
| R14 停机 ~19 s | **成立** | `main.py:181 checkpoint(8s) → 187 drain(8s) → 193 kill_challenge_procs(同步) → 196 db.close()` |

---

## 3. 报告**漏掉**的一条（我认为比它列的 P1-1 更要紧）

F821 的 10 条里，有 **4 条落在两个「催交旗」函数**上，报告只点了 antispin 和 channel：

| 函数 | 行 | 症状 |
|---|---|---|
| `_unsubmitted_flag_note` | 6663（`json`） | 内层 `except: continue` → **每一行都被跳过**，函数恒返回 `""` |
| `_flag_candidate_note` | 6712/6716/6719（`re`/`json`） | `re.compile` 直接 NameError → 被外层 `except: return ""` 吞掉 |

这两个函数正是「**工具输出里已经出现 flag 但还没交 → 在回合指令里点名催交**」的机制
（`_flag_candidate_note` 的注释写着：2026-12-01 实测有工人算出 flag 却没来得及交）。
也就是说：**这条防「算出来没交」的护栏从来没生效过**。

在平台实测里的对应现象是能对上的：`pace-28` 那轮出现过「剩余 flag：已搁置…」反复提示，
但「疑似 flag 已出现但未提交」这种点名从未出现在指令里。

修复成本：与 P0-1 同一处 —— `tools.py` 加 `from ..config import settings`，
`loop.py`/`store.py` 加 `import json, re`。**一行三个 import，恢复 4 个能力 + 1 个刹车。**

---

## 4. 我的缩放修正（用于排序优先级）

| 维度 | 报告口径 | 我的实测 | 影响 |
|---|---|---|---|
| events 增长 | 100~300 MB/局 | **2~3 MB/局**（DB 5.5~7.7 MB） | P0-3 从「P0」降到「P2」，但仍应加保留策略（多局复用同一 DB 会累计） |
| pytest | 2062 通过 / 46 失败 | **2131 通过 / 0 失败**（2132 收集） | 那 46 个失败是 zip 缺资产导致的，不是代码缺陷 |
| ruff S110/BLE001 | 520 / 1353 | **460 / 1178** | 同一棵树上的 10~15% 差异，方向一致 |
| 能力路由漂移 27 条 | 对 zip 成立 | 仓库里 `tools/recon` 在 | 该修的是**导出脚本**，不是路由表 |

---

## 5. 与「运行时报文」一致性检查：`_flag_accepted_elsewhere`

运行报告 §6 说它「无 `project_id` 过滤 → 平台若跨题复用同一 flag 串，后一题静默跳过不提交」。

- 代码事实：**成立**（`flags WHERE value=? AND correct=1` 无项目过滤 + 进程级集合）。
- 但这是**上一轮我自己加的**、专门用来堵「pace-26 交了 pace-24 的真旗」的护栏，
  属于**有意的取舍**，不是疏漏。
- 风险量化：平台的旗是每题独立 UUID，撞串概率极低；真正的风险只在模板值
  （`flag{test}` 这类）——而这类已被 `_is_placeholder_flag()` 在自动提交路径上挡掉。
  建议改成「同题才拦、跨题只记一条 warn 并放行」，把选择权还给模型。

---

## 6. 修复优先级（按核验后的实际影响重排）

| 优先 | 动作 | 成本 | 恢复什么 |
|---|---|---|---|
| 1 | `tools.py` 补 `from ..config import settings`；`loop.py`/`store.py` 补 `import json, re` | 10 分钟 | `payload_probe`、探索轮次提醒、antispin、**两个催交旗提示**、`set_node_channel` |
| 2 | `Guard` 增「公网 IP 字面量必须在 Scope 内」；`/proc/*/environ`、`env`、`ctfagent.db`、`/opt/ctf-agent/seed` 加路径禁令；解释器命令体抽 IP | 半天 | 把「提示词禁令」变成「代码约束」 |
| 3 | `kill_challenge_procs` → `asyncio.to_thread`；`connect()` 加锁 + 先 PRAGMA 后挂载；`close()` 持锁；`record_flag` 失败落 log 不抛 | 半天 | 关题不再全场卡 3 s；消灭「跑几小时后莫名丢数据」 |
| 4 | `pi_runtime` 保存 `_stderr_task` 引用；`_RESERVED` 换 token dict | 半天 | 消灭「单题偶发卡 15 分钟」；槽位不漂移 |
| 5 | `_activity_mono` 严格按角色匹配（不要项目级兜底） | 1 小时 | 卡死 worker 能按时收口，回合早收几十秒 |
| 6 | `turn_must_close_sec 900 → 420`；`pass 剩余 < 300 s 不开新回合` | 1 小时 | 回合闸不再吃掉首遍 75% |
| 7 | 修正 `export-src-zip.sh`：带上 `deploy/hosted-seed/`、`tools/recon` 等被引用目录 | 1 小时 | 源码包可构建、测试可收集 |
| 8 | events 保留策略 + 工作区清理 + 磁盘水位 | 半天 | 长局不积累（按实测，紧迫性低于报告判断） |

## 7. 一句话结论

**报告的方向全对，最重的三处（payload_probe 崩、守卫放行裸 IP、DB 并发打架）我全部实测复现；
但它的「无法构建 / 46 个测试失败 / 27 条路由失效」是**导出包的问题不是仓库的问题**，
「events 100~300 MB / 局」夸大了约 50 倍。**

它**漏掉的**是 F821 里最值钱的 4 条：两个「flag 已出现但没交」的催交提示一直是死的。
如果只做一件事，就做第 1 项：三个 import，恢复 6 个能力。

---

# 附：核验后已落地的修复（2026-12-10）

按「影响大、改动小」先做两批，**未构建镜像**（用户要求只改源码）。

## 已修

| # | 修复 | 文件 | 效果 |
|---|---|---|---|
| 1 | 补顶层 `from ..config import settings` | `agents/tools.py` | `payload_probe` 不再 NameError；`http_request` 的「探索 20 轮提醒」恢复 |
| 2 | 补顶层 `import json` / `import re` | `engine/loop.py` | antispin 重复命令检测恢复；`_research_progress_keys` 恢复；**两个「flag 已出现但未交」的催交提示从死变活** |
| 3 | 补顶层 `import json` | `graph/store.py` | `set_node_channel` 不再恒返回 False |
| 4 | `connect()` 加 `_connect_lock`，改为「先 `busy_timeout` → 再 WAL → 建表/迁移 → 全部成功才挂 `self._conn`」；失败即 close | `db.py` | 并发建连只建一条；失败不再留「能 SELECT 1 但没建表」的残缺连接（R1） |
| 5 | `ensure_alive()` 整体持锁、`close()` 串行化、新增 `_close_locked()` | `db.py` | 探活/重建原子化，不会再两人同时判定失效同时建连（R1/S2） |
| 6 | `record_flag()` 加 try，失败只 emit 一条 warn（含「不要重复提交」），仍返回 fid | `benchmark.py` | 落库失败不再把异常抛进 `report_flag`（R2） |
| 7 | 导出脚本补齐资产（`deploy/hosted-seed`、`backend/*.py`、`tools/{recon,loot,jailbreak,binsecrets,templates,oob,JSFinder}`、`tools/*.sh`、`tools/verify/*.py`）；加**资产自检，缺了就拒绝出包**；README 改引号 heredoc | `export-src-zip.sh` | 源码包可按文档构建、测试可收集（原 P0-4 的根因） |

新增回归测试 `backend/ctfagent/test_audit_fixes_db_and_imports.py`（12 条）。

**结果**：

- `ruff --select F821`：**10 → 0**
- 仓库内全量：**2143 passed / 0 failed / 26 subtests**（原 2131 + 新增 12）
- 从源码包解压后跑：**2144 收集 / 2120 passed / 17 failed / 0 收集错误**，
  17 个失败全部是「缺 deskb_data / 完整 wordlists」的数据缺失，已写进包的 README

## 一处**证伪**：R3 已经修过了

运行报告 R3 说「`kill_challenge_procs` 同步 `time.sleep`，每次关题冻结事件循环 ~3.1 s」，
并建议「一行 `to_thread` 就能解决」。

实测当前树的 `benchmark.close_challenge()` **已经**这么做了：

```python
# benchmark.py:1935
from .process_reaper import kill_challenge_procs
await asyncio.to_thread(kill_challenge_procs, pid)
```

全仓唯一的同步调用点是 `main.py:193`（进程退出前兜底），那时阻塞 3 s 无害。
所以 R3 属于**报告读的是旧快照**，不需要改。

## 尚未修（按优先级）

1. **Guard 出口**（P0-2）：裸公网 IP / 解释器代码体 / `/proc/*/environ` / `env` / `ctfagent.db` 仍放行 —— 唯一还没堵的 P0
2. `_stderr_task` 存引用（R5）、`_RESERVED` 换 token dict（R4）
3. `_activity_mono` 严格按角色匹配（R9）
4. `turn_must_close_sec 900 → 420` + 「本遍剩余 < 300 s 不开新回合」（R6）
5. events 保留策略（按实测量级，优先级低于报告判断）

## 第二批修复（速度项，2026-12-10 追加）

| # | 修复 | 文件 | 依据（四局实测） |
|---|---|---|---|
| 8 | `turn_must_close_sec: 900 → 420` | `config.py` | 48 个回合里 3 个正好撞 900s（907/909/907s），每次吃掉首遍 20 分钟的 75% |
| 9 | `cmd_long_wall_timeout: 1800 → 360` | `config.py` | 一条 `dirsearch`（`timeout 400`）单跑 132s，几条累加就把回合顶到硬闸；原值比首遍预算还长 |
| 10 | 新增 `pass_has_room_for_turn()` + loop 接线：本遍剩余不足一个回合就不开新回合 | `project_status.py` / `engine/loop.py` | 开了也必然被回合闸砍在半路，模型拿不到结果还白污染一次上下文 |

新增回归测试 `test_turn_cap_and_long_wall.py`（11 条），并把 `engine/test_turn_close.py`
里「回合闸 = 15 分钟」的断言改成新值，同时加了「回合闸必须小于首遍预算」的约束。

**结果**：仓库内全量 **2154 passed / 0 failed / 26 subtests**（原 2143 + 新增 11）。

源码包重新导出：`/home/kali/Desktop/ctfer/bak/ctf-agent-src.zip`（3.1 MB / 759 文件），
已含前两批 + 本批全部修改。
