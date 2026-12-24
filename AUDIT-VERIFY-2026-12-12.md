# 审计报告《还能改什么-2026-12-12》核验

> 被核对象：`/home/kali/Desktop/ctfer/bak/ctf-agent-src.zip`（783 文件，2026-12-12 包）
> 核验方式：读码 + 在本机仓库跑测试 + 从 p103/p102 生产库复算
> 结论口径：✅ 成立 / ❌ 不成立 / ⚠️ 部分成立或数字不符

---

## 0. 一页结论

12 条主张里：**9 条成立**、**1 条不成立（且是高估了问题）**、**2 条数字/措辞不准确**。

最重要的那条（时间预算被吃掉）**完全成立**，而且在我们实际用的 600 秒预算下**比报告说的更严重**：

| | 报告口径（首遍 1200s） | 我们的实际配置（600s） |
|---|---|---|
| 回合闸 | 420s | 420s |
| 最后一个回合最晚可在 | 780s | **180s** |
| 每遍放弃 | 420s（35%） | **420s（70%）** |

---

## 1. ✅ `need_sec` 用满了回合闸全长（最高 ROI，成立）

**证据**

```python
# engine/loop.py:3976
and not pass_has_room_for_turn(budget_elapsed, runtime_hard, _turn_cap)
#     pass_has_room_for_turn(elapsed, hard, need) = (hard - elapsed) >= need
```

`_turn_cap = settings.turn_must_close_sec`（默认 420）被当作 `need_sec` 传入 —— 即"剩余时间不足
**完整一个回合**就不开新回合"。

而短回合并不会被砍半：

```python
# engine/loop.py:5154-5156
turn_timeout = (attack_remaining if turn_timeout <= 0
                else min(attack_remaining, turn_timeout))
```

`grep turn_min_useful_sec` → **0 命中**，报告说的"test7 没有采纳"成立。

**结论**：✅ 成立。这是我们所有改动里性价比最高的一条（15 分钟，换 15~70% 的有效解题时间）。

---

## 2. ✅ 二进制/逆向"有枪没战术"（成立）

`tools/CAPABILITIES.md`（587 行）关键词实测：

| 关键词 | 次数 | 关键词 | 次数 |
|---|---|---|---|
| 逆向 | **0** | sql | 7 |
| angr | **0** | 上传 | 8 |
| checksec | **0** | 序列化 | 6 |
| ghidra | **0** | jwt | 2 |
| ROPgadget | **0** | pwn | 2 |
| pwntools | 1 | seccomp | 1 |

报告的结论（二进制方向"没有决策树"）成立；个别计数与报告略有出入（sql 7 vs 10、seccomp 1 vs 3），
不影响判断。

---

## 3. ✅ 6 个一次性分析脚本（成立）

`backend/analyze_battles.py`、`analyze_faults.py`、`analyze_roundtrips.py`、`analyze_slow.py`、
`analyze_stop.py`、`analyze_wallclock.py` —— 全部硬编码 `data/ctfagent.db`，各自回答一个问题。

---

## 4. ❌ **M4 观察者"7 次全 ok"不成立**（这次审计唯一的事实性错误）

报告说："M4 观察者：判定 7 次，全部 `ok` —— 零有效出手"。

**从 p103 生产库复算的实际结果**：

```
pace-19 | 观察者门槛：轨迹 12 条 → 请模型
pace-19 | 观察者判定：loop — tomcatwar.jsp已返回200，先确认该shell能否执行命令，
                    别再对同一端点反复重发相同classLoader payload。
pace-26 | 观察者判定：ok
pace-21 | 观察者判定：ok
pace-19 | 观察者判定：ok
pace-26 | 观察者判定：ok
pace-21 | 观察者判定：ok
pace-26 | 观察者判定：ok
```

即 **1 × loop + 6 × ok**，不是 7 × ok。而且那次 `loop` 是**真实有效的干预**
（它指出"已经 200 了就别再重发同一 payload，先去验证 shell 能不能执行"），
命中的正是本轮**从 2/3 变成 3/3** 的那道 `pace-19`。

> p102 局：2 次判定，都是 ok。

**结论**：❌ 不成立。"零命中所以该关掉 M4"这个推论因此失去主要依据（命中率确实低：1/7，
但它是唯一一次出手就命中了关键题）。

---

## 5. ✅ M3 `excl=0`（成立）

p103 十次注入块读数全部 `excl=0`。M3 这一局确实零内容。

---

## 6. ✅ M3 与 M5 阈值互相矛盾（成立）

```
graph/store.py:1773        out = [v for v in groups.values() if v["count"] >= 2]   → 2 次
agents/stoploss.py:160     def stop_note(signals, *, min_kind: int = 4, min_repeat: int = 4)  → 4 次
```

两段文本说的都是"换维度"，但一个说 ≥2 次、一个说 ≥4 次，模型会看到两个不一致的门槛。
报告建议"M5 只判定与记账、M3 只渲染"是合理的方向。

---

## 7. ✅ 车道 6 > 平台实测 3（成立）

```python
# backend/ctfagent/benchmark.py:2757-2759
lane_scene_cap  = settings.benchmark_scene_slots    # config.py:326 → 3
lane_attach_cap = settings.benchmark_attach_slots   # config.py:327 → 3
limit = lane_scene_cap + lane_attach_cap            # 6
```

而平台实测每账号 3 个并发（第 4 个 409 `invalid_state`）。

容量满后的处理也如报告所述会**退避重试**：

```python
# benchmark.py:1086
if is_capacity_error(e) and i + 1 < max(1, retries):
    await reconcile_orphan_containers(parent_id)
    await asyncio.sleep(1.2 * (i + 1))
    continue
```

---

## 8. ⚠️ `resource_unavailable` "把题标死"（部分不成立）

报告说这条路径是 `_mark_resource_unavailable()` + `raise`，暗示永久标死。实际代码里**有退避重试**：

```python
# benchmark.py:964-980
failures = cfg.get("resource_failures") + 1
base = settings.benchmark_resource_retry_backoff_sec  # 默认 120
cfg["resource_next_retry_at"] = now() + min(600, base * failures)
# 且 resource_retry_allowed() 在 1069/2872 两处被真的用于放行重试
```

所以它**不是永久标死**，是"隔离 2~10 分钟后再试"。

但它**没有**报告建议的后半段：8 小时任务末尾专门补扫"曾因资源失败、未尝试过"的题。
这条建议成立。

---

## 9. ⚠️ "README 写 17、实测 22"（数字不符）

我按正确 PYTHONPATH 在解压后的源码包里实跑：

```
19 failed, 2282 passed, 6 skipped, 26 subtests passed
```

其中 `test_process_reaper::test_self_and_ancestors_are_never_marked_or_killed` 是**跑法伪失败**
（pytest 被 nohup 挂到 PID 1 时必失败，仓库内跑同样会挂）→ **真实失败 18 条**，不是 22。
失败原因与 README 描述一致（缺 `deskb_data` / `wordlists`）。

`README-SRC.md` 里写的确实是 **17**。所以差值是 17 → 18（1 条），不是 17 → 22（5 条）。
报告中"多的 5 条是缺 fuser/.gitignore"这一点，在本机没有复现。

---

## 10. ✅ 文档与代码不一致（成立，其中一条是我写的）

1. **"检查点排在注入最前"是错的**（我自己在 §17 写的）。实际 `_ckpt_text` 在
   `coverage=(...)` 拼接链里排**第 17 项**（`loop.py:5099`），前面还有 probe/handoff/kb/bypass/
   methods/family/exh/blackboard/flag-candidate 等 16 段。
2. **`projects.clear_accepted_flags` 是死代码**：全仓只有它自己的测试在调用；
   生产路径的清理发生在 `instance.advance_instance()`（`out.pop("accepted_flags")`）。

---

## 11. ✅ 工程卫生（成立）

- 无 `pyproject.toml`、无 `.github/workflows`；
- 150+ 条新测试仅靠手动 `pytest`。

---

## 12. 建议类条目（非事实，逐条给我的判断）

| 报告建议 | 我的判断 |
|---|---|
| 不要再加第 12 条机制 | **同意**。M3 零命中、M4 1/7，先做减法 |
| 不补解释器绕行（`python3 -c urlopen`、`bash /dev/tcp`） | **同意**。风险/收益不划算，记录在案即可 |
| 不重建镜像 | **同意**（已在 12-12 重建过一次，`agent10` 可用） |
| 不做 M1 一次性 worker | **同意**。9/9 的成绩不支持这个改动 |
| 先做 need_sec（第 1 条） | **强烈同意**，且我们 600s 预算下收益比报告估计更大 |
| 二进制路由（第 2 条） | 同意是"唯一能改天花板"的一条 |

---

## 13. 建议的落地顺序（按核验后的确信度）

1. **`need_sec` 420 → 180**（15 min，✅ 已证）—— 性价比最高；
2. **M3/M5 合并 + 阈值统一**（1~2 h，✅ 已证矛盾）；
3. **`run_report` 8 个数**（半天）—— 报告里唯一能"让后续决策有据"的基建；
4. **车道 3+3 → 3**（1 h，✅ 已证）—— 不再白烧 409；
5. **二进制路由 12~20 条**（1~2 天）—— 唯一改天花板的一条；
6. M4 判据改跨回合（⚠️ 命中率低但已证明能命中，建议改判据而不是关掉）。

---

## 14. 核验后已落地的 4 项（2026-12-12 当日）

| # | 修复 | 改动 | 锁它的测试 |
|---|---|---|---|
| 1 | `need_sec` 用"最小有用回合" 180s | `config.turn_min_useful_sec=180`；`loop` 把它传给 `pass_has_room_for_turn`；`_turn_cap` 只保留"单回合最长"语义 | `test_turn_cap_and_long_wall.py` +2 |
| 2 | M3/M5 阈值统一为 `stop_threshold=3`；M3 有内容时不再重复注入 M5 文本 | `config` + `store.excluded_paths(min_count)` + `stoploss.stop_note()` 共读一个值；`loop` 去重并记日志「停损文本已并入…」 | `test_mechanisms_m3_m5.py` +2 |
| 4 | 车道总量闸 `benchmark_max_lanes=3` | `benchmark.py` 里 `limit = min(scene+attach, benchmark_max_lanes)` | `test_audit_fixes_2026_12_12.py` |
| 6 | M4 判据跨回合 | 环形缓冲 12 → 40；观察者窗口 24 条 | 同上 |
| — | 一局八个数 | 新增 `scripts/run_report.py` | 同上（含小库 smoke） |

**全量：2316 passed / 0 failed / 26 subtests。**

### 14.1 顺带回答了报告里那个"真正缺的一环"

报告 §3 说：「`停损命中` 只证明判定出来了，没证明模型听懂了。**建议先手工复算 p103 的 7 次停损**，
若 ≤1 次换维度，M5 的判据就得重写。」

`run_report.py` 直接算出来了（p103 三题）：

| 题 | 停损命中 | 命中后 3 个动作内换战术 |
|---|---|---|
| pace-19 | 2 | 1 |
| pace-21 | 2 | 2 |
| pace-26 | 3 | 2 |
| **合计** | **7** | **5（71%）** |

**结论：M5 确实改变了行为**（71% 的命中之后换了战术），判据不用重写，报告里那个
"若 ≤1 次就重写"的担忧不成立。

### 14.2 报告 §3 的其余 7 个数（p103 实测）

| 题 | 旗 | 每旗秒数 | 每旗成本 | 回合 | 每回合 input | 注入块 平均/最大 | 空转占比 |
|---|---|---|---|---|---|---|---|
| pace-19 | 3 | 116 s | $0.0404 | 3 | 34,154 tok | 930 / 1,343 字 | 0.0 |
| pace-21 | 3 | 442 s | $0.2311 | 3 | 59,437 tok | 775 / 1,104 字 | 0.0 |
| pace-26 | 3 | 444 s | $0.2781 | 4 | 56,045 tok | 1,158 / 1,584 字 | 0.0 |
| **合计** | **9** | — | **$0.2012/旗** | — | — | — | — |

两个新事实：

1. **每回合整条指令约 34k~59k tok**，而注入块只有 0.8k~1.6k 字（≈0.5k~1k tok）——
   注入占比 **约 2%**，不是指令变大的主因；
2. **空转回合占比 0.0** —— 这三局没有出现"开了回合但没产出"的情况。

### 14.3 仍未做（按报告优先级）

| 报告条目 | 状态 |
|---|---|
| #2 二进制/逆向路由 12~20 条 | 未做（1~2 天，唯一改天花板的一条） |
| #5 主开关 `MECHANISMS_PROFILE` + 一题三跑 | 未做（2 h + 一局） |
| #7 `resource_unavailable` 末尾补扫 | 未做（2 h；退避重试本来就有） |
| #9 README 预期失败数 17 → 18 | 未做（10 min；核验实测 18） |
| #10 CI（ruff F821/F811/E9 + pytest + 注入字数上限） | 未做（2 h） |
| #11 `effective_challenges` 先易后难 | 未做（半天） |
| #12 `wait_port`/`wait_file` | 未做（1 天，见 REMAINING-WORK M14） |

---

## 15. 第二批落地：CI / README 数字 / 二进制路由（2026-12-12 当日续）

### 15.1 CI（报告 §7.1，#10）

| 文件 | 作用 |
|---|---|
| `pyproject.toml` | ruff 只查 `F821/F811/E9`；pytest 配置（去掉重复 `-q`，见下） |
| `.github/workflows/ci.yml` | ruff → 后端测试（跳过依赖大数据包的用例）→ 注入预算 |
| `scripts/ci.sh` | 本地同款，`--fast` 只跑 ruff + 注入预算（15 秒，提交前用） |

**跑 ruff 时抓出 4 个真实的 F811（重复定义）并修掉**：

| 位置 | 问题 | 处理 |
|---|---|---|
| `agents/tools.py:716` | 本地 `_norm_host` 覆盖了 `scope._norm_host`（后者还会处理 `::ffff:` 映射） | 删本地版，统一用 scope 的（行为更好） |
| `engine/ai_supervisor.py:12` | 模块级 `query_text` 从未使用（函数内另有 import） | 删模块级 import |
| `engine/supervise.py:609` | 本地 `intent_tactic` 与 `advisor_bind` 导入版逐字相同 | 删本地重复 |
| `memory/evolve.py:704` | 同一函数内二次 import `query_text` | 去掉重复 |

### 15.2 README 预期失败数（#9）

`17` → **`18`**，并写明口径：解压包实跑 `19 failed`，其中 `test_process_reaper`
那 1 条是「pytest 被 nohup 挂到 PID 1」的跑法伪失败，前台跑会通过。

### 15.3 二进制/逆向路由（#2，本次做的最小集）

新增 **`tools/pwnkit.py`**（7 个子命令）：
`info`（保护/架构/链接/seccomp 线索）、`rop`（gadget 搜索，ROPgadget→pwntools 回退）、
`fmt`（`%N$p` 偏移扫描）、`libc`（版本 + system 低 3 位）、`shell`（orw/execve shellcode）、
`seccomp`、`menu`（交互式字符串线索）。

在 `capability_index.py` 的 `ROUTES` 里补 **14 条**"形状→命令"（全部指向真实存在的文件）：

| 形状 | 命令 |
|---|---|
| 拿到 ELF 不知保护 | `pwnkit info <file>` |
| NX 开 / PIE 关 / 要 ret2libc | `pwnkit rop <file> --grep pop,rdi` |
| 有 Canary 无泄漏点 | `pwnkit rop --grep leave`（转 .bss/GOT/format） |
| 疑格式化串 | `pwnkit fmt <file> --count 30` |
| 给了 libc.so | `pwnkit libc <libc.so.6>` |
| seccomp 只放 ORW | `pwnkit seccomp` → `pwnkit shell --type orw` |
| 要 shellcode 字节 | `pwnkit shell --type orw/execve` |
| 交互/菜单题 | `pwnkit menu <file>` |
| .NET/APK/固件 | `binleak.py` |
| 可疑常量/加密 | `binsecrets.py fp` |
| 藏密 | `binsecrets.py xor` |
| 汇编/字节码 | `deskb.py doc 逆向` |
| 多架构固件 | `pwnkit info` + qemu/gdb-multiarch |
| 需符号执行 | `deskb.py doc CTF实战配方` + z3 |

`CAPABILITIES.md` 由 242 条 → **256 条**（重新生成，未手改）。
逆向相关关键词计数：`逆向` 0→1、`pwn` 2→11、`pwntools` 1→3、`格式化` 0→3、`seccomp` 1→2。

### 15.4 顺带抓到的一个真 bug：M9 渲染无上限

写"注入块字数上限"测试时，构造最坏情况发现 **`memory/family.py` 的 M9 渲染没有上限**：
5 张卡就能长到 **1,642 字**（九段注入里唯一可能把指令顶爆的一段）。
已加 `max_chars=600` + 逐条截断，并新增 `test_injection_budget.py`（3 条）锁死：
每段 ≤ 自己的上限、六段合计 ≤ 2,600 字。

### 15.5 状态

**全量：2319 passed / 0 failed / 26 subtests**；`bash scripts/ci.sh --fast` 通过。

报告里仍未做：主开关 + 一题三跑 A/B（2 h + 一局）、`resource_unavailable` 末尾补扫（2 h）、
`effective_challenges` 先易后难（半天）、`wait_port/wait_file`（1 天）。

---

## 16. 第三批落地：档案开关 / 先易后难 / 资源补扫（2026-12-15）

审计待办里最后三项**纯代码**的部分全部做完。剩下的 A/B 实跑被平台挡住了（见 §16.4）。

### 16.1 `MECHANISMS_PROFILE` 主开关

新增 `backend/ctfagent/mechanisms.py`：**一个**事实来源，8 条机制各有名字。

| 档案 | 含义 |
|---|---|
| `all`（默认） | 8 条全开（现状） |
| `off` | 全关 —— A/B 的对照组 |
| `core` | 只留纯代码那 6 条（M2/M3/M5/M9/M11/M12），关掉会请模型的两条 |

三条纪律（缺一 A/B 就失去意义）：

1. **只关机制，不关正确性修复**：`off` 组**不**关重复提交去重、坏值形状闸、
   实例重建清缓存、Guard 出口 —— 否则测的是"连 bug 一起修"；
2. **连模型调用一起省**：M4 观察者与 M10 反驳者各是一次 20s 上限的串行调用，
   只关注入不关调用 = 没省到钱。测试断言 `off` 组**模型调用次数为 0**；
3. **数据链不破坏**：台账/检查点**照常写**（它们是别的机制的数据源），
   只是不注入指令、不请模型。

接线：`loop.py` 里 8 个注入点全部加闸；启动日志打一行
`[startup] 机制档案=off 开启=(无) 关闭=...`（A/B 时能从库里确认跑的是哪组）。

`test_mechanisms_profile.py` **9 条**。

### 16.2 先易后难（审计 §11）

`schedule_fill_ids(..., difficulty_first=True)`：按平台 `difficulty` 排
（easy=0 < medium=1 < hard=2，未知排最后），同档内仍按原 `seq`（focus_rank/题号）。
默认**开**（`benchmark_difficulty_first=True`），关掉时行为逐字不变。

理由：8 小时任务的总旗数取决于先啃简单题；hard 题在有限遍次预算里大概率打不完，
先占槽就是白占。

实测：

```
先易后难: ['easy1', 'med1', 'hard1']
原顺序  : ['hard1', 'easy1', 'med1']
```

### 16.3 资源冻结题末尾补扫（审计 §6.1）

`benchmark.sweep_resource_blocked(parent_id)`：每轮 autopilot 填槽前扫一遍，
把**因平台资源失败被冻结**的题重新放回队列。

判据三条（避免误伤）：
- `environment_block.kind == "platform_resource_unavailable"`（环境真的坏了 → 不动）；
- **没有已拿到的旗**（打过一半的题不是"白送的分数"，不该重置）；
- 放回时清掉 `environment_blocked` / `completion_reason` / `resource_failures`，
  并把 `autopilot` 置回 True。

背景：`pace-22` / `pace-25` 多次 503 `resource_unavailable`，连续 3 次后被
`environment_blocked` **永久**关掉 —— 但那只是一次性的资源问题，不是题不可解。

### 16.4 A/B 实跑被平台挡住（如实记录）

两个历史 token 都已失效：

```
v6-token -> 409 {"code":"invalid_state","message":"task task_2026128oxnoz4v9y already finished"}
v5-token -> 409 {"code":"invalid_state","message":"task task_2026128uoreo2x1m already finished"}
```

所以"一题三跑 + off 组对照"要等**新 token**。开关本身已就绪且有测试覆盖，
拿到 token 就能直接跑：

```bash
# A 组（现状）
CTF_AGENT_MECHANISMS_PROFILE=all
# B 组（对照组）
CTF_AGENT_MECHANISMS_PROFILE=off
```

**建议的对照矩阵**（3 题 × 2 组）：A 组复现 9/9，B 组 `off`；
若 B 组旗数掉到 6/9 以下 → 机制确实在起作用；若 B 组也 8~9/9 →
说明这轮提分的真正原因另有其人，下一轮该把预算花在二进制路由上。

### 16.5 状态

**全量：2337 passed / 0 failed / 26 subtests**；`bash scripts/ci.sh --fast` 通过。

---

## 17. test8 审计核验（2026-12-15）：**P0 确认成立，已修**

对象：`test8-report.md`（针对 12-15 06:37 导出的 758 文件包）。

### 17.0 一句话

报告说的 P0 **成立**，而且是我自己的错：新增的主开关把**唯一证明过有用的那条机制**
（M4 观察者）在默认档案下关掉了，而它的测试是**同义反复**（断言源码里有这行，
而不是跑起来是这个行为）。已修，并补了行为级测试。

### 17.1 P0：`_obs_gate` 未绑定 → 观察者静默消失 ✅ 已修

**我先自己复现，没有直接采信报告**：

```
all + 门槛不满足 -> _obs_gate=False
all + 门槛满足   -> NameError: cannot access local variable '_obs_gate'
off              -> _obs_gate=False
```

根因：`loop.py` 里 `_obs_gate` **只在"档案关闭"分支赋值**，
默认档案 `all` 走到读取时是未绑定局部变量 → `NameError`
→ 被外层 `except Exception: _observer_text = ""` 吞掉
→ **功能打开反而崩，关闭时才正常**。

**修法**（比报告的方案 A 更好一点）：把判定抽成**纯函数**
`loop._observer_gate(trace)` 与 `loop._refuter_enabled()`，
调用处不再有"只在某个分支赋值"的形态。反驳者侧（`_rf_claim`）一并改成同一形态。

**并且**：`_obs_task` / `_rf_task` 预初始化在 try 之外 ——
否则 try 里抛异常时 gather 块读到未绑定局部变量，**同一个 P0 原地复发**。

### 17.2 测试形态的自我检讨（报告 §2.3 说得对）

原测试是同义反复：

```python
if M.enabled("observer"):            # ← 测试自己在模拟 loop 的 if
    asyncio.run(OB.observe(trace))
assert calls["n"] == 0
assert '_mech_on5("observer")' in src  # ← 只 grep 字符串存在
```

新增 `test_observer_gate_behavior.py` **10 条**，全部**断言行为**：
直接调用纯函数，覆盖 3 种档案 × 门槛满足/不满足/轨迹为空/输入畸形，
外加一条"永远不抛"（抛了就会被外层吞掉变成静默消失）。

### 17.3 §9.3-① 停损对 `timeout after Ns` 全程失明 ✅ 已修

复现确认：`timeout after 90s` × 10 → `kinds={}`、`infra=10`、`stop_note=''`。

根因：`collect_signals` 里**先判 infra 再分类**，infra 直接 `continue`。
于是 `run_cmd` 撞墙钟（这场比赛最常见的墙）根本不产生失败类型。

**修法**：顺序反过来 —— **先分类，再判 infra**。
能分类的（timeout/refused/denied/notfound）一律算失败类型；
只有**认不出类型**的 502/503 才当环境抖动。

修后实测：

| 输出 | kinds | infra | stop_note |
|---|---|---|---|
| `timeout after 90s` | timeout×10 | 0 | ✅ 出信号 |
| `HTTP/1.1 403` | denied×10 | 0 | ✅ |
| `HTTP/1.1 404` | notfound×10 | 0 | ✅ |
| `502 Bad Gateway` | {} | 10 | （空，正确） |

**这意味着报告 §4 说的"71% 只覆盖半个样本"已修好** —— 现在覆盖到 `run_cmd` 那一类墙。

### 17.4 §9.3-② 台账 tactic 取错 ✅ 已修

原来取 `open_intents[0]` —— 那是"第一个还开着的意图"，**与本次失败无关**，
可能把正确战术标成"别再试"。

现在取**最近真正失败过**的那个意图（按 `failure_fingerprint` 匹配本回合失败类型），
找不到就留空（宁可空着也别标错）。

### 17.5 §9.3-③ `thinking_grace_sec=900 > 回合闸 420` ✅ 已修

原来 900s 的保护期**大于**回合闸 420s —— 回合闸会先把回合关掉，
这个保护**永远用不上**（够不着的保护 = 没有保护）。

现在夹到回合闸以内：`min(900, turn_must_close_sec)` = 420。
环境变量覆盖仍然优先。

### 17.6 §9.3-⑥ 观察者+反驳者串行 await ✅ 已修

原来一串 await（各 20s 上限）→ 最坏 40s，占回合 9.5%。

现在两处都改成 `asyncio.ensure_future(...)` 起协程，
在后面一次性 `asyncio.gather(...)` 取结果 —— **总耗时 = max 而非 sum**。
结果处理（记日志、更新台账、渲染文本）全部搬到 gather 之后。

### 17.7 §5.1 资源冻结题无限复活 ✅ 已修

原来复活时 `resource_failures = 0` —— 把"连续 3 次才冻结"的计数器也重置了：

```
失败×3 → 冻结 → 复活（清零）→ 再失败×3 → 再冻结 → 再复活 …
```

8 小时能烧掉几十次 start 请求和槽位。

现在三条：① 复活次数上限（默认 2）；② 距上次失败 ≥ 冷却期（默认 1800s）；
③ **不清零** `resource_failures`（保留证据，只是不再冻结）。
冻结时另记 `resource_last_failure_at` 供冷却判断。

### 17.8 §5.2 `pwnkit info` 无非 pwntools 兜底 ✅ 已修

报告说得对：`info` 是二进制题的第一步，它一失败后面 13 条路由全无从谈起。

新增 `_run_readelf_fallback()`：用 `readelf -h/-l/-s/-d` 读出
PIE（ELF 类型 DYN/EXEC）、NX（GNU_STACK 段 RWE）、Canary（`__stack_chk_fail` 符号）、
RELRO（BIND_NOW）。**两级兜底**：pwntools → pyelftools → readelf。

实测兜底函数输出：

```
（binutils 兜底模式）
  Type:  DYN (Position-Independent Executable file)
  PIE       : 开启（DYN）
  NX        : 开启
  Canary    : 无
  RELRO     : Full（BIND_NOW）
```

### 17.9 我们接受的两处更正

1. **「7 次全 ok」是我们先纠正的**（12-12 就纠正了，报告在 §4 确认）；
2. **「一遍只有 3 个决策点」被数据反驳** —— `run_report` 实测三题 3~4 回合解完、
   空转 0.0，E-1/E-2 两个实验不用做。这条我们在 12-12 也已经指出。

### 17.10 状态

**全量：2361 passed / 0 failed / 26 subtests**；`scripts/ci.sh --fast` 通过；
`ruff F821/F811/E9` 全仓 clean。

新增测试：`test_observer_gate_behavior.py`（10）、`test_audit_test8_fixes.py`（13）。

### 17.11 仍未做

| 项 | 说明 |
|---|---|
| **A/B 实跑** | 需要**新平台 token**（两个旧 token 均已 409 过期）。开关已就绪且 P0 已修，拿到就能跑 |
| **T1 schema 税** | 36 个工具 schema ≈ 9k~13k tok（整条指令的 26~38%），是真正的成本大头。报告建议 A/B 之后再做，别混进同一轮 |
| §9.3-④ | worker 链 `except: worker_instruction = ""`（两处）—— 报告未给严重性评估，未改 |
| §9.3-⑤ | 8 段注入塞在 `coverage` 中段 —— 顺序问题，收益低，未改 |
| §9.3-⑦ | Guard 两个解释器绕行 —— **双方同意不修** |
| M14 等待原语 | 未做（1~2 天） |
| 镜像重建 | 未做（`agent10` 里还是 12-12 的代码） |
