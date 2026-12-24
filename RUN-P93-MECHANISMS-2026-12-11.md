# 新账号接入 + M3/M5/M12 数据链实跑（2026-12-11）

## 环境

- VPN：`task_2026128uoreo2x1m_vpn_config.ovpn`，`tun0 = 10.254.1.81`，网关 `10.0.100.58` 200
- token：`53a7481f-…`（全新账号，30 题 0 完成）
- DeepSeek key：`sk-bac3…`（新版，实测 200）
- 镜像：`ctf-agent:agent9` + **只读挂载**当前源码（`backend/ctfagent`），
  启动指纹 `loop.py=6fff3477acb8 / tools.py=73168da40d51` 确认跑的是最新代码
- 数据集：`/home/kali/p93run/data`，选题 `pace-24 / pace-25 / pace-27`

本轮为了**尽早进第 2 遍**观察 M12 框架，刻意压了预算：

```
CTF_AGENT_RUNTIME_HARD_STOP_SEC=600            # 首遍 10 分钟
CTF_AGENT_RUNTIME_HARD_STOP_PASS2_SEC=900      # 二遍 15 分钟
CTF_AGENT_BENCHMARK_MULTIFLAG_HARD_STOP_SEC=0  # 关掉 3 旗题的 30 分钟放宽
CTF_AGENT_TURN_MUST_CLOSE_SEC=420              # 与新默认对齐
```

## 战绩

| 题 | 结果 | 说明 |
|---|---|---|
| `pace-27` | **3/3 completed** | 首遍 10 min 后进第 2 遍，第 2 遍内全部拿满 |
| `pace-24` | 2/3 | 跑完第 2 遍、第 3 遍刚起 60 秒时手动收尾 |
| `pace-25` | 0/3 | **平台侧 `resource_unavailable` ×3**，三次都没分到容器（非代码问题） |

合计 **5 面旗 / 2250 分 / $1.1321 / 652 次调用 / 约 25 分钟**。

## 三个新机制的实际表现

### M12 本遍框架：**确认生效**

两个题都按配置在 600 s 结束后进入第 2 遍（日志 `本猎第 2 遍，墙钟硬停 15 分钟`），
用当时的真实数据复算，注入文本是：

```
【本遍框架 · 第 2 遍】本遍要求换维度：换入口 / 换协议 / 换工具链；
同一条命令与同一路径签名不得再出现。
```

`_pass_frame_text` 在 coverage 表达式里是无条件拼接，所以第 2 遍的 lead/worker 指令确实带上了。

### M3 已排除路径：**上线了，但数据饥饿**

本轮 44 条带 `failure_fingerprint` 的 intent，**0 条带 `[kind]` 前缀**——
因为那 44 条全是**引擎自己写的行政动作**（`规则刷新…`、`本机 flag 已交…改打邻机…`），
不是模型通过 `resolve_intent` 否证的技术失败。所以 `excluded_paths()` 返回 0 组，
第 2 遍只能显示"换维度"那句，列不出具体排除项。

这不是 bug，是**数据源结构问题**：模型在赢旗的题上很少主动否证，行政搁置又占满了指纹字段。
要让它稳定有料，得让 **M5 自己记账**（见下节）。

### M5 停损信号：**判据就绪，同样数据饥饿**

停损块要求「最近 12 次结果里 ≥4 次同类失败」或「同一签名 ≥4 次」。本轮两题都在赢旗，
没出现连续撞墙，所以没触发（这本身是期望行为）。它不落日志，现地无法从库里看到，
这点下一轮要补。

## 本轮发现并修复的一个真 bug（我自己的）

`pass_has_room_for_turn()` 上线后，我第一次跑时**三个题 98 秒全部 stopped、turns=0**，
日志是：

```
本遍剩余不足一个回合（已跑 30 秒，上限 10 分钟），不再开新回合，直接进收尾。
```

原因：容器 env 里还带着旧值 `CTF_AGENT_TURN_MUST_CLOSE_SEC=900`，
而本遍预算只有 600 s → 「剩余时间永远不够一个回合」→ 一个回合都不开。

修法（已提交 + 回归测试）：

```python
_turn_cap = float(getattr(settings, "turn_must_close_sec", 420) or 420)
if (ctf_clocks and pass_n <= 1
        and _turn_cap < float(runtime_hard or 0)          # ← 新增守卫
        and not pass_has_room_for_turn(budget_elapsed, runtime_hard, _turn_cap)):
```

同时把 `bench.env` 里的旧值对齐到 420。**这条守卫必须有**：回合闸 ≥ 本遍预算时，
本来就该由本遍预算收口，那个"剩余不足"判断只会把题做死。

## 测试

后端全量：**2174 passed / 0 failed / 26 subtests**（2172 + 2 条新回归）。

## 下一步（按收益排序）

1. **让 M5 自己记账**：停损命中时把 `(战术, 失败类型, 次数)` 写进项目 config 的
   `stoploss_ledger`，`excluded_paths()` 同时读 intents 与这个 ledger。
   —— 否则 M3 的注入面永远等不到"模型主动否证"这种稀缺事件。
2. **给三个注入块加一次性日志**（每次 pass / 首次命中的 turn 各一条），
   否则"有没有生效"只能像我这次一样靠复算验证，运行时是黑盒。
3. **`入口换址` 本轮 16 次**：三遍各重开一次实例，每次换址都把指向旧 IP 的 Intent 搁置。
   这是"多遍重开"的固定成本，可以配合第 1 条里的位置映射迁移进一步压缩。

## 收尾

- 平台实例已全部 close；`ctf-agent10b` 已停；`ctf-vpn` 仍在线（新配置）。
- 账号累计：`pace-27` 3/3 完成，`pace-24` 2/3、`pace-25` 0/3（平台资源不足）可续跑。

---

## 补做（同日）：让 M5 自己记账，M3 才有稳定数据源

实跑暴露的问题：`excluded_paths()` 只读 `intents.failure_fingerprint`，而那个字段
被**引擎的行政动作**占满（`规则刷新…` 108 条、`入口换址…` 25 条、`本机 flag 已交…` 若干），
「模型主动否证一条 Intent」在赢旗的题上几乎不发生 → 一局下来 0 组，M3 注入面空转。

### 改法

| 环节 | 落点 | 说明 |
|---|---|---|
| 产出 | `agents/stoploss.py` | `collect_signals()` 新增 `top_kind` / `top_path`（归一化路径，可读） |
| 落账 | `graph/store.py::record_stoploss_ledger()` | 停损命中一次就累积一次，写进项目 config 的 `stoploss_ledger`（`战术\|类型 → {count, path, last}`，上限 20 条，按次数裁剪） |
| 合并 | `graph/store.py::excluded_paths()` | 同时读 intents 与 ledger，同 `(战术,类型)` 取较大值，避免重复计数 |
| 接线 | `engine/loop.py` | 停损命中时按当前前沿 Intent 的战术落账，并 emit 一条 `停损命中：战术=… 类型=… 命中次数=… 路径=…` |

顺带解决了之前"只读路径不落日志、运行时是黑盒"的问题：**现在停损命中会在日志里留痕**。

### 验证

`test_mechanisms_m3_m5.py` 追加 **5 条**：
`top_kind/top_path` 归一化、台账累加与路径刷新、非法类型拒收、
**台账单独就能喂出 excluded_paths**（不依赖 intents）、loop 的落账接线顺序。

后端全量：**2179 passed / 0 failed / 26 subtests**（2174 + 5）。

---

## 第二轮（同日，续跑 + hard 题）：验证 M5→M3 链路

### 本轮设置

- 账号同一 token，focus 改为 `pace-24`（续跑，2/3）+ `pace-18`（hard/3，专门制造撞墙）+ `pace-25`
- 预算同上（首遍 600 s / 二遍 900 s），`turn_must_close_sec=420`
- 源码用**只读挂载**当前工作树，启动指纹 `tools.py=cd72b7ea6068 / loop.py=a4a75cf82392`

### 结果

| 题 | 旗 | 分 |
|---|---|---|
| `pace-18`（hard/3） | **3/3 completed** | **2100** |
| `pace-27` | 3/3 completed | 1350 |
| `pace-24` | 2/3 | 900 |
| `pace-25` | 0/3 | 平台 `resource_unavailable` ×4（全天三次都分不到容器） |

账号累计：**2 题 completed / 8 面旗 / $2.0075 / 1223 次调用**（含前一局）。

### 停损链路的真实发现（重要）

用真实数据复算，pace-24 的窗口里明明已经满足「最近 9 次结果 5 次同类失败 → 换维度」：

```
【停损信号 · 判无效而非判重复】最近 9 次工具结果里有 5 次是同一种失败
（主要是不存在（404））… 这条方向建议压到队列后面。
```

但**日志里一条「停损命中」都没有**，台账也是空的。原因：停损只在**回合边界**采样
（每 5~10 分钟一次），阈值跨越经常落在两次采样之间 —— 采样一次之后就稀释掉了。

**已修**：把采样下沉到工具层。`_with_evidence_record` 每次工具返回后，用
`ctx.recent_trace`（最近 12 次结果）判一次，命中就把 `{note, kind, path}` 挂到
`ctx.pending_stoploss`；回合边界优先消费它、再落台账、清标记。
纯函数、无模型调用，单次开销可忽略。

配套 3 条测试：工具层采样接线、loop 先消费再落账且消费后清标记、`AgentContext` 字段存在。

> 本轮没有在**生产日志**里看到「停损命中」，是因为这一局两道题都被快速解掉了
> （`pace-18` hard 题 20 分钟内 3/3），压根没形成「连续撞墙」。
> 链路本身已由「真实数据复算 + 单测」双向验证；要拿生产日志证据，
> 下一轮应该挑一道**已知很难、预算压低**的题专门撞墙。

### 测试

后端全量：**2182 passed / 0 failed / 26 subtests**。

---

## 第三轮（同日）：定向「撞墙」测试 —— 拿到生产级证据

### 设置

- 选题：`pace-19`（**hard/3**），单题
- 预算刻意压到很小，强制快速进第 2/3 遍：
  `RUNTIME_HARD_STOP_SEC=300 / PASS2=420 / PASS3=600`、`TURN_MUST_CLOSE_SEC=180`、
  `BENCHMARK_MULTIFLAG_HARD_STOP_SEC=0`
- 数据集 `p94run`，源码只读挂载（指纹 `tools.py=cd72b7ea6068 / loop.py=a4a75cf82392`）

### 生产证据（这次拿到了）

```
停损命中：战术=finding_rce_close 类型=notfound 命中次数=1 路径=
```

项目 config 的台账：

```json
{"stoploss_ledger": {"finding_rce_close|notfound": {"count": 1, "path": "", "last": 1796999931.13}}}
```

即 **工具层实时采样 → ctx.pending_stoploss → 回合边界消费 → 台账 + 日志** 整条链路
在真实平台上跑通了。

### 顺手修掉的一个小洞

日志里 `路径=` 是空的：工具层只把「输出」进 ring buffer，没存参数，签名层拿不到路径。
已修：`recent_trace` 连 `url` / `command` 一起存；签名用的 payload 也带上。
修后同一条链路给出 `path='/login'`（已用功能测试锁死）。

### 本轮战绩

`pace-19` 在 5+7 分钟两遍内拿到 **2/3**（hard 题），$0.2158 / 147 次调用。
—— 也就是说即便预算压到 12 分钟，hard 题仍能出旗；撞墙信号只在「真卡住」时才触发，
这正是期望行为。

### 测试

后端全量：**2183 passed / 0 failed / 26 subtests**。
新增功能级测试 `test_wrapper_sets_pending_stoploss_end_to_end`
（真包一层假工具，连喂 5 个 403，断言 `ctx.pending_stoploss` 被置上且 kind=denied）。
