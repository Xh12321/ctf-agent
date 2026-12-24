# 最新改造平台按需验收报告（2026-12-07）

## 范围

- 新任务 token，VPN `task_202612jat3rwkans`。
- 只跑 3 题：pace-02（1 旗）、pace-26（3 旗）、pace-27（3 旗）。
- 当前源码，不构建镜像；三路并发、Pi 32、项目内 3。
- 批预算保持默认 20/40/60 分钟。

## 平台结果

| 题目 | 结果 | 得分 |
|---|---:|---:|
| pace-02 | 1/1 完成 | 250 |
| pace-26 | 3/3 完成 | 1350 |
| pace-27 | 2/3，人工停止 | 900 |
| 合计 | 6 旗 | 2500 |

- 模型调用：541 次。
- 记录成本：约 `$0.886884`。
- G0 自动路由：3 次，全部 `recorded=true`，真实 route.json 已写，原命令继续执行。
- `session_rotation=0`，没有 Token 早轮换。
- 未看到 unknown tool、软超时或工具 Schema 拒绝。
- 两道已完成题的记忆蒸馏日志出现“已沉淀…已蒸馏跨局路线/方法/思想”，说明 1 秒强杀问题已消失。
- `pi-models.json` 和 `/root/.pi/agent/models.json` 均已迁移：low/medium 透传，xhigh→high，成本字段存在。
- 收尾：3 题全部 close，平台 active=0，VPN 已断开。

## 新发现的潜在问题（高）

`pace-27` 在 2/3 后停滞：

- 约 6 分钟没有任何新事件；
- 容器内已无 Pi 子进程；
- run 仍显示 running；
- 最后一条 warning：
  > 本回合指派失败：flag-hunt（已有立足点…）：Pi 进程闸等待超时（全局 32 / 项目 3），放弃拉起 flag-hunt

直接触发条件已确认：**镜像环境 `CTF_AGENT_PI_PER_PROJECT=3`，lead 加两个热 Worker 已占满项目内 3 个 hunt 名额，热会话后的 flag-hunt 无法启动**。finding-review 不计入 hunt 名额，此前把它当成占槽角色是错误判断。之后回合直到 8 分钟 turn_hang 才可能收口，造成明显停滞。

这属于两个层次：

1. **项目内槽位配置问题**：3 任务并发时项目内 3 槽不够容纳 lead+热 Worker+flag-hunt；应改为 4（3×4=12，仍低于全局 32）。
2. **生命周期问题**：worker 启动失败后，不应等待完整 turn_hang 才收口；应在 gate 超时时快速结束本回合并让下一回合重新派工。

## 已修复

- `Dockerfile`、`Dockerfile.tsecbench`：项目内 Pi 槽从 3 调整为 4。
- `config.py`：turn_hang 从 480 秒调整为 300 秒。
- `session.py`：初始 spawn、delegate drain 前回收跨回合遗留且未被使用的 Worker 会话；保留 lead、当前 active、queued、review。
- `session.py`：Pi 闸超时记录 `_force_turn_close`，当前 slice 只收掉非 lead 的剩余 hunt 并立即进入下一回合，不再等待 8 分钟。
- `pi_runtime.py`：新增可区分的 `SpawnSlotTimeout` 和只读槽位诊断。
- 回归：新增 `test_spawn_slot_recovery.py` 7 项；专项 36 passed；全量 **1916 passed + 26 subtests**。
- 未构建镜像；生产镜像需按新 Dockerfile 重建后才采用 4 槽。

## 结论

- 最近整改的多项机制真实生效：G0、多旗推进、reasoning 映射、记忆蒸馏、总墙钟/未知工具未出现回归。
- “项目内 3 槽 + 启动失败等满 turn_hang”是当前最值得优先修的高风险问题，已影响实际得分；修复已完成但未新镜像实跑复验。
- 不能把本次 6 旗与历史 7 旗直接比较为性能回退；本轮在 2/3 时人工停止，且停因已定位并修复。
- 数据快照：`/home/kali/p82run/data-post-diff-validation.tgz`。
