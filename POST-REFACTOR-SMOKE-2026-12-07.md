# 8 步改造后源码 Smoke（2026-12-07）

## 范围与限制

- 不构建新镜像，复用现有 `ctf-agent:comp2`，只挂载当前改造后源码。
- 原平台任务凭证均已结束，因此本轮使用本地 `mk-chain` + mock TSecBench，不宣称完成真实平台复测。
- 只跑 `mk-chain`，其它 mock 题未启动。

## 结果

- `mk-chain`：**3/3 完成，1200 分**。
- 从靶场启动到最后一面约 **271 秒**；run 时长 **271.9 秒**。
- 顺序：恢复会话 → 认证动作 → 最终身份升级。
- 模型调用：72 次，成本约 **$0.07948**。
- `session_rotation=0`，未发生 Token 误轮换。
- `wrap_up=1`，`challenge_close=2`（自动和手动幂等关闭）。
- 最终 mock active=0，Agent 与靶机均停止。

## 对 8 步改造的覆盖

- HTTP/模型调用、Turn-1、Worker、Token 水位、三旗进度刷新和 wrap 收尾均正常运行。
- usage 事件均带 `last_context_tokens`，没有累计账单导致提前轮换。
- 出现一次 DNS/alias 环境提示，仅为 advisory，未误判环境阻塞或成功。
- 本次只触发御主就绪探针，未形成一次完整长御主调用；异步 supervisor 的完整行为主要由 `test_turn1_background` 等单元测试覆盖，不能仅凭本题宣称全部实战验证。
- 第二、第三遍未触发，因为本题在第一遍完成。

## 验证

- 全量回归：**1777 passed + 26 subtests**。
- 本地 mock starts=1、submits=3、accepted=3、cumulative_score=1200。
- 现场：`tools/verify/last-run` 与 `/home/kali/p80run/data`。
- 未提交 commit，未构建或导出新镜像。

需要新的 BENCHMARK_TOKEN 才能继续做真实平台小范围复测。
