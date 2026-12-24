# 运行测试续报整改（2026-12-09）

依据：`runtime-test-followup.md`（审计对源码包的运行测试续报）。

## R1 — Pi 槽超时快速收口会取消 lead 并丢结果【已修复】

审计结论属实。根因：

- `_force_close_remaining()` 的意图是只收 worker、保留 lead；
- 但循环 `break` 之后，`finally` 仍对所有剩余 `pending` 执行
  `_stop_tasks(..., halt_all=True)`，lead 未返回时会被 cancel；
- 本回合 lead 已生成的总结/证据随之丢失。

修复（`agents/session.py`）：

- 快速收口时先给 lead 一个有界宽限（`force_close_lead_grace_sec`，默认 20s）；
- 宽限内等 lead 自然返回并 `_take` 收集结果；
- 确实不返回才兜底取消，保持“回合必须终结”的既有语义；
- 其它 finally 路径语义不变。

新增配置：`config.py::force_close_lead_grace_sec = 20.0`。

### 回归（确定性复现）

`agents/test_spawn_slot_recovery.py::test_force_close_keeps_lead_result_even_when_lead_is_still_running`：

- 让 lead 阻塞到「快速收口」日志出现后才返回，确定性命中 force-close 与 lead 仍在运行的重叠窗口；
- **移除修复时该用例失败**，报错与审计一致：
  `AssertionError: worker-result`（lead 结果丢失）；
- 修复后通过；
- 同文件 8 项全绿（含被恢复的 `test_no_gate_failure_does_not_force_close`）。

## R2 — OOB 超时后进程组回收竞态【未复现】

- 本仓库 `backend/ctfagent/test_relay_oob.py`：**20 passed**（审计环境为 19 passed / 1 failed）；
- 审计自己也判断为回收时序/断言过强，未见仍在运行的监听器；
- 结论：暂不改实现。如需收敛，可把断言改为「有界等待 + 只检查非僵尸成员」。

## R3 — 源码包缺少 `tools/recon`，内网工具无法调用【已修复】

根因确认：源码打包脚本只收录 `tools/*.py` 顶层文件加 4 个子目录，
`tools/recon/` 未被包含；而 `agents/tools.py` 用 `from recon import lanrecon`
加载实现，于是 `fscan_run` / `lan_sweep` 在源码包里必然 ModuleNotFoundError。

修复：打包脚本新增 `recon`、`outsum`、`protocol` 子目录。

- 重新打包：638 文件，2,509,482 bytes；
- 解包后 `ctf-agent/tools/recon/lanrecon.py` 存在；
- 从源码包目录 `from recon import lanrecon` 导入成功；
- 本仓库 `test_p42_internal_net.py`：**10 passed**。

说明：审计方“缺 310/321 个 tools 路径”的结论仍成立——源码包本来就不是完整运行环境，
但被代码直接 import 的实现目录必须带上，否则“已注册的工具”实际不可用。

## 验证

- 全量：**2032 passed + 26 subtests**
- `git diff --check` 通过
- 源码包已重新生成：`/home/kali/Desktop/ctfer/bak/ctf-agent-src.zip`
- 未构建镜像，未 commit

## 边界

- R1 影响真实解题：抢槽超时回合可能丢失 lead 结论，导致线索丢失或下一回合重做。
- R2、R3 不影响托管镜像运行，只影响源码包审查与复现。
