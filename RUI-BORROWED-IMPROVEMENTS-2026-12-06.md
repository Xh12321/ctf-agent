# rui 流程借鉴整改报告（2026-12-06）

本轮只借鉴四项与现有痛点直接相关的能力，没有引入 MariaDB、15/30 分钟轮次或额外 bypass 角色。

## 1. 实例代际与旧事实复测

- 每次平台 start+bind 成功递增 `instance_epoch`，记录平台实例 ID（若提供）。
- 实例变化后，foothold、cred、session、relay、channel、webshell、goal-shell 标为 `stale`，带 epoch 和 retest_required。
- 普通 vuln/source/CVE、已接受 goal:flag 和 flags 行不变。
- chain 快照过滤 stale 及其派生 finding/PIVOTS_TO，chain.json/brief 显示 STALE 与复测提示；旧 channel 不再复用。

相关真实临时 SQLite 测试覆盖两次 start、动态 stale、静态知识和 flag 保留。

## 2. 任务指纹隔离

- `mission_fingerprint = sha256(BENCHMARK_TOKEN)[:16]`，不记录 token 明文。
- 同 token 复用并 backfill parent；不同 token 创建不同 parent/namespace。
- 不删除旧数据，但不复用其它任务的子项目、flag、容器状态或目标地址。
- 测试覆盖 A→A→B→A 的恢复与隔离。

## 3. 平台连续确认

- 空题单/缺题连续 3 次才确认；前两次保留旧缓存和子项目状态。
- 容器健康仍只认 running/started/up/healthy；available 按现有语义不是健康。
- 非健康连续 2 次仅给 reopen_suggested，不自动重开；健康恢复清零。
- 同步异常不修改配置。

## 4. 遍末两阶段收尾

- 正常结束、异常、人工停止和取消统一进入 30 秒 wrap_up，先于 close_challenge。
- wrap 中本地拒绝攻击工具，只保存 chain.json、handoff.md、事件和 checkpoint。
- 清理本项目命令进程组、OOB、后台任务、交互会话和项目 Pi 进程；幂等，不能误杀其它项目。
- CTF 最后 30 秒不再开攻击 turn，不增加 turn/pass，不延长 20/40/60 预算，不产生第四遍。

## 验证

- 实例/任务/平台相关组合：145 passed。
- wrap 相关组合：87 passed。
- 全量回归：**1722 passed + 26 subtests**。
- 导出包：`/home/kali/Desktop/ctfer/bak/agent.tar.gz`
- 大小：2,035,053,960 bytes（1940.8 MiB）。
- SHA-256：`4471e38250269acb2a93bb1bab5c52ac512d467df131c810790e944f18b16e32`。
- gzip、docker load、启动 smoke、白名单网关和健康检查均通过。

未 commit。新能力仍需下一次真实平台运行验证实际得分收益，不把单元测试等同于实靶提升。
