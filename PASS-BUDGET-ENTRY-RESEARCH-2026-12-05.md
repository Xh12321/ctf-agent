# 按遍预算与入口并行研究整改报告（2026-12-05）

## 1. 目标

落实用户提出的两点：第一遍充分做 20 分钟、第二遍继续 40 分钟；同一遍重启继承进度，第三遍不能快速重启循环。知识库从“卡住才救场”前移到“入口有可靠命中就并行研究”。

本轮代码保留在工作树，未 commit。

## 2. 按遍累计预算

### 新默认值

```text
CTF_AGENT_RUNTIME_HARD_STOP_SEC=1200
CTF_AGENT_RUNTIME_HARD_STOP_PASS2_SEC=2400
CTF_AGENT_RUNTIME_HARD_STOP_PASS3_SEC=0
CTF_AGENT_RUNTIME_HARD_STOP_PASS_STEP_SEC=0
CTF_AGENT_BENCHMARK_MAX_LAUNCH_ATTEMPTS=12
```

### 状态语义

`hunt` 新增：

- `pass_n`：当前遍次；
- `pass_elapsed_sec`：当前遍累计活跃时长；
- `pass_budget_exhausted`：当前遍预算已耗尽，下一次只推进一次。

保留 `elapsed_sec` 作为全题总活跃时间。规则：

1. 同一遍后端重启、会话恢复：继承当前遍剩余预算，不重新送 20/40 分钟。
2. 第一遍耗尽：下一次进入第二遍，当前遍计时清零，第二遍预算 40 分钟。
3. 换遍标记只消费一次；旧 `runtime_cap` 不再清空新遍次状态。
4. 第二遍耗尽：默认不自动第三遍，不创建 run、不启动容器。
5. 第三遍仅项目配置 `targeted_retry=true` 或 `targeted_retry_reason` 非空时允许；禁止第四遍自动延伸。
6. `benchmark_run_budget_sec` 如显式开启，也按当前遍累计，不再按 run 重置；默认 0，由 runtime cap 控制。
7. 12 次总启动上限继续作为短会话故障保护，不替代正式遍次预算。

autopilot、loop、UI 展示共用同一 pass 状态；第二遍 fresh-angle 由新状态驱动。

旧真实运行 env 已同步清理旧的 5 分钟覆盖和 900 秒覆盖项：下一次运行将使用 1200/2400/0，first-pass dwell/floor 均为 1200，`benchmark_run_budget_sec=0`。

## 3. 入口并行研究

### 触发条件

必须同时满足：

- 尚未运行过 research，`research_entry_enabled=True`；
- 攻击图存在已确认、非 target 节点；题面、未验证自述和 target 节点不能触发；
- 先用本地 `K.build` 检索，不先调用研究模型；
- 有带 title/path 的高相关 card，或有明确产品版本支撑的 vuln。

高相关卡包括反序列化、沙箱、SSTI、SSRF、XXE、路径穿越、SQL 注入、条件竞争、双重归一化等。泛容器逃逸、泛 include、泛编码等弱相关卡不会仅凭服务描述触发 entry。

### 执行与预算

- entry 与 lead/worker 并行，不阻塞正常解题；
- entry 只占公共 `research_per_run=2` 中的一次，仍保留一次后续 stall 研究；
- 研究仍为只读，12 次工具、360 秒超时；
- 方法卡仍走原 verified 验收和当回合 delegate；
- 不迁移旧 flag、旧题答案或旧容器地址。

## 4. 验证结果

### 全量与行为测试

```text
.venv/bin/python -m pytest -q backend/ctfagent
1478 passed, 26 subtests passed in 282.58s

关键 pass/entry/运行时测试（最终文本修复后）
53 passed

mock 平台 selfcheck
18/18 PASS
```

新增覆盖：同遍 10 分钟后恢复仍剩 10 分钟、首遍耗尽只进第二遍且 40 分钟、第二遍无第三遍、两种 targeted 授权、启动上限、旧状态迁移、loop 建 run 前阻断、UI 累计、entry stall=0 触发、无事实/无 KB 不触发、泛卡不触发、entry 只一次并保留 stall 额度、当回合 delegate。

`py_compile`、`git diff --check`、严格 UTF-8/新增乱码扫描均通过。

### 真模型 mock

#### mk-research 初验

- stall 阈值设为 100，entry 确实能提前触发。
- 初版质量门命中了容器逃逸/include 泛卡，方向不够可靠。
- 随后收紧高相关 term 门，避免为了“提前研究”把执行者带偏。

#### mk-hard 有效复验

- entry 在启动约 56 秒后触发，stall 仍为高阈值，不依赖卡住救场。
- 约 37 秒后研究完成，产出 1 张路径穿越相关方法卡，`delegated=true`，当回合交给执行者。
- 本次 6 分钟 mock 未得到正确 flag，因此只证明“提前检索→出卡→执行”链路成立，不宣称已经提速或提高 solve rate。

## 5. 结论与后续

- 20/40 分钟现在不是简单每 run 重置，而是可恢复、只推进一次的按遍预算，已从代码和测试上消除第三轮秒停重排路径。
- 知识库已能在确认事实和高相关本地命中时提前参与，不再只等 stall；同时保留成本控制和质量门。
- 尚需下一次有效真实平台任务验证：20 分钟首遍完成数、40 分钟第二遍增量、entry 方法卡被执行率、知识命中题的首旗时间和每旗成本。
- 真实 A/B 应使用同模型、同题、干净环境，分别比较 entry research 开关，避免把模型随机性或额外时间误认为知识收益。
