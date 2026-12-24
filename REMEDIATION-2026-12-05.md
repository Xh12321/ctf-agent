# ctf-agent 解题能力与速度整改报告（2026-12-05）

## 1. 范围与结论

本轮按“先正确性、再调度与多阶段、最后分层实测”的顺序完成整改。代码未 commit，工作树保留全部改动供复核。

核心变化不是继续堆提示词/工具，而是修复多条“机制存在但没有真正生效”的链路：成功口径、模型路由、缓存认证态、附件/题型传播、worker 知识供给、即时派工、RPC 生命周期、输出资源保护和多阶段执行。

## 2. 已落地整改

### P0：正确性

- **成功口径**：错旗达到 `WRONG_FLAG_CAP` 只产生 `wrong_flag_cap` 非成功停止；run 不再误写 completed。`audit_trend.py` 只按平台正确旗进度判定 solved。autopilot 阻塞该停止原因但不把它当 completed。
- **模型路由**：按“显式环境覆盖 > 角色路由 > 项目/model_chain > 控制台”原子解析 provider/model；不再被默认 `deepseek-flash` 覆盖。stall、鉴权失败、空回合、hang、模型链和死 CLI 均使用真正的 hunt 会话重建，正常回合继续池化。usage 记录实际 provider/model。
- **Pi 文本与配置**：一次性会话 `text_delta + message_end` 不再重复回答；动态 system prompt 按 hash 只重建变化角色；显式 Crypto/Misc/Web 不再被通用“逆向”文案送入 binary whitelist。
- **HTTP 缓存**：缓存键包含有效 Cookie/Authorization；写请求、登录/登出、Set-Cookie 安全失效；generation 防止在途旧响应复活。裸命令执行前后也接失效，裸 curl 写入带 generation 校验。
- **命令缓存**：不再缓存任意 Python、网络扫描、curl/wget、sqlmap/nmap/ffuf 等。仅保留少量本地只读命令；不做目录递归扫描，文件元数据开销为 O(参数个数)。
- **附件与题型**：导入时保存 `ctf_category/offline`，支持常见中英文及 forensic/stego 别名。no_scene 不再统一触发 reverse。缺附件在创建模型前 fail-fast，autopilot 不再反复占槽。
- **知识供给**：同一回合 lead 与 worker 共享知识结果，下一回合不重复注入。题型、附件名、服务参与召回；补齐 RSA/pcap/隐写信号，修掉 `ai` 等短词误命中。交互协议角色按题型选择知识域。

### P1：调度、运行时与多阶段

- **即时 delegate**：回合 wait loop 内消费并启动任务；同角色通过覆盖 prompt 的锁串行复用 PiSession，文本与工具增量均收集；未获 admission 的合法任务才留下回合。
- **活动感知收口**：lead 后默认 30 秒无活动宽限、180 秒最大宽限；活跃 worker 不被立即杀掉，flag/goal 优先。
- **超时隔离**：取消不响应时不得进入下一轮；interrupt/cancel/restart 后确认旧任务全部终结，否则 `turn_cleanup_failed` 非成功停止。
- **RPC 生命周期**：ACK false 立即失败；并发 prompt fail-fast；abort/close 可解锁；query/Supervisor 的 spawn、ACK、生成和重试共享绝对 deadline。busy 不误关正常会话，停猎 ACK 拒绝归一化为取消。
- **输出资源保护**：stdout/stderr 各默认 4 MiB 内存预览、64 MiB 原始硬限；超限保留 head/tail 与 0600 raw 文件，硬限杀进程组。`run_cmd` 事件和提示携带 raw 路径及 `output_limit`。
- **scout/sweep**：SSH 候选包含题内/服务相关小字典且有真实总预算；新增 scope 受限的 Redis PING/AUTH 小探针。sweep 改为 read-until-marker，真实逐条/总 deadline，超时保留部分输出并停止，不再串台。
- **自动触发**：Redis 在入口探测后按独立开关/预算执行；只有明确 SSH 或本地 sh/bash 会话自动 sweep，GDB/nc 不触发；结果按会话去重。
- **知识质量与卫生**：方法卡在证据读取失败时 fail-closed；补 Pwn/Crypto/Forensics 命令识别；ROP 路由补 `scan`；G0 只接受真实 route 记录；同族情报按题型与 project 来源过滤；工具库声明与镜像对齐。
- **统计口径**：多次 run 累计所有活跃时间；usage 单独表示真实 LLM 调用，thought+tool 仅表示活动事件；0-flag 按无已接受旗判定。

## 3. 验证证据

### 全量与协议回归

```text
.venv/bin/python -m pytest -q backend/ctfagent
1386 passed, 26 subtests passed in 247.19s

.venv/bin/python tools/verify/selfcheck.py
18/18 PASS
```

`git diff --check`、py_compile、严格 UTF-8/新增乱码扫描均通过。

### 真模型 + mock 平台：正常多步题

使用独立源码 `/home/kali/p68run/src-p1` 和独立数据目录，避免覆盖旧快照；选取 `mk-easy / mk-easy2 / mk-decoy / mk-hard`，运行 6 分钟。

- 选取题 **4/4 完成，1700 分**；mock starts=4，正确旗=4。
- 多步 `mk-hard` 从启动到正确交旗约 **166 秒**，成本约 **$0.0649**。
- 全部 run：4 个 `completed(goal=1)`；`FALSE_GOAL_WITH_NO_ACCEPTED_FLAG=0`。
- 实际记录 **8 条“本回合指派已启动”**，证明 delegate 不再等下一回合。
- usage 共 195 次，实际 provider/model 均为 `deepseek/deepseek-flash`。
- 容器正常退出，无本轮遗留 agent 进程。

证据保存在 `/tmp/verify-p1-web/`。

### 真模型 + mock 平台：缺附件

单独选取 `mk-attach`，运行 2 分钟：

- 平台 `starts=0`，模型 `usage=0`，未创建靶场、未消耗模型。
- run 为 `error(goal=0)`，项目为 `error/no_attachments`，不是 solved。
- autopilot 后续不再启动该题。

证据保存在 `/tmp/verify-p1-attach/`。

## 4. 不能直接外推的结论

- mock 结果证明本轮接线在真模型端到端路径中可工作，**不等于真实平台分数已提升**，也不给出虚构提速百分比。
- `mk-hard` 的 166 秒/$0.0649 位于既有 P84 对照范围内，但运行条件并非严格同一组 A/B，不能据此声称提升固定比例。
- TSecBench 的真实附件 endpoint 仍未知；当前先保证缺素材零浪费，**真实纯附件题得分能力仍需平台接口或人工补齐附件后验证**。
- Redis/SSH 内网第二跳要求目标先经已有 pivot 流程进入 Scope；本轮未在真实 b-01/b-02/b-03 上验证全旗提升。
- raw 输出文件会保留，后续需结合项目清理策略做 retention。
- 主循环和工具构建函数仍偏大，后续应在行为测试保护下继续拆分，而不是继续叠条件分支。

## 5. 建议下一轮真实验收

1. 用全新任务、全新 DB/workspace，按冷启动/允许记忆复用分开做至少 3 次逐题重复实验。
2. 真实平台优先复测 `b-01/b-02/b-03`：记录逐旗时间、14 旗完成数、失败终态和成本，不以单次最好成绩代替稳定性。
3. 平台提供附件接口后，导入 RSA/pcap/PNG/ELF/APK，分别验证题型、角色、知识域和真实解题。
4. 注入 429、平台抖动和长输出，复核资源上界与预算；将未知终态和孤儿进程保持为 0。
