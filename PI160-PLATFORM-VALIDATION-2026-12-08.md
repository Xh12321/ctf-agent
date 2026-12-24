# Pi 1.6.0 平台验证报告（2026-12-08）

## 测试配置

- 镜像：`ctf-agent:tsecbench`（Pi 1.6.0，Node 22.23.5）
- 源码：当前工作树挂载，所有角色 reasoning=max
- 平台：新 token，VPN `task_20261243r1cdsc5m`
- 只跑 3 题：pace-02、pace-25、pace-26
- 三路并发、项目内4槽、纯CTF关闭后台review

## 结果

| 题目 | 结果 | 首旗耗时 |
|---|---:|---:|
| pace-02 | 1/1 完成 | 112.6s |
| pace-25 | 2/3，验证范围停止 | 129.5s |
| pace-26 | 1/3，验证范围停止 | 648.1s |

- 平台最终 active=0，三题均关闭
- 新增正确 flag：4 面
- 模型调用：406 次
- 记录成本：约 `$0.852577`
- 本地 flag 记录：pace-02 250、pace-25 900、pace-26 450

## Pi 1.6 链路验证

正常：

- Pi 1.6.0 进程启动正常；
- RPC prompt/abort 正常；
- 工具扩展正常：`run_cmd`、`http_request`、`read_file`、`kb_search` 等实际返回 200；
- 多轮会话正常：thought 388、tool 442、tool_result 365；
- flag 提交与 wrap/close 正常：flag 4、wrap_up 3、challenge_close 3；
- G0 自动路由 3 次；
- supervisor 3 次、research 3 次；
- Pi 进程闸超时：0；
- Pi stderr 日志：无；
- unknown tool / extension_error / protocol error：无。

仅有两类正常告警：

- Redis 端口 ConnectionRefused（scout 记录“不记口令死路”）；
- 手动停止任务时关闭连接超时。

## max 映射

容器实际 `pi-models.json`：

```text
minimal/low → low
medium/high → high
xhigh/max/ultra → max
```

当前源码所有角色内部档均为 max；Pi 1.6 支持 `--thinking max`，没有再按旧 Pi 退化成 xhigh。

## 延迟观察

首批三个任务启动后：

- pace-02 首旗 112.6s
- pace-25 首旗 129.5s
- pace-26 首旗 648.1s

这是混合了题目难度、工具执行和 max 思考的端到端时间，不能单独归因于 Pi/max；但至少没有出现“全 max 导致链路卡死或 Pi 无法响应”。

## 重要边界

- 本次用 Pi1.6 镜像 + 当前源码挂载测试。
- 当前交付 `agent2.tar.gz` 是 Pi1.6 镜像，但**不包含后来全角色 max 的源码改动**；如果直接上传 agent2，映射仍是上一版。
- 本次未构建新镜像；如需 hosted 全 max，需要按当前源码重建。
- 数据快照：`/home/kali/p85run/data-pi160-validation.tgz`
