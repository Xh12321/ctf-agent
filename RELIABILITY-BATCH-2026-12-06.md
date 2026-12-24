# 镜像托管前可靠性整改报告（2026-12-06）

## 1. 范围

本轮按用户确认实现第三遍 60 分钟，并完成评审后置、研究跨重启去重、环境阻塞收口、relay/OOB、scope/route 和平台差分/WAF 证据整改。代码保留在工作树，未 commit。本批没有新的真实平台跑分，不宣称新分数提升。

## 2. 按遍预算

```text
第一遍 1200 秒（20 分钟）
第二遍 2400 秒（40 分钟）
第三遍 3600 秒（60 分钟）
总计最多 7200 秒（120 分钟）
```

- 第三遍现在允许正常自动调度一次，不再需要 targeted_retry 才能进入。
- 同一遍的后端重启继承 pass_elapsed_sec，不重新获得整遍时间。
- exhausted 只推进一次，禁止第四遍自动延伸。
- `benchmark_max_launch_attempts=12` 继续作为异常短会话保护，不替代遍次预算。

## 3. 评审与评级后置

- 活跃 hunt 且 flag 未齐时，自动 rating/完整撰稿不占用执行槽；轻量二次证据复核保留。
- 通关、停猎或空闲期再 drain rating 和报告页面。
- 同一 finding+mode 的 running/done 不重复开，自动失败最多 3 次，单条超时有界。
- 停猎 drain 末尾补写缺失页面，最终导出仍使用原 DB 字段。

相关测试：73 passed。

## 4. 研究跨重启去重

- 项目 config 持久化 `research_state`：last_signature、last_run_at、run_count、failures、last_status。
- 新 ProjectAgent 恢复游标；同 entry 重启后不重新启动研究模型。
- 新证据签名仍可触发；次数限制、只读权限、12 工具/360 秒和当回合 delegate 不变。
- 状态写回合并最新项目 config，持久化失败不阻断主流程。

相关测试：20 passed。

## 5. 环境阻塞收口

- 两个不同 evidence_key 且 stop_recommended 才允许进入 `environment_blocked`；单一计数或混合类型不能误判。
- 其它主机仍有可推进 Intent 时只停止当前路线，不整题连坐。
- 整题环境阻塞是非成功、非 goal_reached，autopilot 不再自动重排。
- 平台资源持续失败按次数与原始证据进入环境阻塞，不与正常解题失败或任务结束混淆。

相关测试：9 项环境状态 + 36 项预算/资源/重试回归通过。

## 6. relay、OOB 与 WAF 证明

- report_shell/write_handoff 可自动登记明确、当前授权 host 的 RCE/webshell 通道；ssh/reverse-shell/未知类型/新公网 host/畸形模板均 fail-closed。
- 新增 `oob_session start/read/stop`：随机 token、一次性命中、默认 30 秒、端口校验、进程组清理、有界证据。
- 仅允许 loopback 或本机/明确授权私网地址；公网、通配、非本机拒绝。
- 无有效回调始终 not_proven；HTTP 200 不自动证明执行。
- report_flag 可接受 WAF 证据；environment_bypass=true 时强制 waf_bypass=false/waf_bypass_claim=false，但不拒绝平台接受的正确 flag。
- 工具总数同步为 35。

真实验证来自 loopback/本机私网 socket 和子进程生命周期，不是公网或实靶 OOB 证明。相关测试：126 passed；修复父进程授权地址传递后，聚焦测试 23 passed。

## 7. scope/route 修复

- G0 首次错误文案包含当前项目 ID 和真实 workspace/work/<project_id>/route.json 路径，不再写死 --task t1。
- route 自动定位/记录并纠正错误 task；空 observe、无命中无理由、空 route 文件仍不过闸。
- 邮箱和凭据文本不再误判为待攻击外域；真实外域 URL 仍拒绝。

相关组合测试 47 项通过。

## 8. 平台进度差分

新增 `tools/verify/platform_delta.py`：

- 按 unique_code 比较运行前后 correct_flag_count/is_completed；
- 只报告新增 flag、新增完成题和新增满分；
- 可附本地已接受 awarded，不打印 flag 值；
- 同一进度重复比较返回 0，不再把保留进度当本轮收益。

## 9. 最终验证

```text
.venv/bin/python -m pytest -q backend/ctfagent
1686 passed, 26 subtests passed in 327.90s

git diff --check：通过
新增无效字符扫描：0
py_compile：通过
```

## 10. 镜像交接建议

1. 生成镜像后先跑一单题 canary，确认 hosted 环境变量、模型路由和工具注册正常。
2. 首次真实运行保存平台 before/after JSON，用 platform_delta.py 计算增量，不直接使用本地 goal。
3. 分别验证多阶段 relay、真实 SpEL/OOB、WAF 前端证明和 environment_blocked 收口；这些不能由单元测试完全替代。
4. 若发生问题，保留 workspace、chain.json、research_state、run/usage 和环境事件，便于无答案复盘。
