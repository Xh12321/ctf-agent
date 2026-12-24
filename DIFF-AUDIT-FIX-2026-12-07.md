# 差分审计第一批回归修复报告（2026-12-07）

## 已完成

1. **loop 乱码与死工具**：`loop.py` 90 处 U+FFFD 全部恢复（含两处运行时字符串），`note_asset` 死定义及引用删除；关键文件替换字符为 0。
2. **reasoning 映射与迁移**：minimal/low/medium/high 透传，xhigh 不原样上送；已有 `pi-models.json` 幂等迁移，保留用户其它字段。
3. **HTTP 400 降级**：仅 reasoning_effort/thinking 相关 400 按当前→high→去字段重试；共享 client 按 event loop/scope 绑定，兼容 cache token 与成本计算。
4. **Schema 恢复**：web-exploit 补回 report_pivot_capability（及受门控 relay/channel），reverse 补回 http_request；worker 仍无 delegate 等 lead 工具。
5. **跨厂升级阻止**：未显式 model_chain 且当前 provider 非 DeepSeek 时，不再生成 deepseek-reasoner 路线。
6. **记忆蒸馏脱离 1 秒强杀**：进程级有界队列、每项目最新快照、并发上限、shutdown drain；项目退出不取消最终 distill，race/plain 可配置不发请求。
7. **缓存失效**：补齐 curl -F/--form/--json/--data-urlencode、probe 写与常见 POST；写/认证/Set-Cookie 清所有命名 session，只读 GET 不清。
8. **超时与宽限**：CPU 心跳只认增长；普通/长任务总墙钟硬上限；TERM→KILL 整组清理；thinking 独立 240s 宽限，静默卡住可收口。
9. 进程 shutdown 增加记忆队列 drain hook（main.py）。

## 验证

- 新回归专项：132 passed；子模块组合最多 578 passed。
- 最终独立全量：**1909 passed + 26 subtests**，341.34s。
- `loop.py / prompts.py / tools.py / pi_runtime.py` U+FFFD 均为 0。
- `git diff --check` 通过。
- 未提交 commit，未构建或导出镜像。

## 边界

本次是代码与行为测试验收，不是实平台性能承诺。仍建议用同 token、同版本、独立任务比较首旗时间、解题率、Token 成本、挂死次数，再决定是否推进角色多槽、事件批量和镜像工具扩容。
