# v3 严谨计划第一批实施（2026-12-08）

## 已完成

1. **T13 多旗未知总数 fail-closed**
   - 新增 `flags_needed_known`，默认 `flags_needed=1` 不再代表总数已知。
   - 只有平台显式总数或本地显式有效 `flag_count` 才置 known；平台 `is_completed=true` 但总数未知时不收工。
   - 完成条件改为评测题 known=True 且 correct>=total。
   - `total_score/awarded` 的比例推断只写辅助日志，不置 known、不据此完成。
   - 新增 15 项回归，覆盖未知总数、1/9、1/1、平台 total、score 推断和日志类型。

2. **T2 worker 工具列表**
   - `_role_system` 改为 `role_tool_names(role, tool_names(objective))`，worker 不再看到全量 35 个工具名。

3. **T3 卡片路由**
   - `TECH_MAP` 补蜜罐/诱饵/限速/锁定/IMDS/MinIO/Azurite/etcd/kubelet/serviceaccount 等词条。
   - `CARD_RULES` 补 kubernetes/对象存储/云凭据链/诱饵假旗/限速锁定。
   - 新增 CD-229 云凭据链、CD-230 诱饵假旗卡。
   - 测试覆盖 `k8s → CD-208`、`蜜罐 → CD-230`、`imds → CD-229` 且普通 Web 不误注入。

4. **T9 诊断开关**
   - `note_graph_idle_plans` 增加 `count_hold`，默认 false；新增 `graph_idle_count_hold=false`。
   - `loop_stall_limit_flag=0`、`graph_idle_empty_plans=6` 未改。

5. **T5 孤儿进程清理**
   - 新增 `process_reaper.py`，排除自身/祖先、PID 复用复核、按题精确匹配。
   - `run_shell` 子进程注入 `CTF_AGENT_CHALLENGE`。
   - `interactive_session` 传递 `project_id`，并保留旧会话/测试替身兼容回退。
   - `close_challenge()` 用 `asyncio.to_thread` 清理本题标记进程；进程退出兜底清全部标记进程。

## 验证

- 新增专项：59 passed（T13/T2/T3/T9/T5/交互/超时）。
- 中间全量一次 2001 passed + 1 个旧 FakeSession 兼容失败。
- 加兼容回退后最终全量：**2002 passed + 26 subtests**。
- `tools.py` U+FFFD：0；`git diff --check` 通过。
- 未 commit，未构建镜像。

## 边界

- T13 修复的是“总数确实未知”的情况。如果平台/本地配置错误地把多旗题报告为 `flag_count=1`，当前仍会把它当已知 1；这类坏元数据需要真实题目的内部 DB 才能继续定位。
- T5 是保险项，不直接提分；其他 spawn 点（OOB/Pi/upgrade）暂未打题目标记。
- 托管镜像需按当前工作树重建后才生效。
