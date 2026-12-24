# Ncode 报告核验（2026-12-16）

> 对象：`ncode-analysis.md`（对开源 N0b1e6/Ncode 的源码分析，含「移植清单」）
> 核验方式：读码 + 在本机仓库实测
> 结论口径：✅ 成立 / ❌ 不成立 / ⚠️ 部分成立

---

## 0. 一页结论

报告的**方向判断成立**：ctf-agent 只用到了一个 pi hook（`tool_call`），
机制层是在 pi 外面用 Python 重造编排；而 Ncode 把语义下沉到了 hook + SQL 约束。

12 条论断里**主要事实都核对上了**（hook 数、代码体量、无时钟注入、头尾截断已有、
hint 成本已有）。P0 清单 6 项里：**2 项我们已有**（P0-2 头尾截断、P0-5 hint 成本）、
**3 项缺失已补**（P0-1 时钟、P0-4 地址快照、P0-6 反诱饵）、**1 项部分补**（P0-3 任务单模板）。

另外顺手修了一个报告没提、但我们自己的 flaky test 暴露的真 bug：
`oob.py` 的 `HTTPServer.server_bind()` 会调 `socket.getfqdn()` 反查 DNS（本机偶尔 5~20s）
→ OOB 握手 10s 超时 → `test_relay_oob` 约 1/3 概率失败。

---

## 1. 逐条核验

| 报告论断 | 核验结果 | 证据 |
|---|---|---|
| 只用到 1 个 pi hook（`tool_call`） | ✅ **成立** | `pi/extensions/ctfagent-tools.ts` 185 行，只有 1 处 `pi.on("tool_call", ...)`（:99） |
| ctf-agent 后端 ≈126k 行 / 415 文件 | ✅ **基本成立** | 实测 `backend/ctfagent` 401 文件 / 125,154 行（含测试 170 个非测试文件 / 85,311 行） |
| 每轮注入 ~34k tok | ✅ **成立** | p103 实测每回合 input 34,154 / 59,437 / 56,045 tok（3 题） |
| 无时钟注入 | ✅ **成立** | `grep "⏱"` 全仓 0 命中 → 已补 |
| 结果头尾双截断已有 | ✅ **已有** | `tools.py:_clip()` 保头 70% + 尾 25%，中间标截断 |
| hint 有成本语义 | ✅ **已有** | `prompts.py` 多处「每次 request_hint 都会扣分」「开局禁止」 |
| 四段任务单 + 禁增段 | ❌ **缺失** | 0 命中；本轮补了任务单写作纪律（未强行改 format） |
| 地址快照失效纪律 | ❌ **缺失** | 提示词 0 命中（代码层有地址迁移 `addr_migration_pairs`）→ 已补 |
| 反诱饵三条 | ⚠️ **部分** | 只有「遇蜜罐用 mark_honeypot」；→ 已补「真伪只以平台提交结果为准 / 蜜罐判据」 |
| M7 过滤 33→24 | ✅ **成立** | lead 33 工具 / 8,045 tok（本轮实测） |
| 242 条路由 | ✅ **基本成立** | 现 256 条（含本轮新加的 14 条二进制路由） |
| 压缩走 LLM 摘要 | 📖 **未逐码核** | 我们不用 `session_before_compact` hook，pi 用默认压缩 |

---

## 2. 落地了什么（按报告 P0 清单）

### P0-1 时钟注入 ✅（报告称「全仓 ROI 最高的 21 行」）

新增 `backend/ctfagent/clock.py`，在 `mcp_http.py` 的**两条**返回路径
（REST `/agent-tools/{name}` 与 MCP `tools/call`）给每条工具结果尾部贴：

```
⏱ 现在(UTC+8) HH:MM —— 当前时刻以此为准，勿按各资产耗时/worker 时长累计推算
```

`append_clock` 幂等；`clock_line` 显式换算 UTC+8（服务器时区是 EST，不能直接用 localtime）。

### P0-4 地址快照纪律 ✅

`prompts.py`（主提示 + CTF 提示各一份）：

> **入口地址以平台最新一次拉取为准**：历史记录、brief、任务单、教练消息里出现的地址
> 一律视为过期快照，不要直接复用；先在当轮图/平台上核对现地址再打。

### P0-6 反诱饵三条 ✅

`prompts.py` 补两条：

> **真伪只以平台提交结果为准**：全路径（含 404/未授权页/维护页）返回同一值、
> 页面白送的值，先按**诱饵**，不当作已取得成果；错一次即换路径，不重复提交变体。
>
> **蜜罐判据**：协议只吐 banner 不完成交互 / 所有路径同值响应 / 白送凭据 / 越打越慢。
> 命中即标记并停止交互，**不要为确认是不是蜜罐做深挖或爆破**。

### P0-3 任务单模板 ⚠️（部分）

我们的 worker 指令是 `_build_instruction()` 统一拼的（不是任务单格式），
所以没有硬加「四段模板」；本轮只把「禁增段」精神补在提示词纪律里。未强行改 format。

---

## 3. 顺带修的真 bug：OOB 反查 DNS 拖垮握手

`backend/ctfagent/oob.py` 的 `_Server` 继承 `ThreadingHTTPServer`，
`server_bind()` 默认调 `socket.getfqdn(host)` 做反向 DNS。

本机实测 `getfqdn('172.17.0.1')` 偶尔 **5.23s / 20.04s**（DNS 超时），
而 `start_session` 的握手超时只有 10 秒 → `TimeoutError` → `test_relay_oob` 约 1/3 概率失败。

修法：`_Server.server_bind` 跳过 `getfqdn`，`server_name` 直接填地址（它只用于日志/默认头）。
修后 4/4 次通过；全量回到 **2361 passed / 0 failed**。

---

## 4. 状态

- 新增测试：`test_ncode_p0_2026_12_16.py` **8 条**（时钟行内容/幂等/两条路径接线/提示词四条纪律/OOB server_bind）
- **全量：2369 passed / 0 failed / 26 subtests**
- `scripts/ci.sh --fast` 通过；`ruff F821/F811/E9` clean

### 报告里没做/不建议做的

| 项 | 判断 |
|---|---|
| P1-1 计次预算取代墙钟 | 大改（要动 pi extension + supervise），报告也说自己要 A/B；未做 |
| P1-2 确定性检查点（session_before_compact） | 我们已有 M2 检查点（代码快照）；hook 级重建需改 pi extension，未做 |
| P1-3 session resume | 未做（需改 pi_runtime + 工作区） |
| P1-4 事件驱动等待 | 未做 |
| P1-5 DB 级唯一约束 | 未做 |
| P2-2 POC 库工程化 | 报告自己说「没有实测占比前不建议开工」——同意 |
| 内嵌 pi monorepo / 第二后端 | 报告明确「不建议」——同意 |
