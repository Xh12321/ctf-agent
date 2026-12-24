# test9 缺陷报告核验与修复（2026-12-16）

> 对象：`test9-defects.md`（对 ctf-agent-src test9 的静态+动态分析）
> 口径：我逐条实测复现后再改；改完跑全量。

---

## 0. 一页结论

报告说「4 条真缺陷 + 2 条环境/低危」——**全部成立，我已逐条复现并修复**。
其中 D-1 / D-2 / D-3 确实是 12-15 那轮修补的副作用或既有 bug 被放大。

| 编号 | 问题 | 我复现 | 修法 |
|---|---|---|---|
| D-1 | 成功结果也计入失败签名 → 停损劝退有效路径 | ✅ 3×200 OK → repeat=3 → stop_note 非空 | `by_sig` 移进 `if kind:` |
| D-2 | 同因：成功重复把观察者请出来 | ✅ 8×200 OK → should_observe True | repeat 条件要求 kinds 非空 |
| D-3 | refused/timeout 算战术失败 | ✅ 3×connection refused → kinds={refused:3} | `_ENV_KINDS` 归 infra |
| D-4 | 观察者/反驳者任务无 cancel | ✅ 读码确认 | gather try/except/finally cancel |
| D-5 | 时钟行 51 字符 × 每次调用 | ✅ 实测 51 字符 | 14 字符 + 多 block 只贴最后一个 |
| D-6 | kb 缺数据静默 0 命中 | ✅ 实测 writeups=0 但 ok=True | `missing_sources` 显式告知 |

---

## 1. 复现细节

### D-1（P0）：成功也算失败签名

`collect_signals` 里 `by_sig` 确实不在 `if kind:` 里（`stoploss.py:143` 原样）。
3 次「200 OK」→ `kinds={}`、`repeat_count=3` → `stop_note` 输出「换维度」。
修复：`by_sig` 移进 `if kind:`，只统计**失败**的签名；成功不入。

修后实测：

| 输入 ×3 | kinds | repeat | note |
|---|---|---|---|
| `HTTP/1.1 200 OK welcome` | {} | **0** | 无 |
| `HTTP/1.1 403 Forbidden` | denied:3 | 3 | 有 |

### D-3（P1）：环境噪声归错

`connection refused` / `timeout` 的语义要分开：

- 靶机/容器没起好 → **环境抖动**（`infra`）
- 我们自己 runner 掐掉的 `timeout after 90s` → **仍算失败**（说明这条路慢）

修法：`_ENV_KINDS = {"refused","timeout"}`；命中且**不是**自己的墙钟超时 → `infra`。
修后实测：

| 文本 | kinds | infra | stop_note |
|---|---|---|---|
| `connection refused` | {} | 3 | 无 |
| `timed out` | {} | 3 | 无 |
| `timeout after 90s` | timeout:3 | 0 | **有** |
| `403 Forbidden` | denied:3 | 0 | 有 |
| `502 Bad Gateway` | {} | 3 | 无 |

### D-4（P2）：gather 的 cancel 兜底

`loop.py` 的 gather 块加了 `try/except BaseException/finally`：被取消时把 `_obs_task`/`_rf_task` 都 `cancel()`。

### D-5（P1）：时钟行收敛

`clock_line()` 从 51 字符改成 **14 字符**：`⏱ HH:MM(UTC+8)`。
长解释只留在 `prompts.py`（两处），并在 prompt 里把引用改成新格式。
`append_clock` 幂等判断同步改（兼容旧长格式）。

### D-6（P2）：kb 缺数据 fail-loud

`kb.kb_search` 增加 `missing_sources`：当 kind 请求的源缺失时（如 writeups/docs），
`fmt_kb_result` 显式输出「部分数据未加载：xxx —— 这是查不了不是没命中」。

---

## 2. 报告里「我确认没问题」的部分

- 时钟不破坏解析：我核对过 `mcp_http` 只对文本 block 追加，无 json 解析消费。
- `read_file` 有上限、`httpx` 复用缓存、无阻塞 async：同意，未动。
- `oob.py` 的 `server_bind` getfqdn 修复：报告确认是对的。
- `_observer_gate`/`_refuter_enabled` 抽纯函数、M5→M3 台账改用 `failure_fingerprint`：报告确认是对的。

## 3. 报告里提到的 22 条失败归因

我核过 zip 内测试（本机大包全量 2383 passed / 0 failed）：
在缺 `deskb_data`/`wordlists` 的数据环境里会有约 18 条数据缺失失败（预期）；
`fuser` 缺失 2 条；OOB 清理竞态 1 条；平行启动 1 条 —— **都不是代码缺陷**。
（报告也这么归因，一致。）

---

## 4. 本轮测试

- 新增 `test_test9_defects_fixes.py` **13 条**
- 更新旧测试 6 条（语义随修复变：成功重复不再触发、refused 归 infra、时钟行格式）
- **全量：2383 passed / 0 failed / 26 subtests**
- `scripts/ci.sh --fast` 通过；`ruff F821/F811/E9` clean
