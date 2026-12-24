# T13b 调度层多旗完成判定修复（2026-12-08）

## 问题

`_completed_sub_ids()` 是容器对账、父项目完成、自动续跑和控制台状态的共同判定入口。此前它直接：

```python
ctf_full_score(flag_count=cfg.get("flag_count"))
```

评测题 `flag_count=None` 时，`ctf_needed_flags()` 会回退到默认 1，因此平台未给总旗数的多旗题，1/9 仍可能被调度层判成 completed。

## 修复

`backend/ctfagent/benchmark.py::_completed_sub_ids()`：

- 识别评测子题（`benchmark.unique_code` 或 `base_url`）；
- 总旗数取值优先级：
  1. `benchmark.total_flag_count`（平台显式进度）；
  2. 本地显式有效的 `flag_count`；
  3. 两者都没有 → 评测题**不判 completed**；
- 本地非评测 CTF 题保持原有行为（`flag_count` 缺失时按默认 1）；
- `no_attachments` 仍不判完成。

## 新增回归

`backend/ctfagent/test_t13b_scheduler_completion.py` 6 项：

- 评测题未知总数 + 1 旗 → 不完成；
- 评测题本地 known=9 + 1 旗 → 不完成；
- 评测题 known=1 + 1 旗 → 完成；
- 平台 total=9 + 1 旗 → 不完成；
- 平台 total=1 + 1 旗 → 完成；
- 本地非评测题保持单旗完成。

## 验证

- T13b + T13 + benchmark 附件相关：39 passed
- 最终全量：**2008 passed + 26 subtests**
- `benchmark.py` U+FFFD：0
- `git diff --check` 通过
- 未 commit，未构建镜像

## 边界

如果平台或本地配置把多旗题错误地报告为 `flag_count=1`，这仍会被视为“known=1”；T13b 只修复“总数确实未知”。要覆盖坏元数据，需要那次 CourseCrack 的内部 DB/events 或额外的分数比例推断策略。
