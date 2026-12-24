# 最新审计修复与 CTF 生产模式调整（2026-12-07）

## 1. Pi 槽位说明

`CTF_AGENT_PI_PER_PROJECT=4` 是**单个题目内部**最多存活的 Pi 会话数，不是同时开题数。

- 平台同时做题数：`CTF_AGENT_BENCHMARK_MAX_CONCURRENCY=3`，未改变。
- 全局 Pi 上限：32。
- 每项目 4 槽时，3 道题最多 12 个 Pi 会话，仍低于 32。
- 不会、也不能绕过平台“三题并行”的限制。

此前镜像 ENV 为 3，导致 lead + 两个热 Worker 占满后，`flag-hunt` 拉不起来。已改为 4，与源码默认一致；如果仍强制 3，需要接受高概率的热 Worker 抢不到槽。

## 2. 纯 CTF 关闭后台评审

新增配置：

- `review_auto_ctf=False`：不自动二次验证、不自动红队评级。
- `review_auto_nonctf=True`：SRC/红队/混合仍自动复核。
- `finding_page_auto_ctf=False`：不自动写漏洞页。
- `finding_page_auto_nonctf=True`。

守卫覆盖 `_kick_review`、`_ensure_review_loop`、`_review_loop`、`_spawn_review_batch`、`_schedule_pages`、`_fill_pages_bg` 及页面模型调用入口。`report_finding` 仍正常入库、保留证据；手动复核仍可用。

显式重开：

```bash
CTF_AGENT_REVIEW_AUTO_CTF=true
CTF_AGENT_FINDING_PAGE_AUTO_CTF=true
```

## 3. 超时拆分

最新审计的墙钟问题属实，已拆分：

- 无活动软超时：普通命令 90s，长任务 1800s；stdout/stderr/CPU 活动续期。
- 总墙钟：普通命令 600s，长任务 1800s；心跳不能延长。
- 显式 timeout 作为总上限；显式 0 不限。
- 扫描器补充：sqlmap/ffuf/gobuster/dirsearch/feroxbuster/nuclei/hydra/hashcat/john 等按长任务处理。
- 超时仍 TERM→KILL 整组，保留部分输出与 infra 归因。

## 4. 模型边界

- HTTP 400/422 且明确指向 reasoning_effort/thinking 才降级。
- xhigh→high→去字段；low/medium/high 失败直接去字段，不静默升 high。
- 普通 400/422 不吞。
- cfg 无显式 provider 时读取控制台 `defaultProvider`；非 DeepSeek 不启用默认 DeepSeek 链。

## 5. 验证

- 全量：**1952 passed + 26 subtests**。
- 关键文件 U+FFFD：0。
- `git diff --check` 通过。
- 未 commit，未构建/导出新镜像。

## 6. 镜像生效条件

生产镜像必须按当前 Dockerfile 重建后才会获得：

- 每项目 4 槽；
- 纯 CTF review/page 默认关闭；
- 新的命令总墙钟；
- 422 降级与默认厂商边界。

当前旧镜像不会自动采用这些改动。
