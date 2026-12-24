# 能力计划 D1 + L1 + L5 执行报告（2026-12-08）

## D1 数据观察

数据源：`/home/kali/p83run/data/ctfagent.db`，最近一轮 3 题按需验证（pace-07/24/27）。

- 已完成：4 个项目 `completed`，其中 3 个是有效三题；1 个 `error/environment_blocked`（pace-24 预算/环境收口）。
- 有 flag 记录：pace-07 1/1，pace-27 1 个新旗（平台累计3/3），pace-24 1 个（平台1/3）。
- `Critic 介入` 日志：**0**。
- `知识库自动命中`：3 次（三个项目各1次）。
- 错旗 ≥2：**0 题**。
- 内网守卫拦截 / pivot 日志：**0**。
- 这批数据只够说明“开局/多旗/知识供给有动作”，**不足以支持 L2 Critic 效果、L4 错旗经济、L6 lesson 命中率**的结论。

### 计划 SQL 的修正

- Q8 不能写 `json_extract(config,'$.status')`；`status` 是 `projects` 列。
- Q1 的分类应优先取 `projects.category` 或 `config.ctf_category`，不要假定 `config.category`。
- Q5 没有 `lessons` 表；应查 `memory.content` 的 JSON 字段：
  `json_extract(content,'$.wins')`、`fails`、`uses`，并关联 `lesson_evidence`。

## L1 已实施

源码事实确认：`_internal_clue_text()` 原先不包含 `category/ctf_category/track`，导致平台标注“多阶段渗透”但题面未重复“内网/横向”的题，第一回合看不到内网工具。

修改：

- `_internal_clue_text()` 加入 `category`、`ctf_category`、`track` 和项目 `category`；
- `_INTERNAL_STRONG_RE` 加入 `多阶段|multi-stage|multistage`；
- 普通 web/reverse 分类不会因此开门。

测试：`test_p44_tool_gating.py` 新增 2 组，相关 23 passed。

## L5 当前镜像实际清单

在现有 `ctf-agent:tsecbench` 镜像实测：

- 有：`gdb`、`objdump`、`binwalk`、`foremost`、`sqlmap`、`nuclei`、`ffuf`、`hashcat`、`john`、`hydra`、`proxychains`、`socat`、`chisel`、`kubectl`、`one_gadget`；
- venv 有：`pwn`、`z3`、`angr`、`Crypto`、`PIL`、`numpy`、`sympy`、`requests`、`yaml`、`capstone`；
- 缺：`radare2/r2`、`rizin`、`Ghidra/headless`。

结论：L5 不是“Python 逆向栈空”，而是 r2/Ghidra 缺。当前镜像约 1.94GB，不贸然加入 Ghidra；先评估是否只需要 r2/rizin 和索引一致性，或把索引中不存在的命令删掉。

## 结论

- L1 是源码确认、低风险、已实施。
- L2/L4/L6 当前数据不足，不按计划直接改。
- L3 需要一次网关探测，确认 `deepseek-reasoner` 是否真实开放；未探测前不改模型链默认。
- L5 只做清单和后续决策，不安装大工具。
- 全量回归：**2010 passed + 26 subtests**。
- 未构建镜像。
