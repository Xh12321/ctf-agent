# 绿快照（2026-12-24，收束时记录）

> 目的：给下一轮一个**可对照的基线** —— 如果下一轮发现下面任何一项不再绿，
> 那是**这一轮之后被改坏的**，不是"一直都这样"。

## 1. 代码状态

| 项 | 值 |
|---|---|
| 分支 | `arena/e17b81d5-ctf-agent` |
| HEAD | 见 `git log --oneline -1`（本文档随收束提交一起进库） |
| 本轮新增/改动 | 读数模块 6 个（`lead_tax`/`deny_tax`/`state_loss`(只加读数)/`captcha_tax`/(`bench_report` 对账节+满分后)/`post_score` 未采用）、工具 2 个（`run_postmortem.py`、`verify_readings.sh`）、`payload_probe` 两道既有闸补齐 |

## 2. 四项检查（本快照时的结果）

| 检查 | 命令 | 结果 |
|---|---|---|
| 单元/集成全量 | `python -m pytest backend -q` | **3383 passed / 28 skipped**（`exec/test_output_limits.py` 有 1~2 条**既有抖动**：`RuntimeError: Event loop is closed`，单跑也会偶发，与本轮改动无关） |
| 读数接线回归 | `bash tools/local_range/verify_readings.sh` | **✅ 六行读数接线全绿**（5 组用例；本轮连跑 4 次全绿） |
| 默认单题 e2e | `python3 tools/local_range/e2e_demo.py --timeout 120` | **✅ 闭环跑通**，17 项自检全绿 |
| 复盘工具严格模式 | `python3 tools/run_postmortem.py --db <db> --check` | 正常库退出码 **0**；删掉 `lead 读数` 事件后退出码 **1**（已实测两条路） |

## 3. 文档引用体检（只做了一次，结论留档）

把根目录所有 `.md` 里反引号包的文件路径与仓库实际文件对了一遍：

- 引用总数 **633**，按文件名能在仓库里找到 **552**；
- 完全找不到 **81**；
- 其中落在**本轮自己写的文档**（`CAPABILITY` / `VERIFY` / `READINGS-INDEX` / `PROPOSAL`）里的只有 **8 条**，
  逐条看过，全部是**靶场/工作区里的产物或扫描路径**，不是仓库路径：
  `FINDINGS.md`、`cut_streaks.json`、`host_identity.json`、`openapi.json`、`/openapi.json`、`/tmp/ab_run.sh`。
- **不改它们**：这些是"当时那个靶场工作区里有这个文件"的叙述，改成仓库路径反而失真。
  历史文档（`*-LOG-ANALYSIS-*`、`AUDIT-*` 等）里的其余 73 条同理（旧工具已搬迁、题目自带文件名）。

> 体检脚本本身的局限也记一笔：它按**文件名**匹配，所以 `tools/oob/listen.py` 会被
> 裸写 `listen.py` 的叙述命中（这次 `listen.py` 就是这样漏进来的）——
> 这份体检适合找"整类引用都指不到"，不适合当路径校验器。

## 4. 下一轮的起点

1. `python3 tools/run_postmortem.py --db <db> --check` —— 打点系统在工作吗（缺行就停）；
2. 按 `VERIFY-NEXT-RUN-2026-12-31.md` §1.5 的顺序读读数；
3. 只有命中 `PROPOSAL-FULLSCORE-GATE-2026-12-24.md` §3 的五条判据，才动满分闸。
