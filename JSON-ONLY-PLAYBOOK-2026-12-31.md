# 只有会话 JSON 时，能问出什么（2026-12-31）

前提：TSecBench 托管做题**只给 `session-*-events.json`**，没有 events DB、没有平台调度日志、
没有记分牌回执。本文把"在这份材料上还能推出什么"写死，免得下次又去找不存在的 DB。

工具：`tools/session_logs.py`（八个子命令，只读；回归 `backend/ctfagent/test_session_logs.py`）

## 1 能算出来的（都有实例）

| 问题 | 命令 | 在真日志上的实测 |
|---|---|---|
| 这期跑了多久、几个会话、多少步 | `inventory` | hideonbush2：357 会话 / `14:51:46Z→16:48:16Z` = **1:56:30** / 导出 5029 步（标称 6723） |
| **这题实际给了多少秒**（攻击窗口） | `windows` | coursecrack：`0:07:00` = **420 秒**，出处 `11208912#28`（`15:02:51 → 15:09:51`） |
| 工具有多少、谁在报错 | `tools` | hideonbush2：2378 次调用，`read_file` 1058（44.5%）、`run_cmd` 675（28.4%） |
| 会话收尾形状 | `inventory` 的 `closed` 列 | hideonbush2：`compacted` 236、无 80、`timeout` 41 |
| 零工具会话占多少 token | `inventory` + `usage` 汇总 | 220/357 个会话（62%）零工具，吃掉 **811,918 输出 tok = 26.8%** |
| 每棵树多长、几棵 | `groups` | 10 棵；最长 1:51:13 |
| 题目清单、题面、分值/旗数 | `challenges` | 7 道题（死手 800/1、蜜罐迷宫 300/1、镜中人 900/1、暗流 1000/1、人潮 500/1、移动靶 700/1、细管 700/1） |
| 进度有没有涨 | `progress` | 两批日志里**都没有** `已拿 x/y` 回执（只有提示词模板） |
| 空转最长多久 | `gaps` | — |
| 四类证据各几次 | `evidence` | hideonbush2：读取落空 **87**、回合余量 319、动作预算被占满 1（`11229897#21`）、零工具回合 6 |

**口径纪律（踩过）**：证据只数 `tool_result/assistant_text/thinking`。把 `system_note/user_text`
（题面与提示词模板）也算进去，"WAF 拦截"能数出 **8062 次**、`⛔ 不是文件` 从 87 涨到 114——
全是复述，不是行为。

## 2 算不出来的（别再找 DB 了，这就是边界）

| 问题 | 为什么算不出 | 现在怎么办 |
|---|---|---|
| 420 秒是**谁**定的（`runtime_hard=420` 还是模板 `template_clocks` 钉死） | 配置值只在平台进程里 | 按"多旗题首遍必须给硬下限"处理；下一轮真跑由 `🛈 多旗预算读数`（§58）自己报原因 |
| 每面旗**什么时刻**判对 | 会话里**没有** `report_flag` 调用，也没有判分回执 | 用"进化编辑"蒸馏会话的时间戳当侧证（coursecrack：`15:06:32`/`15:06:43`） |
| 导出缺口里发生了什么 | 50 步/会话封顶（`11208917` 173→50、`11209138` 167→50、`11209132` 126→50、`11208912` 57→50） | 只写"不可见"，**不推"没发生"** |
| 具体 payload 拦在哪一关 | 指纹全 `***REDACTED-HEX***` / `***REDACTED-UUID***` | 只能看模型自己的描述，标"未复核" |
| 平台总分与漏旗的对应 | 没有记分牌导出 | 不拿总分差推漏旗 |

## 3 两个已经用得上的结论

- **coursecrack 那 420 秒不必等 DB**：`windows` 直接从 JSON 算出来了，而且和"工人回合还剩 1714 秒"
  （`11208917#49`）、"lead 第一轮 `15:03:32` 就收口"（`11208912#27`）三条互相对得上——
  结论是"9 面旗只给了一遍 7 分钟"，不是模型收工。
- **hideonbush2 的三题卡点也能落到会话+步号**：人潮"八份方案零工具回合"（`11231958#3`）、
  细管"唯一 run_cmd 被并发工人吃掉"（`11229897#21/#30`）、移动靶"知道要一次做完但窗口被切碎"
  （`11209033#3`）。这些都不需要 DB。

## 4 下次拿到新一批 JSON，按这个顺序跑

```bash
python3 tools/session_logs.py windows   --dir <目录>   # 先看这题给了多少秒
python3 tools/session_logs.py groups    --dir <目录>   # 再看几棵树、各多长
python3 tools/session_logs.py inventory --dir <目录>   # 会话/步数/收尾
python3 tools/session_logs.py tools     --dir <目录>   # 钱花在哪个工具上
python3 tools/session_logs.py evidence  --dir <目录>   # 落空/余量/预算被占/零工具
python3 tools/session_logs.py progress  --dir <目录>   # 有没有判分回执
```

回归：`PYTHONPATH=/tmp/pylibs8 python3 -m pytest backend/ctfagent/test_session_logs.py -q`（4 条；
破坏口径过滤、或把 wrap 时间戳换成 `last`，都会报红）。
