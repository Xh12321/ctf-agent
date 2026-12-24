# 多主机资产排查整改与复跑报告（2026-12-06）

## 1. 范围与基线

只测试 `pace-23` 至 `pace-28`。`pace-29` 已确认是 Naxsi/WAF 题，已关闭；其它 WAF 题未启动。MIP_K 在本轮没有对应运行实例。

基线现场：`/home/kali/p73run/data-multihost-before.tgz`。
复跑现场：`/home/kali/p74run/data-mip2-after.tgz`。

基线：`pace-23=1/1、pace-24=2/3、pace-25=2/3、pace-26=0/3、pace-27=1/3、pace-28=0/3`，共 6/17，只有 pace-23 完成。

## 2. 本轮完成的两项整改

### 主机价值排序

- 新增 `host_triage.py`：按产品、版本、CVE 形态、确认漏洞和 foothold 给主机评分。
- FantasticBlog、Dawa、Joomla、Spring、Pluck、Cacti、ED01、PgAdmin、Nexus、Notes、Quiz、Jenkins、Redis 等 MIP 产品优先。
- Gitea/WordPress 仅默认低优先，不永久拉黑；确认漏洞后下一快照重新升权。
- Apache 不全局提权，仅 2.4.49 按 CVE-2021-41773 目标提权。
- 多主机动态 user 简报引导先验证高价值主机；rank_intents 加小幅偏置，不推翻 scope/否证逻辑。

### MIP 独立方法卡与环境完整性

- 新增 CD-219–225 七张 MIP 卡，覆盖 MIP_1、MIP_N_1–N_5、MIP_K，强调独立暴露、独立验收、不默认横向。
- 多 flag entry 接受 MIP/FullChain 专用卡和精确产品版本漏洞，拒绝泛卡。
- 新增 `env_integrity.py`：识别 Redis 文件系统错位、DB 初始化失败、缺失依赖、DNS/别名错误和平台资源不可用。
- 两次独立证据才建议停止路线；普通 404、SQL 语法错误和知识文档不触发环境阻塞。

## 3. 最终复跑结果

| 题目 | 基线 | 最终 | 新增正确提交 |
|---|---:|---:|---:|
| pace-23 | 1/1 | **1/1 完成** | 0（基线已完成） |
| pace-24 | 2/3 | 2/3，环境阻塞 | 0 |
| pace-25 | 2/3 | **3/3 通关** | +1 |
| pace-26 | 0/3 | **3/3 通关** | +3 |
| pace-27 | 1/3 | **3/3 通关** | +2 |
| pace-28 | 0/3 | **3/3 通关** | +3 |
| 合计 | 6/17 | **15/17，5 题完成** | **+9** |

最后一面新增正确提交距复跑启动约 **102 分钟**。

复跑 usage：2607 次调用、约 135.65M total token（含约 130.43M cache read），成本约 **$4.6480**。基线记录约 $2.1081。两次运行进度和修复过程不同，成本不作严格 A/B 结论。

## 4. 关键证据

- 主机排序：FantasticBlog 的 SQLi 意图排在 Gitea/WordPress 目录枚举之前；普通 CMS 在新证据出现后重新升权。
- MIP 方法：CD-220、CD-222 等被精确触发，指导独立利用、上传、PgAdmin、Nexus、Quiz/Pluck/Jenkins、Notes/Cacti/Spring 等路径。
- `lane_full=0`：未出现后渗透第三条主线排队失败。
- `relay_http=0`：本轮没有自然调用 relay，不能把成绩归因于 relay。
- 研究院：11 次 triggered、7 次 completed、3 次 failed。
- 错误成功：0。
- `pace-24` 出现 15 种独立环境证据键、34 次停止建议，包括 PDO socket 缺失、数据库连接失败和 DNS/别名问题。继续换 payload 无意义，因此按环境阻塞收尾，而不是 Agent 失败。

## 5. 全量验证

```text
.venv/bin/python -m pytest -q backend/ctfagent
1604 passed, 26 subtests passed in 311.68s

mock selfcheck：18/18 PASS
git diff --check：通过
```

## 6. 结论与边界

主机排序、MIP 独立方法卡和环境分类的组合，使多主机进度从 6/17 提升到 15/17，五题完整完成。提升来自实际平台新增正确提交，不是本地 goal 估算。

边界：平台保留此前进度，复跑期间也有针对性修复，因此不是严格同版本多次独立 A/B；不能宣称固定提速比例。`pace-24` 的数据库/部署阻塞应单独由环境维护者复核，不能用 Agent 预算强行补齐。
