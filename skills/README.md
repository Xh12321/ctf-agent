# 本仓库猎面 skills

Skill 源文件和本项目绑定，**不是**本机 `~/.claude` 或 `~/.pi` 全局环境。

| 路径 | 用途 |
|------|------|
| `skills/` | 本仓库 skills（源文件，进 git） |
| `backend/data/workspaces/<pid>/.agents/skills/` | 每个猎面会话的 cwd 副本（运行时拷贝） |

| skill | 赛道 |
|------|------|
| `pentest-kit` | 共用：仓库内真实工具路径（不假设系统发行版） |
| `waf-bypass-methodology` | 共用：利用载荷被 WAF / 403 / 406 拦住时 |
| `desc-intake` | CTF：读题第一动作——题面凭据提取、描述→漏洞类映射、错误信号矩阵、认证后重扫 |
| `recon-fanout` | CTF |
| `recon-spiral` | 红队 |
| `src-hunt-playbook` | SRC |
| `ctf-playbook` | CTF:解题流程纪律(校准先行/win predicate 代数化/本地复现/时间盒/搜索策略)+ 分症状 checklist + journal 复盘飞轮 |

猎面运行时是 **Pi**。从者与角色工人的 `cwd` 是猎工作区。调度按御主方案并发拉起 Pi 进程（`--skill` 精确加载），工人禁止再开子进程。图工具走 `pi/extensions/ctfagent-tools.ts`。红队 / SRC 的 HTTP 与命令走出口代理池；池子关闭时直连。CTF 始终直连。
