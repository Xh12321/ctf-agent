# 未改造清单（2026-12-12 冻结版）

> 目的：把「还没做的改造」逐条记到可以直接接手开工的粒度。
> 每条都写明：清单断言 → 我们代码里的现状位置 → 要做什么 → 验收标准 → 风险与量级。
>
> 已落地的 11 条机制与配套修复见 `MECHANISM-PORT-VERIFY-2026-12-11.md`（§2~§23）。

---

## 0. 一页总表

| # | 项 | 状态 | 量级 | 优先级 | 阻塞原因 |
|---|---|---|---|---|---|
| M1 | 一次性 worker（派发键 role→intent） | ❌ 未做 | 2~3 天 | 低 | 架构级，风险最高；审计 §8 明确建议**不要做**（9/9 说明角色长驻没伤害，改会话生命周期会同时动抢槽/让槽/收尾） |
| M5-3 | 停损第三层（CVE 编号层） | ❌ 未做 | 半天 | 低中 | 需要 attempt_count 与 CVE 家族对齐 |
| M8 | 模型分层（`pi_role_models`） | ⏸ 配置就绪、未启用 | 10 分钟 | — | **缺第二个 provider 的 key**（用户明确跳过） |
| M13 | 独立 watchdog 进程 | ❌ 未做 | 2~3 天 | 低 | 纯保险，无证据表明当前需要；审计 §8 同意不做 |
| M14 | 等待原语（wait_port / wait_file） | ❌ 未做 | 1~2 天 | 中 | 与硬停/回合闸交互复杂；pwn/反弹 shell 场景实测有收益 |
| — | 镜像重建 | ✅ **已完成（2026-12-12，`ctf-agent:agent10`）** | 0.5 天 | — | 见下方 §6.1 |
| — | zip 包 17 条测试失败 | ⏸ 已知 | — | 低 | 缺 `deskb_data` / `wordlists` 大数据目录（非代码缺陷） |
| — | M4 判出 loop/drift/stuck 的生产日志 | ⏸ 未观测到 | — | 低 | 链路已通，取决于题面是否真卡住 |

---

## 1. M1：一次性 worker（派发键是 `role`，不是 intent）

### 清单断言（核验：成立）

`session.py:1836 _run_one(role, system_prompt, instruction)`，
`default_fanout_roles()` 返回固定角色列表 —— 派发的键是**角色**，不是**意图**。

### 现状

- 每个角色一个**长驻** Pi 会话，缓存在 `session.py:170 self._pi_pool: dict[str, PiSession]`；
- 上下文从头累积到尾，同一角色跨 intent 复用同一个会话；
- 结果回收靠 job/turn 循环，不按 intent 归并。

### 要做什么

1. 让 fanout 以 **intent（或 intent 组）为派发键**：同一 intent 的步骤落进同一个 worker，
   不同 intent 不共享会话上下文；
2. worker 生命周期从「角色长驻」改为「intent 完成后回收」（或每 N 回合重建）；
3. `steering`（M11 已确认是意图级投递）要跟着 intent 走，不能投给"角色"；
4. 保留一个"角色级兜底"开关，便于 A/B 回退。

### 验收标准

- A/B 同题同预算：`usage` 里每回合的 input token 下降 ≥15%；
- 完成度不退化（同批题旗数不减）；
- 没有出现"intent 之间串味"（可由 M4 观察者判定分布观察）。

### 风险与量级

- 风险：**最高**。会话生命周期是并发/预算/收口的公共依赖，改坏会同时影响抢槽、让槽、收尾。
- 量级：2~3 天（含 A/B 一轮）。

---

## 2. M5 第三层：CVE 编号层（停损只剩前两层）

### 清单断言（核验：部分成立）

`antispin` 有自造观测/空转两类；`stoploss.py` 已实现「关键词层 + 签名层」，
**没有 CVE 编号层**——即"同一个 CVE 换 5 个 URL 试"不会被认作同一条路。

### 现状

- `agents/stoploss.py`: `classify_failure()` 认 `denied/notfound/timeout/refused` 等失败类型；
  `failure_signature()` = `sha1(tool|归一化路径|method)`；
- `intents.attempt_count`（`db.py:155`）与 `intents.failure_fingerprint`（`db.py:156`）在写，
  但 CVE 只在自由文本里，没有结构化字段。

### 要做什么

1. 从工具输出/意图描述里抽 CVE 编号（`CVE-\d{4}-\d{4,}`），归一化进签名的第三维；
2. 同一 CVE 的尝试次数 ≥N 且全是同类失败 → 停损信号升级（提示"这个 CVE 面已试穿"）；
3. 与 M3 台账打通：CVE 级失败也进「已排除路径」。

### 验收标准

- 同一 CVE 换 URL 试 5 次，`停损命中` 日志能识别为同一战术族；
- 不同 CVE 不互相误伤。

### 风险与量级

- 风险：低（纯规则，不影响主流程）。
- 量级：半天。

---

## 3. M8：模型分层（配置就绪，缺第二个 provider）

### 现状

`config.py:335 pi_role_models: str = ""`，`role_route()` 已接好；
只要填 `provider:model` 映射即可生效。

### 为什么没做

**不是代码问题**：需要**第二个 LLM provider 的 key**（同厂商换模型不解决 429）。
用户已明确暂不做。

### 要做什么（拿到 key 后）

1. `.env` 填第二个 provider 的 key；
2. `CTF_AGENT_PI_ROLE_MODELS='{"lead":"provA/model-a","recon":"provB/model-b"}'`；
3. 跑一局对比 429 率与单位成本。

### 验收标准

- 429/限流次数下降；
- 单位成本不升（廉价模型跑 recon/枚举类角色）。

### 量级

10 分钟（配置）+ 一局验证。

---

## 4. M13：独立 watchdog 进程

### 清单断言（核验：成立）

`main.py:157 asyncio.create_task(_benchmark_autopilot_loop())` —— autopilot 混在主事件循环。
主循环一旦卡住（DB 锁、pi 卡死、await 不返回），看门狗跟着停，没有东西能救。

### 现状观察（如实记录）

- 确实遇到过"app 还在但没动作"：DB 锁导致命令超时、restart 后无事件；
- 但事后都能归因到**平台/VPN**或个别一次性 bug，**没有证据表明主循环会长期卡死**。

### 要做什么

1. 抽出独立进程入口 `python -m ctfagent.watchdog`：心跳文件 + 轮询主进程
   （health 端点 / 心跳 mtime / 进程存活）；
2. 单实例锁（避免多开打架）；
3. 卡死判定 → 记录现场（栈快照）+ 重启主进程（或只告警，先不自动重启）。

### 验收标准

- 人为制造阻塞（如 `SIGSTOP` 主进程 30s），watchdog 能记录并恢复；
- 正常运行时不产生误重启。

### 风险与量级

- 风险：中（重启策略、DB 并发、单实例锁）。
- 量级：2~3 天。

---

## 5. M14：等待原语（`wait_port` / `wait_file`）

### 清单断言（核验：成立）

`wait_port` / `wait_file` **全仓 0 命中**（本次再核对仍为 0）。
现在等端口/等文件/等回调只能 `sleep N` 或轮询命令：
- 浪费回合预算；
- 容易被回合闸（420s）砍在半路；
- 轮询输出污染上下文。

### 要做什么

1. 新增工具 `wait_port(host, port, timeout)` / `wait_file(path, timeout, interval)`；
2. 与**硬停**联动：等待不得超过本遍剩余时间（复用 `pass_has_room_for_turn` 的思路）；
3. 与回合闸联动：等待时长计入回合预算，超时返回明确原因而不是被强杀；
4. 输出只回一行结论（`ready/not-ready + 用了多久`），不要刷轮询日志。

### 验收标准

- 反弹 shell/服务启动场景下，回合里"等"的时间下降；
- 超时返回结构化结果，不产生僵尸进程；
- 不出现"等待把回合拖爆"。

### 风险与量级

- 风险：中（阻塞/超时/进程回收交互）。
- 量级：2~3 天。

---

## 6. 其他待办（非机制）

| 项 | 现状 | 备注 |
|---|---|---|
| **镜像重建** | ✅ 已构建 `ctf-agent:agent10`（含全部 11 条机制 + P0/答题失败/R4/events 修复） | 见 §6.1；旧 `agent9` 保留可回退 |
| **zip 包 17 条测试失败** | 缺 `deskb_data` / `wordlists`（各数 GB） | 已在 zip README 注明，非代码缺陷 |
| **M4 未观测到 loop/drift/stuck** | 链路已通（写→读→判→记都有日志） | 缺的是"真卡住"的题面；不是代码问题 |
| **平台并发上限 = 3** | 第 4 个 start 返回 409 `invalid_state` | 选题策略要按 3 并发排 |
| **单题 `resource_unavailable`** | `pace-22`/`pace-25` 出现过 503 | 换题即可，不是账号问题 |

---

## 7. 接续建议顺序

1. **M5-3（CVE 层）**：半天、纯规则、零风险，直接把停损的第三层补齐；
2. **M1（一次性 worker）**：收益最大但风险最高，建议单独排期并做 A/B；
3. **M14（等待原语）**：收益中等，交互复杂，放在 M1 之后；
4. **M13（watchdog）**：纯保险，等真有"主循环停摆"证据再做。

> 判断依据（2026-12-12 实测）：三道同题 9/9 旗、每面旗 $0.201、注入平均 974 字，
> **架构不是当前瓶颈**。所以上面 1~4 都不该插队到"刷题收数据"之前。

---

## 6.1 镜像重建完成（2026-12-12）

### 产物

```
ctf-agent:agent10   9.2 GB   node v22.23.5 + Pi 1.6.0
```

与 `Dockerfile.tsecbench` 的差别：那个版本要从 `node:22-bookworm-slim` 重建 Node/Pi，
本机连不上 registry（`docker.mirrors.ustc.edu.cn` 域名解析失败），且基底 `comp2` 是
node 22.18（Pi 1.6 要求 ≥22.19）。因此改用 **`ctf-agent:agent9` 作基底**
（里面已是 node v22.23.5 + Pi 1.6.0），只覆盖工作树代码 ——
构建脚本 `Dockerfile.tsecbench.offline`，**全程离线**，运行时版本与 agent9 一致。

### 冒烟验证（全部通过）

| 检查 | 结果 |
|---|---|
| Node / Pi 版本 | `v22.23.5` / `1.6.0` ✅ |
| 新模块进镜像 | `observer.py` / `refuter.py` / `intent_seed.py` / `stoploss.py` / `family.py` / `checkpoint.py` / `handoff.py` 全部存在 |
| 源码指纹 | `tools.py=5e852e2a5a76`、`loop.py=0e7f66fe4032`（与工作树一致） |
| 测试文件剥离 | `find -name 'test_*.py' | wc -l` → **0** |
| seed DB 迁移 | 用 11-29 的旧 seed 启动，`checkpoints` 表**自动建出**（7 列齐全） |
| 探活 | `python -m ctfagent.healthcheck` → `{"ok":true,...}`，退出码 0 |

> 注：直接 `curl /api/health` 会 404 —— 这是**设计如此**：控制台挂在随机入口前缀下
> （如 `/KQyEFE5k/api/...`）且要鉴权；探活要走 `ctfagent.healthcheck`。

### 用法

```bash
docker run --env-file <run>/bench.env \
  -v <run>/data:/opt/ctf-agent/backend/data ctf-agent:agent10
```

与之前唯一的差别：**不再需要** `-v .../backend/ctfagent:...:ro` 的源码挂载 ——
代码已经在镜像里了。

---

## 8. 2026-12-15 更新：审计核验后的剩余状况

审计报告《还能改什么-2026-12-12》核验结论：**12 条里 9 条成立、1 条不成立、2 条数字不准**
（详见 `AUDIT-VERIFY-2026-12-12.md`）。核验后**又做了 8 项**：

| 审计条目 | 状态 | 落地内容 |
|---|---|---|
| §1 时间预算被闸门吃掉 | ✅ 已修 | `turn_min_useful_sec=180`（原来用回合闸全长 420s，600s 预算下白扔 70%） |
| §3 一局八个数 | ✅ 已做 | `scripts/run_report.py`（--db/--project/--json） |
| §4 M3/M5 阈值矛盾 | ✅ 已修 | `stop_threshold=3` 单一来源；M3 有内容时不再重复注入 M5 文本 |
| §4 M4 判据跨回合 | ✅ 已修 | 缓冲 12→40，观察者窗口 24 条 |
| §6 车道 6 > 平台 3 | ✅ 已修 | `benchmark_max_lanes=3` |
| §7.1 CI | ✅ 已做 | `pyproject.toml` + `.github/workflows/ci.yml` + `scripts/ci.sh` |
| §7.2 预期失败数 17 | ✅ 已修 | 改为 18 并注明口径 |
| §2 二进制路由 | ✅ 已做最小集 | `tools/pwnkit.py`（7 子命令）+ 14 条路由；CAPABILITIES 242→256 条 |
| §5 档案开关 + A/B | ⚠️ 开关已做，A/B 未跑 | `MECHANISMS_PROFILE=all/off/core`；**平台 token 已失效，跑不了** |
| §11 先易后难 | ✅ 已做 | `benchmark_difficulty_first`（默认开） |
| §6.1 资源补扫 | ✅ 已做 | `sweep_resource_blocked()` |
| §12 等待原语 | ❌ **仍未做** | 见下 |

### 现在真正剩下的（3 项 + 1 个交付动作）

| # | 事项 | 量级 | 为什么 |
|---|---|---|---|
| 1 | **镜像重建** | 0.5 天 | `ctf-agent:agent10` 里还是 12-12 的代码，**上面 8 项改动都不在里面** |
| 2 | **M14 等待原语**（`wait_port`/`wait_file`） | 1~2 天 | 全仓 0 命中；pwn/反弹 shell 场景实测有收益；与硬停/回合闸交互要小心 |
| 3 | **A/B 实跑**（`off` vs `all`，3 题 × 2 组） | 1 局 | 需要**新平台 token**；开关已就绪，拿到就能跑 |
| — | M1 一次性 worker | — | **审计 §8 明确建议不做**：9/9 说明"角色长驻"没伤害，改会话生命周期会同时动抢槽/让槽/收尾三处，风险最高收益最不确定 |
| — | M13 watchdog | — | 纯保险，无证据表明当前需要 |

### 报告 §8 明确不建议做的（记录在案）

1. 不再加第 12 条机制（M3/M4 命中率低，先让它们出手或下掉）；
2. 不补解释器绕行（`python3 -c urlopen`、`bash /dev/tcp`）——
   比赛题面全是 10.x 私网，堵不堵都不影响得分，堵严了还有误杀风险；
3. 不重建镜像（**这条现已过时**：12-12 已重建过一次；12-15 又改了 8 项，需要再重建一次）；
4. 不做 M1。
