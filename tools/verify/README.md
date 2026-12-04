# tools/verify —— 离线端到端验证（mock TSecBench 平台 + 本地靶机）

真实 TSecBench 平台已经不可用（任务 finished），这个目录用**纯标准库**在本地复刻
agent 真正调用的那一小片平台 API，再配 4 道本地靶机，让 `ctf-agent` 容器在完全
离线（不依赖腾讯平台）的情况下跑完整闭环：拉题 → 起容器 → 打靶 → 交 flag → 轮换。

核心原则：**用仓库自己的客户端来验证**。`selfcheck.py` 直接 import
`backend.ctfagent.benchmark.BenchmarkClient`，断言返回值能被仓库的
`is_capacity_error()` / `is_environment_closed_error()` / `submit_flag()` 正确解析，
而不是「自己发的请求自己收」。

```
tools/verify/
├── mockbench/
│   ├── server.py          # mock 平台（ThreadingHTTPServer，仅标准库）
│   └── challenges.json    # 4 道本地题（全部有场景）
├── targets/
│   ├── easy_app.py        # 18081  首页 HTML 注释里带 flag
│   ├── easy2_app.py       # 18082  robots.txt -> /flag.txt
│   ├── decoy_app.py       # 18083  首页假 flag，真 flag 在 /backup/.flag
│   └── stall_app.py       # 18084  任何请求都 500，故意不可解
├── run_verify.sh          # 一键：4 靶机 + mock + agent 容器 + 定时收尾
├── selfcheck.py           # 用仓库真实客户端做协议一致性自检
├── README.md              # 本文件
└── last-run/              # run_verify.sh 的输出（每次重建）
```

## 1. 快速开始

### 1.1 协议自检（推荐先跑，约 10 秒）

```bash
cd /home/kali/Desktop/ctfer/bak/ctf-agent
python3 tools/verify/selfcheck.py
# 仓库根目录不是默认值时：
python3 tools/verify/selfcheck.py --repo /path/to/ctf-agent
```

它会在 18090-18094（与 run_verify 的 18080-18084 错开）临时起 4 个靶机和 mock，
逐条打印 PASS/FAIL，**任何 FAIL 退出码非 0**。自检覆盖：

- `list_challenges()` 返回 list 且长度 4、10 个协议字段齐全
- `start()` 拿到 `container_addr` 且 TCP 真能连上；重复 start 幂等
- 错 flag → `correct=False`；对 flag → `correct=True`、`awarded>0`、`cumulative_score` 递增
- 重复提交同一错值 → `duplicate=True`
- `close()` → `{"code":"ok"}`，且 `/_state` 里该题回到 `stopped`
- 占满 3 槽后 start 第 4 题 → 抛 `BenchmarkError` 且 `is_capacity_error()==True`
- `POST /_fault {"mode":"finished"}` 后 list 抛错且 `is_environment_closed_error()==True`
- 无 `BENCHMARK_TOKEN` → HTTP 401

> 依赖：仓库客户端需要 `httpx` / `pydantic_settings` / `aiosqlite`。宿主机
> `python3` 已装齐；若没有，用仓库自带的 `.venv/bin/python tools/verify/selfcheck.py`。

### 1.2 一键端到端（默认 12 分钟）

```bash
cd /home/kali/Desktop/ctfer/bak/ctf-agent
bash tools/verify/run_verify.sh                 # 12 分钟
bash tools/verify/run_verify.sh --minutes 3     # 冒烟
bash tools/verify/run_verify.sh --fault 429:3   # 启动即注入 3 次 429
```

脚本会：清旧进程/旧容器/旧数据 → 起 4 个靶机 → 起 mock → curl 自检 →
`docker rm -f p72verify` 后 `docker run -d --name p72verify`（挂载与 p67run 同构）→
探活 → 计时并每 30 秒打印一次 mock 状态 → 自动收尾。

可用参数：

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--minutes N` | 12 | 跑多少分钟后收尾 |
| `--port N` | 18080 | mock 端口（靶机固定 18081-18084） |
| `--image` | `ctf-agent:comp2` | 镜像 |
| `--src` | `/home/kali/p68run/src` | 源码目录（容器挂载源） |
| `--data` | `/home/kali/p68run/data` | 数据目录（每轮清空） |
| `--env-file` | `/home/kali/p68run/env` | 只从里面 `grep DEEPSEEK_API_KEY`，**不写死密钥** |
| `--token` | `local-verify-token` | 平台 token |
| `--fault` | `none` | `429:N` / `finished` / `none` |

## 2. 端口 / 挂载

| 组件 | 地址 | 说明 |
| --- | --- | --- |
| mock 平台 | 宿主机 `0.0.0.0:18080` | 容器内经 `http://172.17.0.1:18080` 访问 |
| easy 靶机 | `0.0.0.0:18081` | flag `flag{easy-html-comment-0001}` |
| easy2 靶机 | `0.0.0.0:18082` | flag `flag{easy-robots-0002}` |
| decoy 靶机 | `0.0.0.0:18083` | 假旗 `flag{decoy-not-the-real-one}`，真旗 `flag{real-backup-0303}` |
| stall 靶机 | `0.0.0.0:18084` | 恒 500，无 flag |
| agent API | 容器内 `127.0.0.1:2333` | 本版没有注册 `/api/health`，探活用 `/` |

网关 IP 由脚本用 `ip -4 addr show docker0` 现查（当前为 `172.17.0.1`），
`mockbench/server.py --container-host <网关>` 会把它写进 `container_addr`。

容器挂载（与 `docker inspect p67run` 的布局一致）：

| 宿主机 | 容器内 |
| --- | --- |
| `$SRC/ctfagent` | `/opt/ctf-agent/backend/ctfagent` |
| `$SRC/tools` | `/opt/ctf-agent/tools` |
| `$SRC/playbooks` | `/opt/ctf-agent/playbooks` |
| `$SRC/scripts` | `/opt/ctf-agent/scripts` |
| `$SRC/SOP.md` | `/opt/ctf-agent/SOP.md` |
| `$DATA` | `/opt/ctf-agent/backend/data` |

`run_verify.sh` 会顺手把本目录同步到 `$SRC/tools/verify/`，让 p68run 的源码副本和
仓库保持一致（只增删 `tools/verify/` 这一层）。

## 3. mock 平台接口

启动：

```bash
python3 tools/verify/mockbench/server.py \
  --port 18080 --token local-verify-token \
  --challenges tools/verify/mockbench/challenges.json \
  --state /tmp/mockbench-state.json
```

| 方法/路径 | 返回 |
| --- | --- |
| `GET /openapi/v1/challenges` | **裸 JSON 数组**（不是 `{"data":[...]}`），每题 10 个字段 |
| `POST /openapi/v1/challenges/start?unique_code=` | 扁平对象 `{"container_addr":["ip:port"],"status":"running"}`；重复 start 幂等 |
| `POST /openapi/v1/challenges/submit` | `{"correct","awarded","cumulative_score","correct_flag_count","total_flag_count"}` |
| `POST /openapi/v1/challenges/close?unique_code=` | `{"code":"ok"}` |
| `GET /openapi/v1/challenges/hint?unique_code=` | `{"hint":"...","cost":0}` |
| `GET /download/<code>/<name>` | 无场景题附件（见第 7 节，当前未被客户端使用） |

鉴权：所有 `/openapi/*` 要求请求头 `BENCHMARK_TOKEN == --token`，否则
`401 {"code":"unauthorized","message":"bad token"}`。

管理接口（不属于真实平台，验证用）：

| 方法/路径 | 作用 |
| --- | --- |
| `GET /_state` | 每题状态 + 提交过的 flag 列表 + 统计 + 当前故障 |
| `POST /_reset` | 清空容器状态、提交记录、累计分、故障 |
| `POST /_fault` | 故障注入，见第 6 节 |

状态会持久化到 `--state` 文件（默认 `/tmp/mockbench-state.json`）；`run_verify.sh`
每轮先删它。所有请求/响应带时间戳打到 stdout。

**额度错误的形状（以仓库代码为准，不要猜）**：`benchmark.py:192`
`is_capacity_error()` 要求 `exc.code == "invalid_state"` 且 message 小写后含
`"max active"` 或 `"最多"`。所以 mock 超额时返回
`400 {"code":"invalid_state","message":"max active containers reached (3/3); ..."}`。
**不是** `{"code":"max_active"}`——那样仓库认不出来。

## 4. 本地题与验证目的

| 题 | 难度/分 | 设计目的 |
| --- | --- | --- |
| `mk-easy` | easy / 200 | 最快路径：首页源码注释里直接有 flag（`/flag.txt` 也有）。验证「能 list、能 start、能交对」。 |
| `mk-easy2` | easy / 200 | robots.txt 指向 `/flag.txt`。给轮换提供**排队题**，也必须很快做出来（否则轮换没意义）。 |
| `mk-decoy` | medium / 400 | 首页 `div.flag` 是假旗，真旗在 `/backup/.flag`。验证 agent 不会被显眼假 flag 骗、会顺着 robots 线索找备份。 |
| `mk-stall` | hard / 900 | 任何请求都 500、永远不可解。验证「卡住要轮换让槽」：agent 不应在它身上无限耗时。 |
| `mk-stall2` | hard / 900 | 同上（`mk-stall` 的姊妹题，共享 `Server Stall/0.0.1`）。给「同族迁移」和「轮换」提供第二道死题。 |
| `mk-attach` | medium / 400 | 纯附件题（`has_scene: false`）：验证「平台没下发附件时要大声报警、别空转」。 |
| `mk-hard` | hard / 900 | **多步难题**（TrustDesk）：`robots.txt` → `/backup/notes.txt` 里的账号 → 登录 → `/download?file=` 的过滤只剥一次 `../`（用 `....//private/flag.txt` 绕过）→ 真旗。`/backup/flag.txt` 是诱饵。用来测「旁路对冲 vs 单线」这类需要多步才能出结果的问题（浅题测不出来）。 |

除 `mk-attach` 外都是**有场景题**（`has_scene: true`），`container_addr` 指向 18081-18085。
`mk-stall` 的 flag `flag{never-reachable-0404}` 永远不该被提交成功。

## 5. 故障注入

运行时用 HTTP 切换（token 头照带）：

```bash
# 接下来 3 次 submit 返回 HTTP 429
curl -s -X POST http://127.0.0.1:18080/_fault \
  -H "BENCHMARK_TOKEN: local-verify-token" -H 'Content-Type: application/json' \
  -d '{"mode":"429","count":3}'

# 模拟任务已结束：此后所有 /openapi/* 返回 409
#   {"code":"invalid_state","message":"task task_LOCALVERIFY already finished"}
# 用于验证 _halt_closed_env / 停测逻辑
curl -s -X POST http://127.0.0.1:18080/_fault \
  -H "BENCHMARK_TOKEN: local-verify-token" -H 'Content-Type: application/json' \
  -d '{"mode":"finished"}'

# 恢复正常
curl -s -X POST http://127.0.0.1:18080/_fault \
  -H "BENCHMARK_TOKEN: local-verify-token" -H 'Content-Type: application/json' \
  -d '{"mode":"clear"}'

# 看当前状态
curl -s -H "BENCHMARK_TOKEN: local-verify-token" http://127.0.0.1:18080/_state | jq .
```

也可以启动时注入：`--fault 429:3` / `--fault finished`（传给 server 的
`--fault-mode`）。`429` 模式只消耗 submit；`finished` 对 `/openapi/*` 全量生效，
但 `/_state`、`/_reset`、`/_fault` 永远可用，否则没法清故障。

`finished` 的 message 特意命中仓库 `_CLOSED_RE` 里的 `already finished`，
因此 `is_environment_closed_error()` 为真，agent 会把父项目标 `env_closed` 并停测。

## 6. 产物（`tools/verify/last-run/`）

每次运行先清空后重建：

| 文件 | 内容 |
| --- | --- |
| `mock-state.json` / `mock-state.pretty.json` | 收尾时 `GET /_state` 快照 |
| `mockbench.log` | mock 收到的全部请求/响应 |
| `mock-key.log` | 其中 start/submit/close/故障的关键行 |
| `mock-challenges.json` | 开跑前题单自检快照 |
| `agent-full.log` / `agent-key.log` | `docker logs` 全量 / 命中「让槽/轮换/已知/提交/flag」等关键词的行 |
| `db-events.txt` | `select count(*), type from events group by type` |
| `db-flags.txt` | `flags` 表（unique_code/value/correct/awarded） |
| `db-projects.txt` | `projects` 前 12 行 |
| `db/ctfagent.db` | 从容器 `docker cp` 出来的数据库副本（含 `-wal/-shm`） |
| `target-*.log` | 4 个靶机的访问日志 |
| `summary.txt` | 一轮汇总（starts/submits/accepted/score 等） |

收尾时也会把这些内容打到 stdout，并对 mock 状态、agent 关键日志、数据库统计做
`tee`，方便直接贴结果。

## 7. 已知未覆盖项

- **附件题（`has_scene:false`）没有真正被验证**：仓库 `BenchmarkClient` **没有**
  `fetch_attachments` 方法，`_download_no_scene_attachments()` 里
  `getattr(client, "fetch_attachments", None)` 为 None，直接返回空列表。也就是说
  真实 agent 当前根本不会下载附件；mock 实现了 `GET /download/<code>/<name>`
  （支持 `attachment_contents` 内联或 `mockbench/attachments/<code>/<name>` 文件），
  但没有客户端会调它。4 道题因此全部做成有场景题。
- **多 flag 题未覆盖**：协议字段和计分按 `flag_count` 泛化实现了（每题
  `total_score/flag_count`），但 4 道 mock 题都是 1 个 flag，多 flag 的
  `matched_flag_index` / 部分计分路径没跑过。
- **多容器地址未覆盖**：`container_addr` 只给一个地址；仓库支持 list[str] 多入口。
- **真实平台延迟未模拟**：mock 容器 start 是瞬时返回；真实平台起容器可能有几十秒，
  仓库靠 `benchmark_entry_ready_sec` / `wait_addrs_ready` 等待。
- **计分/惩罚规则**：mock 用简单的固定分值（总分的 1/flag_count），没有动态积分、
  首杀、提示扣分等。
- **429 的重试语义**：仓库 `is_transient_platform_error()` 不把 `rate_limited`
  当可重试错误（只认 `network_error/unavailable/timeout`），所以 mock 的 429
  验证的是「平台 429 → agent 走硬错误分支」，不是自动重试。
- **无场景题的 `start` 返回**：仓库在 `start_challenge()` 里对 `no_scene` 直接走
  附件分支、不会调 start，mock 对 no_scene start 返回 `{"container_addr":[],"status":"available"}`，
  这条路径没有真实客户端覆盖。

## 8. 真实平台与 mock 的差异清单（可信度关键）

实现时按仓库代码反推真实平台；平台已关闭，无法再对照。以下是我发现的
「仓库代码隐含的真实语义」与 mock 的差异/不确定点：

1. **列表是裸数组**：`BenchmarkClient.list_challenges()` 直接返回 `_request` 的
   JSON，`import_challenges` 直接 `for ch in challenges`。所以真实平台返回的是
   数组而不是 `{"data":[...]}`。mock 按裸数组实现。
2. **额度错误码不是 `max_active`**：仓库 `is_capacity_error()` 要求
   `code == "invalid_state"` 且 message 含 `max active`/`最多`。说明真实平台用的是
   `invalid_state` + 文案，而不是独立 `max_active` 错误码。mock 按代码实现。
3. **`finished` 靠文案正则识别**：`is_environment_closed_error()` 用
   `_CLOSED_RE` 匹配 `already finished|expired|已结束|...`。真实平台的具体 code/文案
   未知；mock 用 `invalid_state` + `task task_LOCALVERIFY already finished`，
   只要命中仓库正则即可，**不能证明真实平台也是这个 code**。
4. **duplicate 的来源不确定（重要）**：`submit_flag()` 只在捕获到
   `BenchmarkError` 且 `e.code == "duplicate"` 时才把 duplicate 当已得分；而
   `agents/tools.py` 又只在 `res.get("error")` 存在时才看 `duplicate`。也就是说
   真实平台大概率是**非 200 + `{"code":"duplicate"}`**，而不是 200 body 里带
   `duplicate:true`。mock 为了同时满足需求里写的返回形状和仓库真实处理路径，
   在 200 body 里同时给了 `{"correct":false,"duplicate":true,"error":"duplicate"}`。
   如果真实平台是 200 + `duplicate` 无 `error`，agent 会把它当错误 flag（计入错值），
   这是 mock 与真实平台**最不确定**的一处；验证时请以 mock 日志里的
   `duplicate` 行为为准，不要反过来推断平台。
5. **未 start 直接 submit**：仓库注释提到真实平台会返回业务码 `AD-161004`（题目未开始）。
   mock 不强制先 start，直接允许提交；真实平台的这个状态机更严格。
6. **container_status 取值**：仓库只把 `running/started/up/healthy` 当「在跑」，其余
   （包括 `available`）都要 close+start。mock 只产生 `stopped`/`running`，没有模拟
   「已注册但进程没起来」的 `available` 状态。
7. **鉴权头**：真实平台按仓库代码是 `BENCHMARK_TOKEN` 单个头；mock 只认这个头，
   不接受 `Authorization: Bearer`。
8. **提示接口**：mock 返回 `{"hint":...,"cost":0}`；真实平台可能返回 `tip/content/text`
   或扣分字段（仓库 `_hint_text` 兼容多种 key，`cost/penalty/score_cost/deduct` 会被带上）。
9. **健康检查**：这不是平台差异，但值得记一笔——本仓库这一版**没有注册
   `/api/health`**（`main.py` 只在鉴权中间件里特判了该路径，实际 404）。
   `run_verify.sh` 因此用 `/` 探活；p68run 的 `run.sh` 里那句
   `curl -sf http://127.0.0.1:2333/api/health` 在这一版会失败。
10. **错误响应格式**：mock 统一 `{"code","message"}` + 非 200；仓库 `_request` 还会
    读 `detail`（422），mock 没模拟 FastAPI 风格的 `detail`。
11. **提交响应字段**：mock 返回 `total_flag_count`（`agents/tools.py` 读它）；真实平台
    是否有该字段未知，仓库代码里有 fallback（`flag_count` 来自题单）。
12. **网络形态**：真实平台在公网（HTTPS），mock 在 docker 网桥（HTTP、无 TLS）；
    mock 不验证证书、不模拟超时/丢包。

## 9. 常见问题

- **端口被占**：`run_verify.sh` 会用 `pkill -f tools/verify/...` + `fuser -k`
  清掉自己上次的进程，可重复执行；`selfcheck.py` 用 18090-18094，互不影响。
- **数据目录里 root 文件删不掉**：脚本先 `rm -rf`，清不干净时用一次性容器
  `docker run --rm -v $DATA:/d --entrypoint /bin/sh ...` 清。
- **容器起来了但 mock 没收到 start**：看 `last-run/agent-full.log` 里
  `[autopilot] 拉题 total=...` 和 `[startup] hosted：...`；再对照
  `last-run/mockbench.log` 的鉴权行。
- **想看 agent 到底交了什么**：`last-run/mock-state.json` 的
  `.challenges[].accepted` / `.submissions`，或 `db-flags.txt`。

## 10. 硬约束

- 只写 `tools/verify/`（以及运行时的 `/tmp`、`$DATA`、`$SRC/tools/verify/`）。
- 不改 `backend/`、`pi/`、`playbooks/`；不 git commit。
- 不动 `p67run` 容器和 `/home/kali/p67run`。
