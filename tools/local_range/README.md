# 本地靶场：把 ctf-agent 的整条评测链路搬到本机（2026-12-25）

> **要解决的问题**：平台的分数是**一次性资源** —— 一道题通关后再跑只会回 `409 duplicate`，
> 不再加分。所以"同一批题跑五组 A/B"在真平台上做不成，而机制值不值得留恰恰要靠反复对比。
>
> **办法**：用你自己的靶场源码在本机起真服务，再用 `tools/tsecbench_stub.py --manifest`
> 当"平台替身"。agent 一行代码都不用改 —— 它看到的就是"平台 + 3 个并发槽 + 真判题"。

## 1. 三块拼图

| 块 | 谁提供 | 作用 |
|---|---|---|
| 真题目服务 | 你的靶场源码（`docker compose up -d`） | 真有洞、真有 flag |
| 平台替身 | `tools/tsecbench_stub.py --manifest manifest.json` | 实现 `/openapi/v1/*`：题单、start/close、submit 判题、3 并发上限 |
| agent | 本仓库后端 | 选题 → 起题 → 解题 → 交旗 → 收口，全套照跑 |

链路是：`agent → 桩(8899) → 清单里的 127.0.0.1:端口 → 你的题目容器`。

## 2. 为什么必须报 `127.0.0.1`

agent 有一道**回环闸**（`scope.py: attacker_loopback_forbidden`）：默认禁止直连 `127.0.0.0/8`，
因为那可能打到本机控制台。**但一种情况放行：回环地址就在平台给的 `container_addr` 里** ——
那是"平台给的入口"，不是"去打本机"。

所以：

- 清单里写 `127.0.0.1:18081` → agent 正常打（已用 `test_local_range.py` 钉住）。
- 清单里写 `192.168.x.x`（本机网卡 IP）→ 反而会被 `local_self_hosts()` 拦下。
- 容器端口一定要映射到宿主 `127.0.0.1`（`-p 127.0.0.1:18081:80`），不要用 Docker 内网 IP
  （`172.17.x` 会被 docker0 闸拦）。

## 3. 步骤

### 3.1 起题目

```bash
# 在你的靶场源码目录
docker compose up -d                     # 或者按你那套的启动方式
ss -ltnp | grep -E '1808[0-9]'           # 确认每个端口都监听在 127.0.0.1
curl -s http://127.0.0.1:18081/ | head   # 确认服务真的活着
```

> 题目服务只要能通过 `127.0.0.1:端口` 访问就行 —— 不需要知道它内部怎么实现。
> 附件题（reverse/forensics）也给一个端口：agent 会 `curl`/`wget` 下来再分析。

### 3.2 写清单

复制 `manifest.example.json` 改成你的题：每道题一条，`addr` 是端口，`flags` 是**真实** flag。

```json
{"unique_code": "local-web-sqli", "addr": "127.0.0.1:18081",
 "flags": ["flag{local_web_sqli_admin}"], "difficulty": "easy", "total_score": 100}
```

**flag 必须两边一致**：题目容器怎么拿到 flag（环境变量 / flag 文件 / 启动时生成），
清单就用同一个来源。推荐做法是让你靶场里那个"生成 flag"的脚本同时写两处：

```bash
FLAG="flag{$(head -c9 /dev/urandom | base64 | tr -dc 'a-z0-9')}"
echo "$FLAG" > challenges/web-sqli/flag.txt        # 题目读它
jq --arg f "$FLAG" '(.challenges[] | select(.unique_code=="local-web-sqli") | .flags) = [$f]' \
   manifest.json > manifest.tmp && mv manifest.tmp manifest.json
```

> 这一条**顺手解决了 A/B 的死结**：每轮换 flag，同一批题就能反复跑，分数不再被吃掉。
> 真平台只用来做最终确认，机制 A/B 全部在本机做。

### 3.3 起桩

```bash
python3 tools/tsecbench_stub.py --port 8899 --manifest tools/local_range/manifest.json
# 打印：
#   桩已就绪：http://127.0.0.1:8899/openapi/v1
#   BENCHMARK_TOKEN=stub-...
#   local-web-sqli → 127.0.0.1:18081（1 面旗）
```

**不打印 flag 值**（清单是真实旗，日志会被拷来拷去）。

### 3.4 起 agent，指向桩

```bash
cd <repo>
export BENCHMARK_BASE_URL=http://127.0.0.1:8899/openapi/v1
export BENCHMARK_TOKEN=<桩打印的>
# 每组一个独立数据目录，指标才干净
export CTF_AGENT_DB_PATH=$PWD/runs/local-A/ctfagent.db
export CTF_AGENT_WORKSPACES_DIR=$PWD/runs/local-A/workspaces
```

然后就是平时那套：起后端 → 新建评测项目（`base_url` 填桩，`token` 填桩打印的那个）→
拉取题目 → 全部启动。三并发上限、`pending→available`、多旗续跑、`duplicate` 语义
全都由桩按文档实现（`--selftest` 18 项）。

### 3.5 收数

和真机完全一样（`bench_report` / `board_ablation` 都只读本地库与工作区）：

```bash
python3 -m backend.ctfagent.bench_report --db runs/local-A/ctfagent.db --parent <父项目 id>
python3 -m backend.ctfagent.board_ablation runs/local-A/workspaces --root --json
```

## 4. 能验证什么、不能验证什么

| 能 | 不能 |
|---|---|
| 机制是否真的在干活（重复率、已核率、挑战者触发、campaign 续跑） | 榜单上的真实分数与排名 |
| 换题型会不会垮（pwn/reverse/forensics 真附件、真二进制） | 平台侧的实例抖动、IP 回收、`503` 重试 |
| 打包/缺件/工具链问题（缺件清单在本地也能复现） | "平台判题比我们严格"这类差异（桩是精确比对） |
| 单题成本（token/调用/墙钟）随机制变化 | 账号并发与配额（只有 3 个槽是真的，配额不是） |
| 一条命令的回归：改完代码跑一轮，看有没有变差 | — |

## 5. 自检

```bash
python3 tools/tsecbench_stub.py --selftest          # 桩自身 18 项（含 manifest 模式 5 项）
.venv/bin/python -m pytest backend/ctfagent/test_local_range.py -q
# 6 条：真地址透传 / 回环闸放行 / 反向用例仍拦 / TCP 存活 / 真 flag 精确判题 / 清单校验
```

`test_local_range.py` 里那三条是这套东西的命门，任何一条坏了，本地靶场都会变成
"看起来在跑、其实命令一句都发不出去"。

## 6. 现状与下一步

- 桩的 manifest 模式**已实现并测过**（本文件同目录的 `manifest.example.json` 可被
  `load_manifest` 正常解析，4 题 5 旗，含一道双旗题）。
- 桩**不负责起停容器**：题目由你的 compose 常驻，`start/close` 只切换平台侧的状态与地址。
  如果你的靶场是"每题一个一次性实例、（per-team flag 每实例不同）"，再给桩加
  `start_cmd` / `close_cmd` 两个钩子即可（约 20 行），需要时告诉我。
- 我这边（沙箱）**跑不了你的容器**：没有 Docker、没有 root、也连不到你的机器。
  所以这一步必须在你那台机器上做；桩与测试代码我在这里写完并验证过了。
