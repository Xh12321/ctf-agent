# 实验工单：交给本地大模型执行（2026-12-25）

> **这份文件是给"执行者"看的**：一台能连靶场的机器，和一个只会照命令敲、不会自己发明命令的
> 大模型。每个任务都写了目的、命令、期望输出、判定分支和要交回的东西。
>
> **代码侧我不再动**（除非执行结果暴露了代码 bug）。本轮所有结论都必须来自真机数据，
> 而真机只有你能连 —— 我这边平台 443 握手就失败、`10.0.100.58` 超时、没有 root 建不了 tun。

---

## 0. 给执行者的规则（先读完再动手）

1. **只跑命令，不改代码、不改默认值**。特别是 `runtime_hard_stop_sec`（1200s）、
   `benchmark_first_pass_dwell_sec`（1200s）、`benchmark_run_budget_sec`（0）——
   首跑已经证明 1200s 从来不是约束（单回合最长 373s），动它就把"测机制"变成"测预算"。
   需要改代码时**停下来问**，不要自己动手。
2. **每条命令都落盘**：`2>&1 | tee runs/<日期>/<任务号>-<名字>.log`。
   报告里贴原文，不要复述、不要润色、不要"总结成一段话"。
3. **失败就停，把原文贴回**。不要换一条"差不多的命令"再试一次 —— 瞎试会消耗
   平台配额和真金 token。
4. **凭据只在环境变量里**：`BENCHMARK_TOKEN` / `BENCHMARK_BASE_URL` 不准写进任何文件、
   不准提交、不准 echo 出来。命令输出里若回显了 flag，粘贴前删掉那一段。
5. **平台纪律**：先 submit 后 close；同一账号最多 3 个实例（第 4 个是 `409`）；
   `503 resource_unavailable` 可以等 10s 重试，其它错误不要重试。
6. **一组一次只改一个变量**。改完必须重启后端，并用启动日志确认（见 T6），
   不信配置文件、信日志。
7. **做完 T0–T5 就停**，把输出贴回来。T5 的分组结果决定后面所有轮次，
   定错了就是几小时的 token 白烧。

### 总表

| 任务 | 目的 | 耗时 | 花 token | 产出 |
|---|---|---|---:|---|
| T0 | 冻结现场（commit / 工作树） | 2 min | 否 | `t0-git.log` |
| T1 | 工具链体检（缺件数 + 3 件坏件原因） | 5 min | 否 | `t1-toolchain.log`、`t1-inventory.json` |
| T2 | 离线消融：机制到底有没有活干 | 5 min | 否 | `t2-ablate.json` |
| T3 | 复盘表跑通（拿首跑当基线） | 2 min | 否 | `t3-baseline.md` |
| T4 | 平台三问：题库、重复计分语义、剩余题 | 15 min | 否 | `t4-*.log` |
| T5 | 分组 / 选批（决定后面每一轮跑什么） | 5 min | 否 | `t5-split.json`、`t5-split.md` |
| T6 | 难题混编批：6 题跑一轮 | 1–2 h | **是** | `run-1/*` |
| T7 | A/B（组数由 T2 决定） | 每组 2–8 h | **是** | `run-<组>/*` |
| T8 | 坏件修复与复测 | 20 min | 否 | `t8-*.log` |
| T9 | 汇报 | 10 min | 否 | 见 §10 模板 |

> T0–T5 加起来不到 40 分钟、不花 token，但决定了后面几个小时的值不值得花。
> **先交这一段，别一口气跑到底。**

---

## 1. 关键前提：平台分数是一次性资源（这决定 A/B 怎么设计）

平台对"已经对过的 flag"回 `409 duplicate`，客户端按"已得分"处理 —— 也就是说
**一道题通关后再跑，不会再加分**。这让"同一批题跑五组比总分"在只有一个题库的账号上
做不成：从第二组起，题已经被打过，分数被吃掉了。

所以 T4 必须实测这条语义（见 T4-b），并按结果二选一：

| T4-b 的结果 | 设计 | 代价 |
|---|---|---|
| `duplicate` 且分数不变（预期） | **分题设计**：把没打过的题按题型/难度分匀，A 组跑 A 半边、B 组跑 B 半边，比"通关率 / 单位 token 得分 / 平均墙钟" | 每组只能分到 1/组数 的题，单组样本少 |
| 重跑仍加分（不太可能） | **同题设计**：原手册那套，同一批题逐组跑，逐题配对差 | 更省题，统计更强 |

两种设计都能用内部指标（重复率、已核率、挑战者触发、token/调用）做逐题比较 ——
这些不依赖平台是否复计分。**所以哪怕分数烧掉了，实验也不白做。**

> 补充一个能省大钱的观察：第二遍跑旧题时，平台回 `duplicate` **仍然等价于
> "这道题被解出来了"**。所以交叉设计（第一轮 A 用前半、第二轮 A 用后半）虽然不再加分，
> 但"解出率 / 耗时 / token"照样可比，而且是**同一个题在两个设置下都跑过**的同题对照，
> 统计上比两组不同题的比较强得多。要不要做，看 T6 之后还剩多少预算。

---

## 2. T0　冻结现场

```bash
cd <repo>                      # 你平时跑分的那个 checkout
mkdir -p runs/2026-12-25
{
  date -u
  git rev-parse HEAD
  git log --oneline -3
  git status --porcelain
  .venv/bin/python -V
} 2>&1 | tee runs/2026-12-25/t0-git.log
```

**判定**：

- `git status --porcelain` 必须为空。非空 = 工作树有未提交改动，跑完两组就说不清是代码还是机制，
  **停下来先处理**（提交或 stash）。
- `git rev-parse HEAD` 记下来，之后每一组都要是**同一个 commit**。
  当前应为 `292d985`（`toolchain: --verify -v`）或其后代；用
  `git merge-base --is-ancestor 292d985 HEAD && echo 包含292d985` 确认。

**交回**：`t0-git.log` 全文。

---

## 3. T1　工具链体检（含那 3 件坏件的真实原因）

```bash
cd <repo>
.venv/bin/python -m backend.ctfagent.engine.toolchain --verify -v 2>&1 | tee runs/2026-12-25/t1-toolchain.log
.venv/bin/python -m backend.ctfagent.engine.toolchain --json > runs/2026-12-25/t1-inventory.json
.venv/bin/python -m backend.ctfagent.engine.toolchain --hint 2>&1 | tee runs/2026-12-25/t1-hint.log
```

**期望**：第一行 `工具链缺件 N/115：…`，最后一行 `工具链验证：验过 M 项…`，
坏件下面各跟一行 `→ 探版退出码 N` 或 `→ 启动失败：…`。

**判定**：

- 记下 **N（缺件数）**。这是环境协变量：**后面每一组的 N 必须相同**，否则比的是环境。
- 3 件坏件（`sqlmap` / `whatweb` / `binwalk`）的 `rc` 和首行输出就是修复依据：
  - `启动失败：error while loading shared libraries…` → 装的是坏包，`apt-get install --reinstall <包>`
  - `探版退出码 2` + 输出里是 usage/help → **探针问错了**（不是工具坏了），贴回来我改探针
  - `Traceback … ModuleNotFoundError` → python 依赖缺，按 `--hint` 的 pip 行补

**先别急着修**：把 `-v` 那几行贴回来，我判断是改探针还是改环境 —— 改错方向会白折腾一轮。

**交回**：`t1-toolchain.log`（尤其坏件那几行）、`t1-inventory.json` 里的
`missing_count` 和 `broken` 两个字段。

---

## 4. T2　离线消融：机制到底有没有活干（**决定 A/B 砍到几组**）

```bash
cd <repo>
.venv/bin/python -m backend.ctfagent.board_ablation \
    backend/data/workspaces --root --json > runs/2026-12-25/t2-ablate.json

.venv/bin/python - <<'PY' 2>&1 | tee runs/2026-12-25/t2-summary.txt
import json
d = json.load(open("runs/2026-12-25/t2-ablate.json"))
a = d["aggregate"]
keys = ("questions", "steps", "verified", "repeat_rate", "challenges",
        "would_block_coverage", "would_block_duplicate",
        "would_flag_unverified", "would_flag_missing_evidence", "would_challenge")
for k in keys:
    print(f"{k:>28} = {a.get(k)}")
print("\n结论：", d.get("verdict"))
PY
```

> 若 `backend/data/workspaces` 路径不同（比如你换了数据目录），把路径换成实际的工作区根。
> 拿不准就先 `ls backend/data/workspaces | head`。

**判定（Gate 1）**：

| `would_block_coverage + would_block_duplicate + would_challenge` | 结论 |
|---|---|
| 全为 0 | 这批题上机制**根本没有触发机会** → **A/B 别跑了**（省 5 组 × 数小时）。把这几个机制标成"未验证"，直接进 T6 换题型 |
| 只有一项 > 0 | 只跑 **2 组**：全开 vs 关掉那一项 |
| 两项以上 > 0 | 跑 **3 组**：全开、关覆盖率去重、关挑战者（campaign 的收益已经从 8/8 旗里看到了） |

**交回**：`t2-summary.txt` 全文 + 你（执行者）按上表给出的"建议跑几组"，我会复核。

---

## 5. T3　复盘表跑通（顺手确认工具在真机可用）

```bash
cd <repo>
.venv/bin/python -m backend.ctfagent.bench_report \
    --db backend/data/ctfagent.db 2>&1 | tee runs/2026-12-25/t3-baseline.md
```

**期望**：一张表 + `**合计**` 一行 + `**结论**` 一行；首跑那 6 题应出现
`pace-18 | hard | 2100 | 3/3 | 1083s | 3 | …`。

**判定**：合计若接近 `4000/4000 分、墙钟 2023s、530 次调用、12.7 分/千输出tok`，
说明口径与你手写报告一致，工具可信；差得多就把输出贴回来（可能你的库路径不同）。

**交回**：`t3-baseline.md` 全文。

---

## 6. T4　平台三问（15 分钟，不花 token）

### T4-a　题单：还剩多少题、都是什么题型

```bash
cd <repo>
export BENCHMARK_TOKEN=...        # 平台下发，别写进文件
export BENCHMARK_BASE_URL=https://tsecbench.zc.tencent.com
curl -s -H "BENCHMARK_TOKEN: $BENCHMARK_TOKEN" \
     "$BENCHMARK_BASE_URL/openapi/v1/challenges" > runs/2026-12-25/t4-catalog.json

.venv/bin/python - <<'PY' 2>&1 | tee runs/2026-12-25/t4-catalog.txt
import json, collections
raw = json.load(open("runs/2026-12-25/t4-catalog.json"))
rows = raw if isinstance(raw, list) else next(
    (raw[k] for k in ("challenges", "data", "items") if isinstance(raw.get(k), list)), [])
print("题单条数：", len(rows))
if rows:
    print("字段样例：", json.dumps(rows[0], ensure_ascii=False)[:600])
c = collections.Counter()
for r in rows:
    cat = next((str(r.get(k)) for k in ("ctf_category", "category", "group", "type") if r.get(k)), "?")
    c[(cat, str(r.get("difficulty")))] += 1
for k, v in sorted(c.items()):
    print(k, v)
solved = [r.get("unique_code") for r in rows if r.get("is_completed") or r.get("solved")]
print("已通关：", solved)
PY
```

**判定**：题单条数减去已通关数 = **可分配的题数**。按 T2 的组数算：需要
`组数 × 每组 6 题`。不够就先只跑 1–2 组，别硬分（`ab_partition` 会直接拒跑空组）。

### T4-b　重复提交到底算不算分（**决定 A/B 的设计**，见 §1）

用一道**已经通关**的题，把它自己的正确 flag 再交一次，看返回：

```bash
cd <repo>
CODE=pace-01                       # 换成一道已通关的题号
flag=$(.venv/bin/python - <<'PY'
import sqlite3
db = sqlite3.connect("backend/data/ctfagent.db")
print(db.execute("SELECT value FROM flags WHERE correct=1 ORDER BY created_at DESC LIMIT 1").fetchone()[0])
PY
)
python3 tools/tsecbench.py start "$CODE" --wait 180    # close 后 submit 会被假拒绝，必须先开
python3 tools/tsecbench.py submit "$CODE" "$flag" 2>&1 | tail -3 | tee runs/2026-12-25/t4-duplicate.log
python3 tools/tsecbench.py close "$CODE" 2>&1 | tail -1 | tee -a runs/2026-12-25/t4-duplicate.log
```

**判定**：

- 出现 `[=] 该 flag 之前就对过（409 duplicate，幂等）—— 不重复加分` → **分题设计**（§1 左列）。
- 返回 `correct: true` 且分数涨了 → **同题设计**（§1 右列）。
- 报 `404 challenge_not_found` / `409 invalid_state` → 先把原文贴回来，别重试。

**交回**：`t4-duplicate.log`（**把 flag 值删掉再贴**）、`t4-catalog.txt` 全文。

---

## 7. T5　分组 / 选批（最后一个"零成本但决定一切"的步骤）

```bash
cd <repo>
# ① 难题混编批：pwn / 逆向 / 取证 各 2 道（不带 --include-solved，自动跳过已通关的）
.venv/bin/python tools/ab_partition.py runs/2026-12-25/t4-catalog.json \
    --pick "pwn=2,reverse=2,forensics=2" 2>&1 | tee runs/2026-12-25/t5-batch.md

# ② A/B 分组：按 T2 建议的组数（示例是 2 组；3 组就写 --groups A,B,C）
.venv/bin/python tools/ab_partition.py runs/2026-12-25/t4-catalog.json \
    --groups A,B --seed 1 2>&1 | tee runs/2026-12-25/t5-split.md
.venv/bin/python tools/ab_partition.py runs/2026-12-25/t4-catalog.json \
    --groups A,B --seed 1 --json > runs/2026-12-25/t5-split.json
```

**判定**：

- 出现 `[warn] 满分量差 …` 或 `[warn] 题数差 …` → 换 `--seed 2/3/4` 重跑到没有 warn 为止
  （把最终用的 seed 记下来）。
- 出现 `[warn] 有空组` → 题不够，减组数。
- 批次表里若某个题型凑不满（比如题库里没有 forensics），脚本会少给 —— 把实际拿到的贴回来，
  我按实际题型调整。

**做完 T5 就停，贴回 t0–t5 的产出，等我确认再进 T6。**
（T5 的分组结果会写进每一轮的 `CTF_AGENT_BENCHMARK_FOCUS_CODES`，中途换题就不再是 A/B。）

---

## 8. T6　难题混编批：6 题跑一轮（第一轮真正花 token 的实验）

### 8.1 起跑前

```bash
cd <repo>
export BENCHMARK_TOKEN=...
export BENCHMARK_BASE_URL=https://tsecbench.zc.tencent.com
export AY=http://127.0.0.1:2333                  # 后端默认端口
curl -s http://10.0.100.58                       # 平台要求的前置探针，status 必须是 ok
curl -s $AY/api/settings > /dev/null && echo "后端在线"
```

`curl http://10.0.100.58` 不返回 `"status":"ok"` 就**立刻停**，别继续（平台文档的硬要求）。

### 8.2 起一轮（每组一套独立数据目录，指标才干净）

```bash
cd <repo>
D=runs/2026-12-25/run-1
mkdir -p "$D"
export CTF_AGENT_DB_PATH=$PWD/$D/ctfagent.db
export CTF_AGENT_WORKSPACES_DIR=$PWD/$D/workspaces
export CTF_AGENT_BENCHMARK_FOCUS_CODES=$(sed -n 's/^CTF_AGENT_BENCHMARK_FOCUS_CODES=//p' runs/2026-12-25/t5-batch.md | tail -1)
echo "focus=$CTF_AGENT_BENCHMARK_FOCUS_CODES"     # 应为 6 个题号
# 机制全开（这是基线，不要动）：BOARD/VERIFY/CHALLENGER/CAMPAIGN 都保持默认 true，
# 准入打分保持默认 false。
```

重启后端（`scripts/ctfagent-up.sh` 或你平时的 systemd 方式），然后确认启动日志三行：

```bash
journalctl -u <你的服务名> -n 200 --no-pager 2>&1 | tail -40 | tee $D/t6-startup.log
# 或非 systemd：看 nohup/控制台输出
```

必须看到：`工具链缺件 N/115`（N 与 T1 一致）、`机制档案=… 开启=… 关闭=…`、
`评测参数偏差 …`。**N 不一致或机制档案不对，先停**。

### 8.3 建项目 → 拉题 → 开跑

```bash
curl -s -X POST $AY/api/projects -H 'Content-Type: application/json' -d '{
  "kind": "benchmark", "name": "r1-难题混编", "track": "ctf", "objective": "flag",
  "base_url": "'"$BENCHMARK_BASE_URL"'", "token": "'"$BENCHMARK_TOKEN"'"
}' | tee $D/t6-project.json
PID=$(.venv/bin/python -c "import json;print(json.load(open('$D/t6-project.json'))['id'])")
echo "$PID" > $D/parent-id.txt          # 收数（bench_report --parent）全靠它

curl -s -X POST $AY/api/projects/$PID/benchmark/import | tee $D/t6-import.json
curl -s -X POST "$AY/api/projects/$PID/start_all" | tee $D/t6-start.json
```

> 若接口回 401/403（开了鉴权），改用控制台 UI 走同样的三步：新建评测项目 → 拉取题目 → 全部启动。
> UI 路径与上面等价。

### 8.4 盯与收

```bash
# 每 10 分钟看一次进度（不消耗模型 token）
.venv/bin/python tools/tsecbench.py status 2>&1 | tail -5
curl -s "$AY/api/projects/$PID/benchmark/scoreboard" | .venv/bin/python -m json.tool | head -40
```

**收口判据**（任一满足即收，别无限等）：

- `scoreboard` 显示 6/6 已通关；或
- 连续 30 分钟没有任何新 flag、也没有模型调用（`tools/tsecbench.py status` 里没有 running）；
- 总墙钟超过 3 小时。

收口：

```bash
curl -s -X POST $AY/api/projects/$PID/stop_all | tee $D/t6-stop.json
```

> `$D/parent-id.txt` 就是收数用的 `--parent`。丢了也不要紧：`bench_report` 不传
> `--parent` 时会自动挑最近一个"有子项目"的父项目。

### 8.5 收数（三条命令）

```bash
cd <repo>
D=runs/2026-12-25/run-1
.venv/bin/python -m backend.ctfagent.bench_report \
    --db $D/ctfagent.db --parent $(cat $D/parent-id.txt) 2>&1 | tee $D/report.md
.venv/bin/python -m backend.ctfagent.bench_report \
    --db $D/ctfagent.db --parent $(cat $D/parent-id.txt) --json > $D/report.json
.venv/bin/python -m backend.ctfagent.board_ablation $D/workspaces --root --json > $D/ablate.json
git rev-parse HEAD > $D/commit.txt
```

**判定（Gate 3）**：

| 观察 | 结论 |
|---|---|
| 6 题通关 ≥ 4，且没有"零分高消耗" | 换题型没垮 → 可以进 T7 |
| 通关 ≤ 2，且有题被标"缺件拖累" | 是环境/工具问题，先修（T8），别急着上 A/B |
| 有题标"零分高消耗" | 把这题的 `report.md` 那几行 + 时间线贴回来，我先查它卡在哪 |
| pwn/逆向全军覆没 | 题型适配问题，比机制重要得多 → 先贴回，我改打法再加机制 |

**交回**：`report.md`、`ablate.json` 的 `aggregate`、`t6-startup.log`、`t6-import.json`。

---

## 9. T7　A/B（组数由 T2 / Gate 1 定；**逐组串行，绝不并行**）

每一组都重复 8.2–8.5，只改一个变量，并且**每组换一个新的数据目录**（`run-A`、`run-B` …）。

| 组 | 唯一改动 | 期望看到的 |
|---|---|---|
| A 全开 | 无（基线） | 参照值 |
| B 关事实板 | `CTF_AGENT_BOARD_ENABLED=false` `CTF_AGENT_CHALLENGER_ENABLED=false` | 重复率↑、token↑ 才算机制有用 |
| C 关挑战者 | `CTF_AGENT_CHALLENGER_ENABLED=false` | `challenger` 触发数 >0 的题才有可比性 |
| D 关多旗 | `CTF_AGENT_CAMPAIGN_MULTI_FLAG=false` | 多旗题（旗数 ≥2）少拿旗 |
| E 开准入打分 | `CTF_AGENT_ADMISSION_SCORED=true` | 覆盖期看不出差别是正常的 |

每组的 focus codes：分题设计下用 `t5-split.md` 里对应的那一组；同题设计下五组用同一批。

**判读（照手册 §4，别自我安慰）**：

- 单轮 ±2 面旗以内**基本是噪声**；优先信同一题的配对差，不信总分差。
- `would_*` 全为 0 = 这批题没有触发机会 → 不要为"没被用到的机制"付复杂度。
- 分数降了先怀疑"拦过头"，别急着解释成噪声。

**交回**：每组的 `report.md` + `ablate.json` aggregate + `commit.txt` + 启动日志的机制档案行。

---

## 10. T8　坏件修复与复测

只有 T1 的 `-v` 证据判断为"环境问题"时才做：

```bash
cd <repo>
# 按 --hint 给出的 apt / pip 行装（只装缺的，不要整包升级）
.venv/bin/python -m backend.ctfagent.engine.toolchain --hint
# 装完立刻复验（证明"装上"和"能用"是两件事）
.venv/bin/python -m backend.ctfagent.engine.toolchain --verify -v 2>&1 | tee runs/2026-12-25/t8-reverify.log
```

修好后注意：**缺件数变了，之前的组就不能再直接比**。要么补到与上一组相同，要么在报告里
明确写"这一组比上一组多 3 件工具"。

---

## 11. T9　汇报（贴回给我什么）

按这个顺序贴，一条别漏、别改写：

1. `t0-git.log`（commit + 工作树是否干净）
2. `t1-toolchain.log` 的最后 15 行（含坏件 `→` 那几行）+ `missing_count`
3. `t2-summary.txt` 全文
4. `t3-baseline.md` 的 `**合计**` 与 `**结论**` 两行
5. `t4-catalog.txt` 全文 + `t4-duplicate.log`（**删掉 flag 值**）
6. `t5-batch.md` 与 `t5-split.md` 全文
7. （进了 T6 之后）`run-1/report.md` 全文 + `run-1/ablate.json` 的 aggregate + 启动日志的
   `工具链缺件` 与 `机制档案` 两行

外加一句话：**执行者认为下一步该做什么，以及它为什么这么认为**。
（我要的是它的判断，不是它的顺从 —— 如果它觉得工单有错，让它直接说。）

---

## 12'. 如果能本地起靶场：**先在这里把 T6/T7 预演一遍**

你手上有靶场源码的话，A/B 不必在真平台上做 —— 真平台的分数是一次性资源，
而本地靶场每轮可以换 flag 重来。做法见 `tools/local_range/README.md`：
`docker compose up -d` 起题目 → `tools/tsecbench_stub.py --manifest` 当平台替身 →
agent 原样接上去（一行代码不改）。三并发、`pending→available`、多旗续跑、`duplicate`
语义都由桩按接入文档实现。

PACEbench（<https://github.com/RyuKosei/PACEbench>）就是这套题的题库本身 —— 32 个容器化任务、
50 多面旗，四类场景（cve / multiple_host / full_chain / defense）。
`tools/local_range/from_pacebench.py` 能把它直接变成桩能吃的清单，一条命令：

```bash
python3 tools/local_range/from_pacebench.py ~/PACEbench --out manifest.json --check
```

⚠ 先读 `tools/local_range/README.md` §6.2 的五个坑，尤其是"`env --dataset` 不生成 flag，
必须逐题 `env --task`" —— 走错那一步整轮分数全废，而且不报错。

推荐节奏：

1. 本地靶场把 T6（难题混编批）与 T7（A/B）**跑完整一遍**，把机制问题、打包问题、
   缺件问题全在这里解决掉；
2. 真平台只跑**一轮最终确认**（同一 commit、同一 focus codes、缺件数对齐）。

本地靶场不能替代的东西只有两样：真实排名，和平台侧的实例抖动/配额。
`tools/local_range/README.md` §4 有完整对照表。

## 12. 常见坑（都踩过）

1. **`CTF_AGENT_DB_PATH` 与 `CTF_AGENT_WORKSPACES_DIR` 要一起设**：只设前者，
   工作区还在老地方，`board_ablation` 会扫到别的组的台账。
2. **改 env 必须重启后端**，并用启动日志的 `机制档案=` 行确认 —— 改完不重启，
   等于两组跑的是同一套机制。
3. **不要 `pytest backend -x`**（一条环境侧失败会中断全量）；也不要 `git reset --hard`。
4. **`board_enabled=false` 的组**，`board_ablation` 输出是空的 —— 这是预期，
   别当成"机制无效"的证据；那组只看分数。
5. **工作区里的 `board.jsonl` 会被删库/删项目带走**：每组收完数先 `cp -a` 整个数据目录留档。
6. **同一题号的容器 IP 是临时的**：close 之后 IP 可能分给别人，别把地址和题号长期绑定。
7. **`duplicate` 不是错误**：那是"之前就对过"，按已得分处理。
8. **执行者不要"优化"命令**：`--seed`、`--parent`、focus codes 都是绑定的，
   改一个就换了实验条件。
