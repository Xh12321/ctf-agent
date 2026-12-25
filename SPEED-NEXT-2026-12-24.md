# 提速第一步：把"开局四连"合并成一发，并把两笔隐性成本变成数字

日期：2026-12-24 · 基线：首跑 6/6 题、8/8 旗、2023s、530 次调用、**66 次调用/旗**、3.8s/调用

三项改动，都围绕同一件事：**调用次数是速度的主变量**（每次调用 3.8s，且要重发一遍
19–27KB 系统提示），所以先砍调用，再把砍不动的成本量化出来。

---

## 1. `entry_probe`：开局 4–6 发 `http_request` → 1 发

**问题**：每题开局都在重复同一套确定性动作——取 `GET /` 看头和标题、读 `/robots.txt`、
试 `/sitemap.xml`、再从首页源码里扒链接和表单。这些不需要判断，纯粹是取数，
却每次都花 4–6 次模型调用。

**做法**：新工具 `entry_probe`（`agents/tools.py`），解析层是纯函数
`agents/entry_digest.py`：

- 一发打 3 个约定路径（`/`、`/robots.txt`、`/sitemap.xml`）+ 可选 ≤6 条自定义路径；
- 输出：状态/大小/引擎、指纹（`Server`/`X-Powered-By`/generator）、`<title>`、
  同源链接（有先验的 admin/login/api/upload/.git/swagger 等排前面，滤掉静态资源，封顶 12）、
  表单（method + action，封顶 6）、robots 关键行、**扫到的 flag**；
- 单发失败不毁整发（404/超时/异常各记一行）；被 scope 拦的照实写"被拦"，不当成打到了；
- 进 `FLAG_SCAN_TOOLS`（扫到就自动交旗）、`EVIDENCE_TOOLS`（进证据语料）、
  给 `[ev:…]` 收据；只在 recon / web-exploit / reverse / protocol-model / other 面上出现，
  research（只读）不给。

**代价**：全局工具面 35 → 36。这条**故意钉在测试里**（`test_p72_registry`、
`test_schema_cache_regression`、`test_interactive_role_security`、
`test_r4_reserved_and_m7_tools`），每多一个工具每次调用都要多背 schema token，
加工具得是决定，不是顺手。

**引导**：`prompts.py` 三处开局纪律改成"先 `entry_probe` 一发收齐，别为这几样连打 4–6 发"。

**验证**：
- `agents/test_entry_probe.py`（10 条）：链接过滤/排序/封顶、表单解析、robots 行、
  `probe_targets` 去重封顶、blocked 渲染、单发异常不中断、flag 汇总、角色可见性；
- mock 闭环实跑 3/3：`e2e_demo` 新增核对项 —— **真实链路里** entry_probe 跑过并吐出摘要
  （`入口探针 http://127.0.0.1:PORT（3 发请求，1 次工具调用）`），剧本第一步也改成它。

**预期**：每题省 3–5 次调用 ≈ 每题 12–19s，6 题约 1.5 分钟；顺带减少"看了首页就忘了看
robots"这类漏项。

---

## 2. `rotation_census`：轮换到底多付了多少

**问题**：首跑有 **20 次会话轮换**。轮换本身是对的（上下文满了就换干净的），但它的代价
在任何现有读数里都看不见——调用数正常、token 看着也不多，真正的成本是**新会话要把
19–27KB 系统提示重发一遍、KV 缓存全部作废**。

**做法**：`backend/ctfagent/rotation_census.py`，把 `session_rotation` 与前后各 3 次
`usage` 对齐（**只按 role 对齐**，轮换是按角色发生的）：

```
python3 -m backend.ctfagent.rotation_census --db <db> [--project <pid>] [--json]
```

输出每次轮换的"命中率 X% → Y%、首次未命中 tok、多付 tok、handoff 字数"，以及一句结论：
冷启动税占全部输入 ≥5% 就值得先压轮换次数/缩提示，否则瓶颈在调用次数。

口径上守住两条：没有 `cache_read` 字段时**明说"没采集到"**，不拿 0 冒充"缓存没生效"；
没有轮换前基线时不猜冷启动税（记 0）。

复盘表 `bench_report` 里也加了一行 `**轮换**：N 次会话重开，冷启动多付 X 输入 tok`——
放在人会看的地方，否则没人会去点明细。

---

## 3. `missing_tools`：缺件是环境账，不是能力账

**问题**：复盘里"某题失败"和"某题因为没装 `r2` 才失败"混在一起读，结论就会跑偏成
"模型不行"，下一轮就去改 prompt——改错了地方。

**做法**：`backend/ctfagent/missing_tools.py`，只认**高精度**信号（shell 的
`command not found`、python 的 `No module named`、动态库 `cannot open shared object file`、
`Exec format error`），且**只数 `tool_result`**（模型在 thought 里复述报错不算又绊一次）。
输出：哪些题被缺件绊了、绊了几次、白烧了几次调用、补哪件最划算（对回 `toolchain` 的
包名清单，能给出 `apt-get install -y …`）。

`bench_report` 原来的"缺件拖累"标记用的是粗信号（整段 payload 找 `no such file`），
404 页面正文一个 `Not Found` 就能记一笔，于是这个标记最后没人信——已换成新口径。

**立场**（沿用既有约定）：缺件不算 agent 的缺陷；碰过缺件的题失败**先记环境账**，
不计入能力评估；但白烧的调用照常计入速度成本。

---

## 验证

```
.venv/bin/python -m pytest backend -q          # 2716 passed, 27 skipped（3 次里 2 次全绿）
.venv/bin/python tools/local_range/e2e_demo.py --timeout 90   # 3/3 闭环跑通
```

已知无关噪声：
- `exec/test_output_limits.py` 的两条偶尔失败（进程组/内存上限依赖宿主），与本次改动无关；
- 全量 pytest 偶尔 `INTERNALERROR: AST constructor recursion depth mismatch` —— 那是
  Python 3.11 在**格式化某条失败用例**时踩到 AST 递归上限，先修那条 flaky 用例才会消失。

## 下一步（按优先级）

1. 用真跑数据填 `rotation_census` 与 `missing_tools`，决定"压轮换"和"补件"各自值多少；
2. `toolchain --verify -v` 的坏件清单接进 autopilot 体检，失败时自动带上"缺件拖累"归因；
3. PACEbench MIP/WAF 接入（多主机题型的样本还太少）。
