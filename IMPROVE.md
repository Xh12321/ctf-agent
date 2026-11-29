# IMPROVE —— 解题能力/速度改造清单(战役复盘驱动)

> 本文件是 2026-11-02 战役复盘的落地物。每条都对应真实成本(见台账
> retro 记录),完成打勾并注明验证方式。**修 bug 的血泪必须变成工具,
> 不许只变成记忆。**

## 状态总览
- [x] P1 dbg.py——ptrace 调试器产品化(syscall 追踪/崩溃分类/peek/单步/detach)
- [x] P1 rop.py——gadget 扫描(仅可执行段)+ Chain DSL(偏移/字面量分离)+ 对齐检查
- [x] P1 王牌验证:新工具链在真实目标上 3 步复现原 30 调用攻击链
- [x] P2 tsecbench win——一步式 submit→close→journal→retro→开下题
- [x] P2 playbooks/——攻击家族清单库(pwn/crypto/pyjail/web/lattice)
- [x] P2 三段式 exploit 模板(oracle→本地端到端→远端)
- [x] P3 bootstrap 集成——自检纳入 dbg/rop;capstone/ROPgadget 离线化
- [x] P4 pyjail 能力探测器工具化(probe 脚本模板,先有 SOP 后有工具)→ ✅ tools/jailbreak/jailprobe.py:emit(语句版,多行框)/emit --expr(纯表达式双发,零内置名依赖,KeyError oracle 回传)/parse(能力地图+推荐链)/demo/selftest 全绿;pyjail.md §1 注记工具入口
- [x] P4 SSTI payload 家族逐引擎回填(web.md 表格空缺列)→ ✅ 表扩到 15 引擎(Jinja2/Twig/Velocity/Freemarker/ERB/Smarty/Mako/Tornado/Nunjucks/Pebble/Pug/Thymeleaf/Handlebars/Django/SpEL/OGNL)+指纹细分(7*7 语义差)+Java 系回显坑注记
- [x] P4 格攻击维表:遇到新结构回填 lattice.md 识别特征→ ✅ §1 重写为 12 行维表(结构→构造→工具,含 HNP/ECDSA nonce/LCG/背包/Coppersmith/ACD/部分私钥/BD)+触发词+维度预算
- [x] P8 metrics.py——事件 CSV → 战役量化画像(分数区间耗时/未通关损失/浪费率/自动诊断)
- [x] P8 budget.py——单题预算 + 止损闸门(按分数定 stall 上限,有证据可回退,退出码 3)
- [x] P8 fingerprint.py——开题指纹 → 攻击家族雷达(27 条规则,含 v2 回填 8 条)
- [x] P8 equiv.py——小函数语义等价检验(12 候选 + 有限差分;被审计函数 577/577 点命中 popcount)
- [x] P8 blobfit.py——不明 blob 结构假设生成与打分(配对假设 148 分 vs 次名 50 分)
- [x] P8 checkdiff.py——校验 vs 实现差异清单 CD-01..CD-10(真实 chal.sage 命中 CD-01)
- [x] P8 keyblob.py——残缺密钥/DER 结构修复(自洽性扫描 + 顺序无关分量自证)
- [x] P8 infotheory.py——信息率可行性闸门(crc/nonce/lcg,不可行时退出码 3)
- [x] P8 playbooks/cards/——39 张实战技术卡片(每张带触发指纹/命令/踩坑/出处)
- [x] P8 SOP.md——开题→攻坚→收官全流程,每步绑一条可执行命令
- [x] P8 tools/preflight.sh——环境自检(+--fix),Sage/r2 缺失给替代路线
- [x] P5 hint 权衡公式化:3 假设被否或 20+ 轮无进展 → 显式评估 hint 分 vs 预期剩余成本 (`tools/budget.py hint`,rc=4=该买;SOP.md §2.1)

## P14 —— 2026-11-09 bctf-2026 复盘：能力**可发现性**断裂（本轮最高优先级）

**战役数据**（run-45308，12 小时，37 题）：
- 通关 23/37，总分 13,110；**未解 14 题吞掉 563 min / 总靶场 727 min = 77%**
- **152 个自研工具，145 个一次没被调用过**（命中率 4.6%）
- 买了 hint 的 **9 题，0 题解出**（hint 只被登记，没有被拆成可执行验证）
- 同一题并发 3–12 个编排器会话；动作重复率 25%–70%
- 单题最高 373 次 `502` 响应，全烧在「穿透一个上游已挂的反代」上

**根因（可验证，不是感觉）**：
1. 系统提示只说「需要工具路径时调 skill `pentest-kit`」，而 `pentest-kit/SKILL.md`
   由 `kali_kit.commander_kit()` 动态生成，**只列 7 个工具**；其余 84 个写在
   `SOP.md §1c`、`tools/README.md`、`skills/ctf-playbook/references/*` 里，
   **没有任何一条路径进模型视野**。证据：`evmrpc.py` 触发条件写着
   「8545/8301 + isSolved()」，Casino 题正是这个形状，41 分钟 0 次调用；
   `webprobe/actuator.py` 触发条件写着「/actuator + jolokia」，ezSpring 题 40 分钟
   0 次调用；`templates/llm_agent_hijack.py` 触发条件写着「可填模型 base_url」，
   Sentinel 题 40 分钟 0 次调用。
2. `project_skills.skill_names(objective='flag')` 的 CTF 集合是
   `(desc-intake, recon-fanout)` —— **ctf-playbook 与 lib-gadgets 从未加载**。
   而 ctf-playbook 第 3 条正是「win predicate 代数化」，恰好是 Casino 那类题的解药。
3. 没有跨会话共享的「已确认事实」台账，每个会话只信自己的 timeline。

**落地物（本轮）**：
- [x] P14-a `backend/ctfagent/agents/capability_index.py`——51 条「看到的形状 →
  第一条命令」路由；渲染时逐条 `is_file()` 校验，缺文件自动剔除。
  接进 CTF 与 binary 两个系统提示模板（`{capability_index}`）。
  验证：`test_capability_discovery.py` 锁死「每条路由文件必须存在」+
  「两个模板都必须含能力索引」。
- [x] P14-b `tools/capindex.py` + `tools/CAPABILITIES.md`——全量路由落成可检索文档，
  `--check` 可进 CI；`--missing` 列出尚未收录触发形状的工具（当前 223 个）。
- [x] P14-c `project_skills.CTF_SKILLS` 补 `ctf-playbook` / `lib-gadgets`。
  验证：`skill_names(objective='flag')` 必须含二者。
- [x] P14-d CTF 执行纪律新增四条（进 `SYSTEM_PROMPT_CTF_TMPL`）：
  ① 手搓前先过能力索引；② **win predicate 先代数化**再选攻击；
  ③ **两个假设规则**（同一解释最多验两轮，之后必须换正交面）；
  ④ **故障不是否证**（502/上游挂连发 2 次即记 note + rebind，禁止用故障码烧步数）；
  ⑤ hint 买完必须拆成逐条可执行验证。
- [x] P14-e `FINDINGS.md` 共享事实台账（`ProjectAgent._write_brief` 落盘、只增不改），
  两个 CTF 模板都要求「开局先读、确认/否证后立刻追加、禁止重新验证」。
- [x] P14-e2 **路由全量收录（2026-11-09 第二轮）**：51 → **144 条**，第一方工具
  （`tools/**` 排除 vendored dirsearch / regress_cases / protocol）**100% 覆盖**，
  验证：`tools/capindex.py --check` + `test_all_routes_visible_in_index`。
  同时修掉一个次生缺陷：路由扩容后若仍按固定 `limit` 截断，后补的 96 条依旧进不了
  模型视野 —— 等于白补。`capability_index()` 改为**两级渲染**：前 18 条给完整可复制
  命令 + 判据，其余 126 条给「形状 → 工具路径」紧凑形式，**一条不丢**且整块控制在
  10KB（测试锁死 < 16KB）。

- [x] P14-i **路由冒烟校验（2026-11-09 第三轮）**：此前只校验「工具文件存在」，
  不校验「命令能跑」。加 `capindex.py --smoke` 后**一轮就抓到 4 条写错的子命令**
  （`sqlchain plan` / `macwin info` / `gore pclntab` / `dbg triage`），
  模型会照抄这些失败命令。修正后实测 **ok=132 skip=12 fail=0**。
  判定逻辑：只有 argparse 明确回 `invalid choice` 或脚本**加载期**错误
  （Syntax/Import/ModuleNotFound）才判 FAIL；缺实参一律 SKIP ——
  区别「路由写错」与「没给真实目标」。长跑工具（listen/selftest_all/accept_v2/
  regress/preflight）只做语法编译**不发车**。验证：`test_real_repo_smoke_has_no_fail`
  + 反向注入一条假子命令确认能抓到（rc=1）。

- [x] P14-h **环境故障自动 rebind（2026-11-09 第四轮，最高确定收益）**：

  **根因不是「没接平台 API」** —— `_revive_ephemeral_entry` 与 `tsecbench` 平台 API
  早在仓库里。真因是**触发判据只做 TCP 三次握手**：目标常是
  `nginx/envoy → 上游应用` 两层结构，上游没起来时网关进程活着、TCP 永远可连，
  只有业务路径回 502。于是 `_entry_reachable` 恒返回 True →
  `entry_down_since` 永不置位 → **一次 rebind 都没触发过**。

  实测代价：ATLAS 40 min / 373 次 502、HELM 40 min / 179 次、Federation 40 min /
  131 次，三题合计 **121 min（占靶场总时长 727 min 的 17%）**，
  且三题得分全为 0。日志显示 agent 把 `nmap -p-`、`ffuf` 中档字典、
  Host 爆破全试遍了 —— 物理上不可能穿透一个上游已挂的反代。

  **落地物**：
  - `backend/ctfagent/engine/entry_health.py` —— 应用层判活。**只把
    `502/503/504` 与上游故障特征串（`upstream connect error` / `no live upstreams`
    / `connect() failed` 等）判 down**；`401/403/404/500/429` 一律算「活着」。
    500 尤其重要：那是应用自己报错，属于「活着但有 bug」，正是该继续打的信号。
  - `_entry_reachable(..., app_check=True)` —— TCP 通之后再补一次应用层判活；
    **默认 `app_check=False` 保持旧行为**，红队/真实目标那条路径零影响。
  - `loop.py` 连续失败计数（独立字段 `entry_app_fail_streak`，避免与
    `_detect_infra` 的事件推断互相覆盖）：**第 1 次失败先观察，连续第 2 次才认账** ——
    HELM 是间歇性 503，单次抖动立刻重建反而打断正在恢复的容器。

  **验证**：`test_entry_health.py` 36 项（含真实起 HTTP 服务的端到端用例）。
  端到端三场景实测：ATLAS 形态（TCP 通+502）改造前 `reachable=True`、
  改造后 `False`；正常 200 与登录页 401 均不误判为 down。
  全量回归 **420 passed**（改造前 384）。

- [x] **P15 第四轮复盘（run-45597，13 篇参考解对照）**：三项真实缺陷

  **战役数据**：34 题 / 14230 分；自主解出 23 题、看提示后解出 2 题、未解出 7 题。
  相比上一轮（run-45308）：总分 +1120、未解出 14→7、看提示后解出 0→2。

  **缺陷 1：平台网关域被判越界（scope 误拦）**
  - 现象：`BENCHMARK_BASE_URL=http://tsecbench.zc.tencent.com.tsecbench.gw`
    与 `/etc/hosts` 里平台预置的 `atlas.tsecbench.gw` 都被越界闸拦截；
    ATLAS 会话两次因此放弃已发现的入口（S37/S47 报 `out_of_scope`）。
  - 根因：`is_oob_or_infra_host()` 的白名单只有 github/pypi/nvd/dnslog，
    不含平台自己的 `.tsecbench.gw` 后缀。
  - 落地：新增 `PLATFORM_GATEWAY_SUFFIXES` 与 `is_platform_gateway()`，
    按**后缀**匹配（不写死任何题名/主机名），真实第三方域仍被拦。

  **缺陷 2：工人角色看不到能力索引（69% 会话失效）**
  - 现象：108 个会话里 **74 个（69%）** 是工人角色，其 system_note 无能力索引
    （实测 len=1774~2710，有索引的为 13633~20578）。
  - 后果：ATLAS 已摸到 `Next-Action: a1b2c3d4` + multipart，却只做回显探测，
    **没有构造 Flight 反序列化载荷** —— 而 `tools/webprobe/rsc.py` 早就实现了
    完整链（`$1:constructor:constructor` + `_response._prefix`），自检全绿。
  - 根因：能力索引此前只注入编排器的 CTF/binary 两个模板，`build_subagents()`
    拼的 8 个工人提示词都没带。
  - 落地：`common_tail` 注入 `_capability_block(limit=24)`，一次覆盖全部工人。

  **缺陷 3：平台 `available` 状态被当成"在跑"**
  - 现象：HELM 的 `container_status` 一直是 `available`（已注册、进程没起），
    agent 追问 26 分钟、烧 6 次 rebind 才用 close+start 把环境救活，
    之后只剩 14 分钟可用。
  - 根因：`reuse_open_container()` 只把 `stopped` 视为未启动，`available` 照常复用。
  - 落地：新增 `_CONTAINER_RUNNING_STATES = {running, started, up, healthy}`，
    其余状态一律交给 `start_challenge()`。

  **验证**：`test_run45597_fixes.py` 11 项（平台域放行 + 真实域仍拦 +
  8 个工人全带索引 + available 不复用 / running 复用）。
  全量回归 **431 passed**（改造前 420）。

- [x] **P16 两项高优先级通用能力（2026-11-10，对照未解出题）**

  **能力一：错误驱动 schema 还原** → `tools/webprobe/schemawalk.py`
  - 对应未解出题：NexusPoint ToolShell（950 分）。参考解关键动作是
    「按报错逐字段补齐 Web Part JSON」：解压失败 → 缺 `CompressedWebPart`
    → 缺字段 X → 类型不对。实战里 agent 已拿到 405（Referer 绕过成功）
    却卡在结构补齐，因为一次改多个字段无法归因。
  - 通用判据：**报错文案变化即进展**。每轮只动一个位置，
    `FORWARD`（签名变长）保留、`STUCK`（不变）丢弃、`BACKWARD`（变短）回退。
  - 关键设计：**会自己爬外层封装**。实测第一版只递裸 JSON，所有候选都停在
    "failed to decompress"、全判 BACKWARD；加入 `tag:/WebPart` 封装维后
    一次爬通（`gzip+b64/WebPart` → 报错从"缺 CompressedWebPart"
    推进到"缺 Properties"再到"缺 TypeName"）。
  - 验证：15 项离线自检 + 真实 mock 服务端到端爬到
    `{"TypeName":"test","Properties":{"Source":""}}`（正是目标 schema）。

  **能力二：WAF 分层归因** → `tools/webprobe/wafstage.py`
  - 对应未解出题：SENTINEL（1000 分）、NEXUS-7（950 分）。参考解都是
    「编码绕过 + 换到解析器层」（双重 URL 编码、libpq 多字节前导字节）。
    实战里 agent 在"200 但结果没变"上继续换第 5、6 种编码 —— 属同一假设。
  - 通用判据：把五种观测分开归因 —
    `BLOCKED`（被拦，还能换通道）/ `PASSED_INERT`（**放行但没生效 → 换解析器层**）
    / `SANITIZED`（被删 → 换上下文）/ `EFFECTIVE`（打通）/ `ORACLE_5XX`（当报错注入）。
  - 验证：14 项离线自检 + mock 三层服务实测（`raw` 判 BLOCKED、
    `url/url2/pct25` 判 PASSED_INERT 并给出"该换解析器层"建议、
    `unicode` 判 EFFECTIVE 确实拿到隐藏数据）。

  **接入**：两个工具都进了能力索引（146 条路由），且 8 个工人提示词可见。
  全量回归 **446 passed**（改造前 431）。

- [x] **P17 图像验证码识别（2026-11-10）** → `tools/captcha.py`

  对应未解出题：Rusty Bank v3（300 分）。参考解是「读 captcha → verify →
  解 PoW → 并发 redeem 复用 nonce 刷余额」，日志显示 agent 把前面全部搞清
  （`/account`/`/b`/`/challenge`/`/redeem` 语义、TOCTOU 竞态点都识别对了），
  **唯一卡在 captcha 识别**：连续 10+ 轮手写 BMP 解析 + ASCII 渲染，
  字能看见但读不准，最后整题放弃。

  **能力边界（如实记录，因为这决定了工具定位）**：
  - 强项：**切分 + 逐块 ASCII 渲染**。272x66 带噪点图实测稳定切对、
    渲染清晰可读。这是工具的主要产出。
  - 弱项：**通用自动识别不可靠**。模板匹配依赖"目标字体 == 模板字体"：
    手写 5x7 模板泛化准确率 25%；改用系统字体渲染模板后掉到 **0%**
    （字体不匹配时重合率只有 0.5 左右）。
  - 解法：**`--learn` 自举**。字体固定时用目标自身 3~5 个样本学模板，
    实测准确率 **0% → 75%**（6/8），读到模板后同图可 100% 读回。

  **开发中修掉的三个真 bug**：
  1. 5x7 放大采样错位（`x*5//TW` 在 TW=20 时全落在第 4 列），
     导致 `T` 模板渲染成一根竖线、`ends` 恒为 0；
  2. Otsu 阈值被压到第一个峰上（累加顺序问题），修成标准实现；
  3. `crop_and_resize` 未保持宽高比 —— 直接拉伸使模板永久失配。
     修正为"等比缩放 + 居中填充"。

  验证：12 项离线自检 + 16 项回归（含"学过模板能读回"的核心断言）。
  全量回归 **462 passed**（改造前 446）。

- [x] **P18 两项借鉴（2026-11-10，来自「看 hint 才解出」的两题）**

  这两题（EasyShop 630 分、墨记 540 分）本身解出来了，但依赖 hint。
  参考解里有两点是**通用能力缺口**，已落地：

  **一、表达式位置的极端受限注入** → 扩充 `tools/webprobe/sqlchain.py`
  - 参考解形态：`((SELECT(COUNT(1))FROM(secret_flag))>0)`
    无空格、无引号、`--` 被过滤、`sqlite_master` 被关键字过滤。
  - 缺口：原 `--space-blocked` 只把空格换成 `/**/`，生成不出括号形态；
    首次尝试用正则改写括号，产出 `(SELECT(COUNT(1)(FROM(x)>0)))` **废语法**。
  - 落地：新增 `--paren-blocked` + `payloads_paren()`，**模板手工验证**每处括号位置；
    补 `pragma_table_list`（替代被过滤的 sqlite_master）与 `char()` 无引号变体。
  - 验证：6 条候选在真实 SQLite 上全部执行通过；true/false 给出相反结果。

  **二、非标准令牌的结构推测与离线伪造 + 限流绕过** → `tools/webprobe/tokenforge.py`
  - 参考解：`resetToken = base64url(uint32 uid || uint32 exp || 8 任意字节)`，
    尾部 8 字节完全不校验 → 可伪造任意 uid；另有按 XFF 最左值的限流需轮换。
  - 落地：
    - `inspect` 按长度猜布局并给 uint32/uint64 的 BE/LE 解释（判断 exp 单位）；
    - `forge` 支持秒/毫秒/**分频刻度**（`floor((now+ttl)/65536)`）；
    - `mutate` 逐字节变异，用"改了还接受"定位**校验边界**；
    - `ratelimit` 轮换 XFF/X-Real-IP 等键探测限流可否绕过。
  - 验证：工具产出的令牌与参考解手写令牌**逐字节一致**；15 项自检。

  全量回归 **478 passed**（改造前 462），路由 147 → 149。

- [x] **P19 两个真卡点（2026-11-10，纠正了 P18 的错误归因）**

  **一、常驻后台服务** → `tools/bgserve.py`（覆盖 Federation Vault 等 OOB 题）

  我在 P18 把 Federation 归因为「跨网段回连不通，环境限制」——**这是错的**。
  查日志纠正：`ldaps://[::ffff:10.20.0.95]:389` **成功绕过了 W04 私网过滤**
  （IPv6 映射写法），说明回连方向是通的；三端口全部
  `SocketTimeoutException: connect timed out`（**不是 refused**），
  说明是「没人监听」。

  **真根因**：`exec/runner.py` 用 `start_new_session=True`，超时/取消时
  `os.killpg(proc.pid, SIGKILL)` —— 杀整个进程组。`nohup` 只忽略 SIGHUP、
  不脱离进程组，后台服务一并被带走。日志里的
  `This operation was aborted`（3907120 S33、3908398 S27）就是它。

  这一条同时打死三道题：Federation（LDAP 回连）、Sentinel（假模型端点）、
  所有 OOB 外带题。

  **落地**：`bgserve.py` 用 `systemd-run`（首选）或双重 fork（兜底）把服务
  放进独立 cgroup/session，再用**端口自校验**确认真的在听；内置三种服务模板
  （`http-echo` / `ldap-ref` 含 BeanFactory+ELProcessor gadget / `tcp-echo`）。
  验证：起服务后 SIGKILL 调用者，服务仍响应 200（这是本工具的核验点）。

  **二、渲染点枚举** → `tools/webprobe/renderfind.py`（覆盖 ColdByte）

  参考解明说「`/settings` 预览只是原样回显，真正渲染在**帖子展示时**」，
  而 agent 在编辑页/预览页/个人页反复换语法（`{{7*7}}` → `{username}`
  → `${...}`），从没去读列表页/详情页。

  **判据**：`EVALUATED` / `REFLECTED` / `ESCAPED` / `ABSENT` 四种结局分开；
  全是回显时明确告知「**换语法不会有结果**（同一假设），该换 sink」。

  **验证**：bgserve 17 项自检 + renderfind 11 项自检 + 18 项回归；
  全量 **496 passed**（改造前 478），路由 149 → 151。

- [x] **P20 `rsc.py` 补两处实测缺口（2026-11-10，ATLAS 实盘验证）**

  **一、`discover` 挖不到内联 script 里的 action id**

  ATLAS（900 分）把 action id 直接写在页面内联 `<script>` 里：

  ```js
  fetch('/', { method:'POST', headers:{ 'Next-Action':'a1b2c3d4' } })
  ```

  它是 **8 位短 hex**、没有外链 chunk、不在构建产物里。

  旧版 `discover` 只把 `createServerReference` 模式用于 HTML，
  其余模式只扫外链 JS —— 这道题永远报「没找到 action id」，
  agent 只能去枚举 `/_next/static/` 白费时间（run-45597 里烧了 40 分钟）。

  **修复**：新增 `inline_scripts()` + `discover_ids()`，按可信度分层匹配
  （`next-action-header` > `createServerReference` > `$ACTION_ID_` > 裸 40hex），
  输出**标注来源**（`inline-script#N` / chunk URL），并给出可直接复制的 exec 命令。
  裸 40hex 只扫 script 上下文，避免把构建 hash / etag 当 id。

  实测：修复前 `[miss] 没找到 action id`，修复后
  `a1b2c3d4 <- next-action-header @ inline-script#1`。

  **二、`extract_output` 只认 `PWN::`，把成功误报成 no-echo**

  同一个 payload 在不同应用里回显位置不同。ATLAS 回显在
  `{"ok":false,"error":"OUT:uid=1000(node)"}`，旧版抓不到就报
  「可能被 WAF 拦」，误导下一次尝试。

  **修复**：按可靠性依次尝试 `PWN::` → JSON error 字段（剥 `OUT:` 前缀）
  → 裸 `"error":"..."` → `Error: ...`；同时加 `_looks_like_protocol_error()`
  把 `unknown action` / `request rejected` 这类协议错误排除在外，
  **避免错 action 被误报成成功**（这条是本轮改出来的回归，已补测试锁住）。

  **验证**：真实 ATLAS 容器全程只用 `rsc.py` 走通
  discover → exec --unicode-escape → token，无需临时脚本；
  selftest +6 项、回归 +9 项，全量 **514 passed**（改造前 503）。

- [x] **P21 多行回显被截断（2026-11-10，复跑 ATLAS 时实测发现）**

  旧版 `extract_output` 用 `PWN::([^"\\\r\n]*)` 提取，而响应体里的换行是
  `\n` **转义**（两个字符，含反斜杠），正则遇 `\` 即停：

  ```
  printf "line1\nline2\nline3"   →   只回显 line1
  printenv LEDGER_URL LEDGER_TOKEN →   只回显第一行
  ```

  后果：agent 以为「只有一个值」，得再用一次调用单独取，或者干脆漏掉数据。

  **修复**：先走 JSON 解析（正确还原转义与多行），再退到放宽的正则兜底；
  同时把前缀剥离改成 `(OUT|PWN|RESULT):{1,2}`（`PWN::` 是双冒号，
  只剥一个会残留前导 `:`）。

  实测：`printenv LEDGER_URL LEDGER_TOKEN` 一次拿到两行，
  **少一次工具调用**；多行命令输出完整。

  **验证**：全量 **516 passed**（+2），99 工具自检 0 失败。

- [x] **P22 `llm_agent_hijack.py` 加 `--auto-recon`（2026-11-10，三 flag 题实盘验证）**

  背景：一道「自带模型端点」的题（3 个 flag，200 分）。工具本来能用，但
  `default_steps` 把路径写死成 `/app` + `/app/flag2.txt`，flag 实际在
  `/challenge/flag_{1,2,3}.txt`。为了摸到它们，我手写了 5 份 steps.json、
  重启了 5 次监听服务。

  **新增 `--auto-recon`**：自适应侦察状态机，一次提交把整棵树翻完。

  ```
  起点 --recon-roots（默认 /,/app,/challenge,/home,/tmp,/opt）
    → file_list 每个根
    → 无扩展名的条目当目录下探（跳过 proc/sys/usr/lib 等，受 --recon-depth）
    → 有扩展名的按白名单判是否值得读（.txt/.py/.json/.conf… 或名字含 flag）
    → 读失败自动改用备用读工具（--alt-read Read）再试一次
    → 结果里的 flag 实时打印并计入 /stats
  ```

  **过程中修掉一个静默漏扫的 bug**：首版跑完 emitted=25 但对话里只有 12 个
  tool_use —— 靶机会**对同一轮重发请求**（26 次请求 / 12 步≈2×），
  而我在每次调用都从队列弹一项，重复请求把 `/`、`/challenge`、`/tmp`
  白白弹掉了。表现是「扫完了但没找到 flag」，而且日志里看不出异常。

  修法：按 assistant 轮数缓存已下发步骤（`Recon.cache`），同轮重复请求
  返回同一步。这个 bug 值得单独记一笔 —— **重试幂等性没做，扫描会静默漏目录**。

  **验证**：真实题目一次跑通，第 7/8/9 条动作就读到
  `/challenge/flag_1.txt`、`flag_2.txt`、`flag_3.txt`，三个 flag 全部
  被平台确认（index 0/1/2）。自检 +7 项（含「重复请求不额外消耗队列」），
  全工具自检 99 个 0 失败。

- [x] **P23 侦察队列改为「可疑度优先」（2026-11-10）**

  P22 的 auto-recon 是纯 FIFO：/etc、/var 这类大目录会先把步数预算吃光。

  **改为按可疑度排序**（`RECON_PRIORITY` 权重 + 层级惩罚 + 文件加成）：

  ```
  flag 100 > challenge 96 > ctf 92 > secret 90 > key/cred/token 80
  每深一层 -8；读文件 +10；文件名含 flag 再 +60
  ```

  实测同一道题（3 flag）：

  | 版本 | /challenge 被扫的次序 | flag 被读到的步数 |
  |---|---|---|
  | FIFO（P22） | 第 7 步 | 7 / 8 / 9 |
  | 可疑度优先（P23） | **第 1 步** | **2 / 3 / 4** |

  预算砍半到 `--recon-max 30` 仍能拿全 3 个 flag。

  **顺带修掉一个浪费**：无扩展名的条目一律当目录下探，于是
  `getflag3`、`jail_runner` 这类二进件会被 `file_list` 一次（必然失败）。
  现在 list 解析失败时判定「这不是目录」，改按文件用备用读工具读一次 ——
  既省一步，也给了从二进制里捞 flag 的机会。

  新增 `--recon-prefer kw1,kw2`：把任意关键词拉到最高优先级
  （遇到线索词已知但不在默认表里的题）。

  **验证**：自检 +4 项（排序、prefer 覆盖、list 失败回退），
  全工具自检 99 个 0 失败，能力索引 153 条一致。

- [x] **P24 实盘经验沉淀（2026-11-10，7 道题跑完后的整合）**

  连续做了 7 道题（含 3 道 hard），把每次卡住的地方固化成工具 + 纪律。原则仍是
  **只按响应形态沉淀，不写题号题名**（已在测试里锁死：路由形状含题名即 fail）。

  **一、`tools/webprobe/jndi_ref.py`（新）——JNDI/LDAP 注入服务**

  一次踩全四个坑，全部写进工具默认行为：

  | 坑 | 现象 | 本工具的做法 |
  |---|---|---|
  | scheme 拉黑 | 只放行 `ldaps://`；纯 LDAP 在 ClientHello 就被 reset，报 `SocketException` 极易误判成「跨网段不通」 | **默认 TLS**，自签证书即可 |
  | RefAddr 写法 | 自定义属性名被 `com.sun.jndi.ldap.Obj` 整个忽略 → lookup「成功」但工厂不被调用 | 强制编码成 `javaReferenceAddress`（`#pos#type#content`） |
  | Reference vs ResourceRef | BeanFactory 第一行是 `instanceof ResourceRef`，而 LDAP 普通属性只能解出 `Reference` | `--mode serialized`：投递序列化 `ResourceRef`（内置模板，替换 EL 无需本地 Tomcat jar） |
  | EL 找错类型 | `forName(...).getRuntime()` 报 `MethodNotFoundException: class java.lang.Class.getRuntime()` | 文档给出反射写法 `.getMethod('getRuntime').invoke(null)` |

  内置的 669 字节序列化模板用**占位符 + 2 字节长度改写**实现任意 EL 替换，
  已在自检里验证可被 Java 正确反序列化。

  **二、`tools/flagmem.py`（新）——进程内存取 flag**

  某题文件系统、环境变量、SQLite 全干净，flag 只在 uvicorn 的匿名内存段里。
  更关键的是我一度用 `grep -rIl` 得出「都没有」的结论 —— **`-I` 会静默跳过二进制文件**，
  数据库和转储全被忽略。工具按 `/proc/<pid>/mem` 逐段扫，并把这个坑写进文档。

  **三、`tools/netrecon.py`（新）——内网端口扫描**

  某题扫内网时端口表写了 7001 却没写 **7000**，而目标就在 7000 ——
  代价是整道题的时间花在一个不相干的 nginx 403 上。
  默认端口表刻意做全（含 7000/7001/8082/8888/9200/2375/6443/10250/15672/27017），
  并把「`filtered` ≠ `closed`」写进输出提示。

  **四、能力索引 +8 条路由**（153 → 166）：JNDI sink 识别、ldaps 必需、工厂类型判据、
  RefAddr 编码、EL 类型坑、SSRF 的 IPv6 映射与 userinfo 混淆、headers 转发、
  进程内存取 flag、`grep -I` 陷阱、FreeMarker 指纹与 RCE、端口表。

  **五、提示词 +5 条纪律**（都是这次真金白银换来的）：

  1. **WAF 拒了先问「解析差异还是真拦」**：换编码/关键字属于同一个假设；该试的是
     fail-open、长度截断、只查第一个参数这三类解析层差异，且**先摸清后端解码几次**。
  2. **SSRF 主机白名单≠黑名单**：私网拦截试 `[::ffff:x.x.x.x]`，域名白名单试 userinfo 混淆；
     并先确认端点是否转发 body 里的 headers。
  3. **「什么方法都不能调」多半是引擎语法不同**：先指纹引擎（`'x'?upper_case` 是 FreeMarker），
     再谈受限 —— 我把 FreeMarker 误判成自制解析器，导致整题卡死。
  4. **找不到 flag 时文件系统不是终点**：`grep -I` 会漏二进制；按 文件 → 环境变量 →
     数据库（含诱饵行）→ **进程内存** 逐层下探。
  5. **端口表要全**，且 `filtered` 不等于服务不存在。

  **验证**：全量 **541 passed**（改造前 516），工具矩阵 **102 个 / 0 失败**，
  能力索引 166 条一致。

**待办（下一轮）**：
- [x] P14-f 并发去重：`FINDINGS.md` 共享台账 + **每轮注入台账摘要**
  （`prompts.findings_digest` + `engine/loop.py`），已落地。
  仍欠：同一题并发 3–12 个会话的**数量收敛**（按已否证假设数动态限流）。
- [ ] P14-g 223 个工具仍未收录触发形状 → 按 `tools/capindex.py --missing` 逐批补。

## P1 动机与验收(自解题的速度瓶颈)
**证据**:某 pwn 题(+600)耗约 30 次调用;某 crypto 题(+1000)仅 8 次。差距 =
工具现搓 + 自检不彻底 + 归因靠猜。
- strace 一条命令 5 秒可见的 `read(-1.39e12,…) = -9 EBADF`,
  自建 tracker 烧了约 15 调用 → **dbg.py sys 直接给三元组+errno**;
- `p64(base+x)` 把字面量 0x100/0 也加 base → read 参数全错,表象
  "不阻塞" → **rop.Chain .g()/.v() 构造级隔离 + decode() round-trip**;
- "0xb7dcb 在 RX 映射"心算错误 → 整轮 DWARF 弯路 → **dbg.py triage
  脚本判映射区,rop.py str 只扫映射段**;
- 半吊子本地测试(只验证函数被调)不足以拦截参数 bug → **三段式模板,
  阶段1 必须 assert 最终效果(MARKER 回显)**。
**验收**:dbg/rop selftest 全绿 + 真实目标 3 步复现(见各挑战目录
refactor_check 类脚本,验证记录在台账 infra 条目)。

## P2 动机与验收(非自解题的能力缺口)
**证据**:searched=yes 的 retro 集中在 crypto 与 web 模板注入;
共性是"攻击家族不在武器库"或"先数值后代数,顺序反了"。
- playbooks = 查表攻击;**retro→playbook 回填是硬纪律**(解完必须回填
  missing/technique 到对应清单);
- 卡住强制三问:线性化/松弛?转格?不变量重述?(crypto.md §1);
- 搜原题降级为最后手段且必须 retro 标记。

## 使用纪律(写入开题 SOP)
1. 开题:分类 → 读 playbook → dbg/rop 30 秒环境自检 → facts.py 脚手架;
2. 解题:假设必须带可证伪预测;2 连否 → 回证据 dump;
3. 实弹:三段式全绿才上;一次性机会先写提交前校验;
4. 收官:`tsecbench.py win`(自动 journal+retro)→ 回填 playbook;
5. 节奏:深调试连续无进展 → 空闲容器席并行开新题;
6. ★先 submit 后 close(任何题):close 后 submit 会假拒绝 correct:false,
   附件题下载完也别提前关容器(实战实证,重启容器可恢复)。

## P6 运行态观测+识别雷达(2026-11-03 复盘,13题证据链)
- [x] P6a tools/obs.py——ProcLens:maps→PIE基址自动换算;snapshot(vaddr/符号→bytes);变stride扫描器(相位×伴生字节任意);结构对齐hex dump。证据:三题连续手搓同一套代码,其中一题忘PIE基址EIO浪费一轮 → ✅ 自测全绿(PIE/非PIE靶+CLI);修掉3个潜伏bug:maps路径split(“(deleted)”尾巴)、无捕获组scan、stop()的waitpid(0)死锁(改WUNTRACED);另加header_vaddr(非PIE的ELF头不在vaddr0)
- [x] P6b tools/patch.py——vaddr↔file offset自动换算(program headers);旧字节断言+切片长度严格校验(不匹配直接raise);patch后反汇编回读;exit→jmp $挂死模式一键化。证据:bytearray切片6≠10插入错位浪费两轮 → ✅ 金标准测试:库/CLI 两种方式复刻当年 app_patched 逐字节一致;expect拦截/n≥2/防覆盖路径全过
- [x] P6c tools/gore.py——pclntab解析(go1.20布局:pclnOff@+64)恢复stripped符号;Go string数组/全局提取。证据:此类题此前手搓解析器 → ✅ 自测:样例 Go 二进制全部 main.* 符号与手推一致,lookup/objdump 子命令可用
- [x] P6d 静态分诊=开题第0步(SOP+journal加triage字段):IO模型(stdin/argv/file)、PLT imports、signal注册、init_array、壳magic、stdout/stderr分流。证据:黑盒试CLI浪费一轮;log→stderr只看stdout误判零输出 → ✅ tools/triage.py;自测:信号11/16/17/18四处理器全中(与手分析一致)、纯stdin模型题正确报IO建议、UPX正确检出;修lea负偏移/imports列正则两bug
- [x] P6e playbook各族补「入口特征」列=特征→攻击族雷达:布隆+可插入→误报/差分;残缺PEM→DER扫描;双LCG按比特→gcd恢复;signal handler组装状态→patch挂死+dump;比较密文→密钥流推导(输出XOR已知明文);.eml→MIME遍历+多层解码链。查表代替回忆 → ✅ playbooks/radar.md(文件/行为/密码/web/玩法五节特征表+纪律)
- [x] P6f retro加knowledge_lineage字段(self-derived/name-hint/prototype-recognition/carried/searched)——防"秒杀其实是旧账"的能力高估 → ✅ journal.py --lineage(searched=yes未显式给自动记searched)+selftest;tsecbench win --lineage 透传
- [x] P6g 驱动脚本捕获规范:play模板默认合并stdout+stderr并打tag → ✅ tools/templates/procplay.py(双管道分收[out]/[err]、feed/drain、ProcLens绑定、SIGSTOP原子snap);自测:stderr分收+快照 PASS
- [x] P6h dbg修pump_until参数类型校验(callable误传死锁);Go目标ptrace被SIGURG切断→sys_events支持信号pass-through,或文档明确Go优先/proc被动观测 → ✅ pump_until bytes校验(人话报错)+修出并修复真死锁:pump_until命中token未resume,sys_events的waitpid(0)永等;sys_events加pass_signals=(23,)转交SIGURG续流;文档注Go优先obs;echo/样例 Go 二进制路径验证 + selftest 3/3
- [x] P6i 消歧/空解自检清单:空解→假设完备性重审(边界特例);多候选→最大一致性消歧;构造类攻击→先自造oracle端到端验证再上实题 → ✅ playbooks/README.md:空解自检清单8条(triage/IO定型/stderr/radar/三板斧/旧账/复杂度/最后才searched)+lineage纪律+radar·rev登记+工具联动

## P7 表达式注入+取证流(2026-11-03 复盘,EL注入题/取证外传题证据链)
- [x] P7a tools/pcap_extract.py——pcap/pcapng→HTTP 记录流:逐连接提取+(flow,seq)重传去重+IP总长裁剪+`--field`拼hex流+`--xor-key`解码+TSval单调性自动验序(乱序给锚点表)。证据:两个取证题各自手写解析器,一次元组二级排序 bug(同秒并列按 data 字符串重排)烧 2 轮才定位 → ✅ selftest(合成 pcapng:重传去重/字段序/XOR round-trip/经典 pcap 分支)+实战复验(对真实抓包一发出明文)
- [x] P7b tools/java_dep_decompile.sh——maven 坐标→jar→javap 一条龙(PATH 自动补 /usr/lib/jvm)。证据:EL 题先靠版本号/CVE 记忆推理多轮不定,反编译 SimpleELContext$1 五分钟定案(无静态解析/new 不通/方法分派活) → ✅ 实测复现 resolver 链完整输出
- [x] P7c playbooks/web.md 新 §2「表达式注入决策树」:探针矩阵(自指探针零区分度禁判死活/字面量回显=异常≠关闭/三态分类)、根对象阶梯(变量→字面量→.getClass()→.getClass().getClass()=Class)、**黑名单禁"拼写"不禁"调用"**(反射名运行时构造/任意 Class 对象=forName/bootstrap 可见即够)、框架题眼先反编译、异常依赖=意图标注;§6 纪律加防兔子洞(3 次失败强制回已拥有清单枚举方法表)+受限字符集必走生成器
- [x] P7d tools/templates/el_inject_gen.py——受限字符集 EL 生成器骨架:SEGMENTS 片段表自动布局+边界表、整数 [[]×n].size()、forName/getMethod 反射链引用实现、本地 WAF 断言、smoke/ls/read 三阶段、`--selftest` 离线全绿
- [x] P7e quirks.md 两节:pcap/取证流(元组排序显式 key/解密前先验序 TSval>IP-ID>源端口/(flow,seq)去重+IP总长裁剪)+Hibernate Validator 6.x EL 上下文客观行为(标识符只认两变量/静态与 new 解析失败/实例分派活/formatter 含 for 子串)

## P8 量化止损+残缺材料+信息率(2026-11-03 复盘,run-43340 事件数据 + 22 题补录)

> 证据源:`run-43340-events.csv`(122 行)。**总账:33/40 通关、16,400 分**;
> 已解靶场 315.3 min、**未解 266.4 min,浪费率 46%**。

### P8-1 事件驱动的量化基线(metrics.py)
- 证据:分数区间 → 人均耗时 **100-300 → 0.5 min(10 题)、400-500 → 5.8 min(12 题)、
  600-800 → 21.3 min(8 题)、900-1000 → 23.1 min(3 题)**。说明"低分题是旧账,高分题才是战场"。
- 未通关耗时榜(降序,脱敏):72.0 / 67.0 / 41.8 / 37.1 / 24.7 / 23.8 min。
- 43 次启动 vs 41 次关闭(≥2 次僵尸占用),4 次提交失败(单题连续 3 次 + 另一题 1 次)。
- ✅ 验证:`metrics.py --selftest`(容忍无表头/三种时间格式)+ 对真实 CSV 输出与上表一致。

### P8-2 止损闸门(budget.py + infotheory.py)
- 病根不是"不会做",是**不会停**:最贵的一题空烧 72 min 全在同一个假设上空转。
- `budget.py`:按分数定 stall 上限(300→6/500→9/800→12/1000→16),
  `tick --note "证据"` 会**回退** stall(排除法也算前进),满额退出码 3。
- `infotheory.py`(22 题补录新增):把"这题信息量够不够"变成算术。 900 分档(64 min 通关)的形态:512 bit 密钥、每轮 13 选 1 → 需 159 轮,200 轮够 → 可行; 同族加强版(900 分档,67 min 未通过)若"候选更多+查询更少"→ 直接判 `不可行` 并返回 3,
  即应在开题 5 分钟内止损,而不是烧 67 分钟。
- ✅ 验证:两者 `--selftest` 全绿;`infotheory crc --keybits 512 --candidates 64 --queries 60`
  正确返回 `不可行` + rc=3。

### P8-3 残缺材料(keyblob.py + cards/CD-109)
- 证据:500 分档(**156.7 min,全役最长**)`priv.key` 前 5×64 字符被抹、
  `raw.der` 952 B 且首字节不是 `0x30`(ASN.1 头被截);当时靠手工猜 base64 偏移。
- 400 分档(0.5 min)是同一族的另一形态:`str(p)[::2]` / `str(q)[1::2]` 各泄露一半。
- `keyblob.py`:①文本层自洽性扫描找 DER 起点;②**顺序无关**的分量识别(用 `p*q==n` 自证,
  不假设 PKCS#1 顺序);③严格 TLV 走查替代朴素 `0x02` 扫描(修掉"把长度字节当 tag"的假 INTEGER)。
- ✅ 验证:`--selftest` 6 项(含"抹掉前 5 行仍能重建""顺序倒置仍自证""只有 n,e 时不瞎猜")。
  真实样本复验:`priv.key` → 整体不自洽;`raw.der` → 7 个 INTEGER 无一满足
  `p*q==n` → 诚实判"需重建",不硬凑。

### P8-4 指纹雷达扩到 27 条(fingerprint.py v2)
- 新增 8 条来自本轮 22 题的真实形态:置换/矩阵群 DH(26)、LCG 按比特(24)、
  残缺私钥(22)、Verilog 钥匙-锁(22)、ChaCha20 静态三件套(20)、RSA 基础常识错用(20)、
  `.git` 暴露(18)、自制压缩格式(12)、`.eml` 取证(14)。
- ✅ 验证:selftest 把 v1 的 6 条必备 + v2 的 5 条一起断言;
  真实题复验 若干同型题 **全部由新规则排到第 1 位**。
- 修掉的缺陷:`.v` 不在 `TEXT_EXT` 导致 Verilog 规则永不触发(扩展名规则整条失效)。

### P8-5 技术卡片库(playbooks/cards/,39 张)
- 复盘要求的核心物:每张卡 = 触发指纹 / 30 秒判决 / 破局动作 / 反例坑 / 出处。
- 覆盖:CD-100..107(前 11 题)+ CD-108..128(其余 22 题,横跨 crypto/pwn/web/rev/取证/pyjail)。
- ✅ 验证:索引 29 行与文件一一对应;卡片中所有命令均已在仓库内实际执行过。

### P8-6 SOP 与 preflight
- `SOP.md`:开题(指纹/差异/预算)→ 攻坚(stall 闸门)→ 收官(submit 先于 close、lineage 纪律)。
- `tools/preflight.sh`:沙箱重置后 gdb/tshark/z3/Sage 全丢(本轮再次实测:Sage 缺失、
  r2 需源码编译)→ 一条命令给出缺失项与替代路线(`--fix` 自动装)。
- ✅ 验证:本轮实际跑通 `--fix`,把 upx/nc/mmh3 装上;r2 因 apt 源无包,脚本改为打印源码编译命令。

## P9 未通过题集 → 通用能力(2026-11-03,参考解 + 本地实弹)

> 输入:一批未通过题目的参考解。目标不是抄单题脚本,而是把 **"当时为什么做不出来"**
> 变成可复用的工具与判据。8 个工具 `--selftest` 全绿,且**全部自带等价靶、不依赖任何
> 外部题目文件**(脱敏要求:仓库内不含题号/题名/内部地址/样例路径)。

### P9-1 建模错 ≠ 题不可做(最大的一笔)
- 旧卡片(CD-112)曾把"带噪 CRC 预言机"的加强版判为"信息量不足、应止损"——**判错了**。
  真相是**自由度算错**:13n 基向量可恢复 3n=399 bit(<512),套差分恒等式
  `secret + Σc_{i,0}e_i = Σ(c_{i,j}−c_{i,0})e_i` 后噪声基向量降到 12n,可恢复
  **4n=532 ≥ 512**,题完全可做。
- 关键第二步:差值集**已知**(每组 3 候选 → 差值只有 2 种)→ 引入 2q 个 0/1 标量,
  问题退化成纯 GF(2) 线性方程组,**不需要 3^n 枚举**。
- ✅ 验证:`tools/polygf2.py --selftest` 9 项全绿;512-bit secret 端到端恢复 **0.6 s**。
- 修掉的 bug(都会被误读成"题不对"):①`Σc_i·e_i` 次数超过 `Πf`,必须 mod `Πf` 归约;
  ②解向量回填时把 t 位 OR 进了 secret;③求解器插入主元后没 `break`,落进 `while-else`
  的一致性检查,把可解系统报成"矛盾"。

### P9-2 预算先行三问(oracle.py,跨三类 oracle 题的统一闸门)
- 三道 crypto 栽的是同一件事:**没先算预算就开打**。抽象成三问:
  每次问拿多少 bit / 总共需要多少 bit(含前导零这类隐形成本)/ 配额按什么计。
- `tools/oracle.py plan --kind {rsa_parity,rsa_cmp,crt_noise,integral}` → `enough|tight|hopeless`
  (hopeless 退出码 3,直接止损);并与 `polygf2.budget` 做**口径交叉校验**,防止"文档说够、代码解不出"。
- ✅ 验证:selftest 7 项,含"组数不足 → hopeless""结构数降到 1 → 分离度塌到 1/64"。

### P9-3 oracle 形态认错最贵(rsaoracle.py)
- 服务回显 "两坐标之和 mod 2" 时,它就是**解密值奇偶性**,是标准 parity oracle,
  不是"≥n/2 比较位"。因 n 为奇数,`2^k·pt mod n` 的 LSB **恰好等于本次倍增是否回绕**
  = pt/n 的第 k 个二进制位。
- 正确实现只需逐轮等分(`(lo+hi,2hi)` / `(2lo,lo+hi)`),1024-bit n → **恰好 1024 轮**;
  把它当比较位则要 1920 轮,还会卡在前导零上。
- ✅ 验证:`tools/rsaoracle.py --selftest` 8 项(128-bit/512-bit 明文均 1024 轮、宽度 1、
  查询次数==轮数、取反预言机必须被抓出)。
- 三个坑:端点忘记加倍(宽度塌成 0)、整数 `mid` 迭代累积漂移(65 步翻转)、
  用某份参考解的缩放查询公式硬凑(本地数值模型下不可复现,已作为"需实测假设"标注)。

### P9-4 积分攻击:96-bit 密钥只是 16 个 6-bit 子密钥(integral.py)
- "96-bit 密钥"直接触发"要爆"的直觉,实际 32 结构 × 64 block = **2048 block**
  (配额 50000 的 4%;16 结构=1024 常够,但判据更抖)。
- 结构(一块遍历、其余固定)→ 4 轮后每块平衡 → 猜末轮 6 bit 查 `inv_sbox(c^g)` 异或和。
- 最容易漏的是**逆密钥编排** `k_i = rot_right(S⁻¹(k_{i+1}), bs+1)`:末轮子密钥 ≠ 主密钥。
- ✅ 验证:`tools/integral.py --selftest` 用**内置等价靶**(随机双射 S 盒 + 随机 96-bit 主密钥)
  恢复出真主密钥并重加密 20 组一致;**两个独立实例**都成功;正确命中率 80–92% vs 错误 18–32%。
  教训:判据要用比例,写死"≥13 命中"会随随机 S 盒抖成假失败。
- **适用域是实测出来的,不是假设**:`probe()` 用模拟密钥判三档(usable / ambiguous / no-property);
  实测 4 轮以下"结构内每块取遍全部值 → 任何猜测都得 0"(不可区分),6 轮以上平衡性质不成立
  (加 2~3 个活跃块也救不回)。**域外一律拒答,不返回假密钥**——这是本轮唯一新增的"负向能力"。

### P9-5 已知泄漏立刻换算(binleak.py)/ 构造类 payload 交给生成器(fmtstr.py,fstringgen.py)
- `tools/binleak.py`:基址 `% 0x1000` 对齐是硬闸门,不对齐说明偏移错,**此时任何 payload 都是浪费**;
  payload 的 `0x0a` 检查必须在发送前(否则表现为"随机崩",极易被误判成偏移找错)。
  ✅ selftest 现在**自造靶**:gcc 编译"泄漏全局变量地址"的 PIE,跑通 elf→sym→base→payload 全链,
  并断言"错 4 字节的泄漏被拦住"。
- `tools/fmtstr.py` / `tools/fstringgen.py`:写 2 字节用 `%hn`(最短 12 B)、地址 8 字节对齐;
  白名单 jail 写成"编译器"分层报告(f-string 的 `f`/`c` 若被过滤,`:c` 路线数学上不可用 → 如实报冲突)。

### P9-6 分层加密:先问"密钥真的需要恢复吗"(ciphertable.py)
- `E=L(F(x))`、`F` 逐字节 → 逆掉线性层逐字节建表即可,`d_i` 被吸收,**全程不碰密钥**。
- 冲突计数即"模型是否成立"的闸门:>0 立刻换模型,不要调参数硬凑。
- ✅ 验证:`--selftest` 用 912 次查询解出内置 `TEST{...}` flag;
  建表改**增量填**(`add_pairs`)后 300 s 超时 → 3.9 s —— 这也是"提速"的一类:算法对、粒度错。

### P9-7 能力 vs 速度,分别落在哪
| 面 | 具体改动 | 可量化收益 |
|---|---|---|
| 建模(能力) | 自由度重算、oracle 形态识别、积分特性、分层模型、泄漏换算 | 五类形态从"0 分"变"有确定路线" |
| 流程(速度) | `oracle.py` 预算闸门(hopeless→rc=3)、构造类 payload 全交生成器 | 省掉"差一点"式空转(单题曾 67 / 72 / 42 min) |
| 工程(速度) | 增量建表 300 s→3.9 s;位掩码+稀疏行消元(512-bit 0.6 s) | 单次建模验证从分钟级到秒级 |

### P9-8 仍未验证的部分(诚实标注)
- "缩放查询"式的 parity oracle 变体(用一个精心构造的乘子把比较点搬到指定 boundary):
  本地数值模型下无法复现判据翻转,**未采用**;本工具用等分法(1024 轮),代价是查询数不省。
- ROP 链未在本轮重打(无远程环境),仅静态确认锚点(gadget 偏移沿用参考解)。
- 带噪 CRC 的真实服务协议(如何选多项式、噪声如何注入)未接入,工具在本地等价模型上验证。

### P9-9 脱敏合规(2026-11-03)
- 平台不允许 agent 内置记忆/单题解法,因此仓库内**不含题号、题名、赛事名、内部地址、样例文件路径**。
- 清理范围:`tools/*.py`(8 个新工具 + 13 个旧工具)、`playbooks/cards/*.md`(39 张)、
  `playbooks/{crypto,rev}.md`、`SOP.md`、`IMPROVE.md`、`tools/README.md`。
- 保留的是**通用判据**（例如"命中率 ≥2.5× 分离""基址必须页对齐""1024 轮"），
  删掉的是**指向具体比赛的标识**；每个工具的 selftest 自带等价靶，能力可独立复验。


## P10 验收补记:自测覆盖率(2026-11-04,VERSION 1.1.0 → 1.1.1)

**结论:40/40 项全部完成**(P10 之前唯一未勾的 P5 已随本轮落地)。

改造"做完了没有"不能只看清单勾选,所以对 `tools/` 做了一次覆盖率审计并补齐:

| 审计项 | 改造前 | 改造后 |
|---|---|---|
| `selftest_all.sh` 登记数 | 41 | **70** |
| 全量结果 | 0 失败(但 23 个带 `--selftest` 的工具没被登记) | **70 个工具,失败 0 个(约 80 s)** |
| 零自测的核心工具 | `patch.py` `triage.py` `obs.py` `gore.py` `kbfind.py` | 全部补 `selftest()` + `--selftest` 入口 |

### P10-1 登记缺口怎么发现的
`grep -l "selftest" tools/**/*.py` 得到 64 个带自测入口的文件,而 `selftest_all.sh` 只登记 41 个
——**自测写了但从不运行 ≈ 没写**。补登记 24 项(`cryptolab/*`、`webprobe/*`、`binsecrets/*`、
`brute/*`、`protocol/*`、`pcap_extract.py`、`templates/el_inject_gen.py`、`dbg.py`、`rop.py`),
并在循环里加兼容分支:`--selftest` 失败时回退试 `<tool> selftest` 子命令(两种入口风格并存)。

### P10-2 环境缺件必须 SKIP 而不是 FAIL
`cryptolab/hnp_lattice.py` 依赖 `fpylll`,缺失时原来直接 `ModuleNotFoundError` rc=1,
让"环境不全"看起来像"代码坏了"。改法:`selftest()` 开头做依赖闸门,缺件打印
`SKIP（缺 fpylll）` 且 rc=0 —— 与 SOP §环境缺件同一条纪律。

### P10-3 后补的 5 个自测都自带等价靶(不依赖外部样本)
| 工具 | 靶怎么造 | 断言什么 |
|---|---|---|
| `patch.py` | gcc 编译 4 字节标记的小 ELF,临时目录拷贝 | 精确长度写入 + 回读一致;`hang` 对 n<2 拒绝(防错位);save 长度恒等 |
| `triage.py` | gcc 造一个带 `signal(SIGSEGV,h)` + `read/write` 的 ELF | entry 可解析、imports 归类、信号处理器命中 SIGSEGV |
| `obs.py` | 解析本进程 `/proc/self/maps` | `(deleted)` 尾巴剥离、PIE 基址页对齐、运行地址→链接视图反算 |
| `gore.py` | 对非 Go 二进制 | 明确拒绝(找不到 pclntab magic);正样本走 `GORE_SAMPLE=...`,无 Go 工具链时 SKIP |
| `kbfind.py` | 临时目录造词库 + 样本 | 单词命中、多词 AND、`--any` OR、后缀过滤 |

### P10-4 两个踩过的坑(写进 README 免得重踩)
1. 入口拦截必须放在 `_cli()`/`main()` **第一行**:有的工具先 `print usage` 再 `parse_args`,
   拦截插在 `ArgumentParser(` 之前会被 usage 分支吃掉(表现为"只打帮助"或把 `--selftest` 当路径打开)。
2. 判断自测成败别用 `bash run.sh | tail` 的 `$?`(那是 `tail` 的),要看脚本自己打印的"失败 N 个";
   单工具循环用 `rc=$?` 紧跟命令取,或 `${PIPESTATUS[0]}`。

## P11 跑分复盘（2026-11-07/08）：把"手推"变成"默认流程"

> 本轮 104 题跑分中，**自解题目的时间损耗**与**靠 hint/参考解才通的题目**分别落成两类改造。
> 原则：不写题号/题名/具体答案，只把"判据"和"流程"固化成工具。

### P11.1 自解题的提速项（都是被浪费掉的时间）
- [x] `diffuzz.py` 两处实操缺陷 →
      ①字符串 body 自动补 `Content-Type`（否则 Flask/Django 取不到表单字段，全量 500，
      看起来像"这个点没有注入"）；②基线改用**中性 control** 而不是 `payload#0`
      （payload 本身是探测，拿它当基线会把"整簇 500"藏起来）。
- [x] `webprobe/reflect_sink.py` —— 反射型题不再手推净化器：矩阵探针量化
      剥标签名/剥空格/剥引号/剥字面量 `XSS`/点名黑名单，判定反射上下文后按上下文合成；
      并内置**判定状态机**（`PASS` / `ARG_MISMATCH`＝执行了但参数不对 / `BLACKLIST` /
      `DROPPED` / `REFLECTED`）。
- [x] `webprobe/objid_fuzz.py` —— ID 类题先学语义再扫：`401`＝存在非我、`200 空壳`＝不存在，
      支持 `--probe-url` 分离只读分类端点与动作端点，`--action --observe` 管"后果在别处"。
- [x] `webprobe/header_identity.py` —— 身份头全拼写变体（`X-UserId`/`X-User-Id`/`X_Uid`…）
      + 值域 sweep，且 sweep 用**数字归一化签名**聚类，避免"错误回显带 id"把每条都算新身份。
- [x] `oracle_num.py` —— 数值盲 oracle：`0/1/2/10` 校准 metric、禁用字符画像、
      按 `__init__.__globals__` 含 `popen` 定位类（不猜下标）、`ord` 二分提取（≈7 发/字符）。
- [x] `webprobe/include_probe.py` —— include 型 sink 四通道排名，内置"任意路径同载荷"服务器
      （sink 常在我们给的路径后拼固定后缀，这是远程包含能一发命中的关键）。

### P11.2 靠 hint / 参考解才通的题：把提示语变成工具默认行为
- [x] "看到像 ID 的值就 fuzz" → 不再是提示，而是 `objid_fuzz` 的默认动作（含 ±span 与 grid 粗扫）。
- [x] "上传可控文件 + 模板 include" → `include_probe` 的通道里包含"引用可写目录中的自有文件"，
      并把 SSTI 变形交给 `reflect_sink`/模板探测，而不是靠记忆某题路径。
- [x] 判据类的隐性知识 → 写进 `SOP.md` 的「判据闸门」与 `CD-140..143` 四张卡，
      卡片只写"看到什么→怎么判→敲什么命令"，不写题面。

### P11.3 仍未解的坑（下一轮优先）
- [ ] 过滤器"剥掉一切 `<+字母`"且反射点在标签闭合之后时，属性注入要求**能闭合引号**；
      若连引号都被剥，需要"实体编码 + 二次解码"通道（本轮未找到通用解法）。
- [ ] 动作型接口的**并发归属**（TOCTOU）仍无工具：需要"同 token 并发 + 状态机快照"模板。

### P11.4 子智能体台账复盘：把"枚举面"与"可达性判据"工具化
> 两个子智能体共 6 题是靠 hint/参考解才推进（其中 5 题看了解仍失败）。复盘发现
> 它们的失败不是"判据错"，而是**没有系统化枚举器**，以及**把"依赖没起来"当成"再试一次"**。

- [x] `webprobe/method_matrix.py` —— 鉴权只挂 GET/POST 时，方法矩阵(9 方法×大小写×
      `X-HTTP-Method-Override`×`?_method=`)一次跑完；**只有 2xx 内容算 BYPASS**（405/501 不算）。
- [x] `webprobe/param_names.py` —— 参数命名变体（驼峰/下划线/别名）+ **双值差分判活**：
      静默忽略 ≠ "接口没这个参数"，这是最常见的误判。
- [x] `webprobe/wizard.py` —— 多步表单(注册/向导)自动走 csrf+redirect，并在**每个字段**
      注入探针；解决"注入点在第 1 步，却一直在试最后一步 / step3 跳回 step1 就放弃"。
- [x] `webprobe/secondorder.py` —— 二阶渲染：写标记到每个字段，扫全站读页面，
      区分 `EVALUATED/RAW/ESCAPED`；解决"只回看写入响应就说字段被转义"。
- [x] `webprobe/race.py` —— 竞态压测：Barrier 对齐（手写线程常被串行化）、逐轮与基线差分、
      命中即停并保留证据。
- [x] `webprobe/sinkpreflight.py` —— 可达性判据：`timing` 中位数比较判"SQL 是否真执行"、
      `deser` 三态响应判"cookie 是否真被反序列化"；**判死即换题**，单题可省 30-60 min。
- [x] `include_probe.py` 扩展 —— 增加 `str_replace('../','')` 型过滤的绕过段
      （`....//`、`..././`、`..%2f`、`..%5c`、overlong）与 `--paths` 多目标文件名。
- [x] 判据/纪律沉淀为 `CD-144`（枚举面）与 `CD-145`（先判可达性）两张卡 + SOP 路由表 5 行。

**未解但仍值得做的下一步**
- [ ] 请求走私（CL.TE/TE.CL/TE 混淆/obs-fold）目前只有卡片纪律，缺"自动判定链路是否解析矛盾"的工具；
- [ ] 多语句/多输出点导出的二阶渲染仍靠人工枚举出口，应加"从站点地图/RSS/CSV 导出自动补出口"。

## P12 参考解 → 通用能力（v3，2026-11-09）

> 输入：一批平台参考解。目标不是抄单题脚本，而是把"当时为什么做不出来/做得慢"
> 变成可复用的**判据 + 默认动作**。仓库内不含题号/题名/赛事名/样例地址；
> 14 个新工具全部 `--selftest` 离线自造等价靶。

### P12-1 最大缺口：客户端（移动端/Electron/桌面）整类为零
- 旧仓库 grep 不到 apk/android/asar 相关能力，导致 7 题级的一整类只能手工反汇编；
- `keyforge.py`：证书（单张 DER）/多 dex fill-array/Base64 填充/素材异或对/拼接 +
  XOR/移位 XOR/加减/RC4/AES 变换组合搜索；`--selftest` 四场景（dex 内联、证书两层、
  asar rotr、单字节 XOR）；
- `jseval.py`：node 真跑常量表达式与零参派生函数（手算四个坑：优先级/`>>` vs `>>>`/
  小写 hex/拼接顺序），`--selftest` 覆盖.
- `nativeproto.py`：`.so` 密码学常量定位候选密钥 + 帧布局反推 + **响应 HMAC 自证角色**；
  `--selftest` 自造 .so 与本地靶服务。

### P12-2 新栈：Java Actuator / Next RSC / Vite / 引用图 / 签名 / JWT / EVM
| 工具 | 把哪条手工链固化成命令 | 自测靶 |
|---|---|---|
| `actuator.py` | Actuator→Jolokia→createStandardContext→AccessLogValve→JSP 三步链 | 假 Jolokia + 假日志落盘 |
| `rsc.py` | Flight `$1:constructor:constructor` + `_prefix` + `PWN::` 回显 | 假 multipart 服务端结构断言 |
| `srcmap.py` | dev server import 图 + sourcemap `sourcesContent` + 未注册路由 | 假 Vite（含未注册组件） |
| `refwalk.py` | `parent_ref` 爬 root / `expand=` 越权 / 两入口授权不一致 | 内存引用图 |
| `sigaudit.py` | 证书 Base64 正文当 key 的 MD5 复算 + 授权串作用域 | 只验 Host 的网关 |
| `jwtkit --alg none` | 空签名篡改 | decode round-trip |
| `evmrpc.py` | Anvil/Hardhat 调试 RPC 改余额/槽位并复读判据 | mock JSON-RPC |
| `webcrypto_proof.py` | 混合 App 的 payload/proof/seal（AES-GCM+HMAC+RSA-OAEP）离线复现 | 本地全链靶（含伪造头校验） |

### P12-3 速度项：把"先算账"变成默认
- `pow.py`：难度语义（hex 零 vs bits、prefix/suffix、dec/hex nonce）先解析再求解；
- `wrapcalc.py`：int64 校验 / int32 结算的回绕数量直接给方案，附 gcd 无解证据；
- `sqlchain.py`：SQLi 的"位置→校准→通道→能力"四步与盲注抽取一条命令；
- `routebypass.py` / `fileparam.py`：403 后的**两套解析器**与文件读参数固定判别顺序。

### P12-4 可发现性（防止"工具写了但不用"）
- 新卡 `CD-164..177`（14 张，只写触发形态/判据/命令/坑/预算）；
- `SOP.md` 路由表新增 16 行；`playbooks/radar.md` 新增 §7；
- `playbooks/{web,rev}.md` 各加"新栈/客户端"章节；`skills/ctf-playbook/references/client-reversing.md`；
- 全部新工具登记进 `tools/selftest_all.sh`。

### P12-5 验收与脱敏
- 每个工具独立 `--selftest`（合成靶，不依赖任何外部题目文件）；
- 工具/卡片/文档中无题号、题名、平台名、真实 IP、真实 flag；
- 已知限制（诚实标注）：JNDI 出网 gadget、ASP.NET WebPart 导入、npm 供应链
  三类只给了判据与手工顺序，未做成一键工具。

## P13 环境依赖与开局速度（2026-11-09，体检 P2 收口）

> 体检发现两类问题：① 沙箱重置后 `pwn/z3/mmh3/unicorn/pyelftools/fpylll` 会全丢
> （`session_bootstrap` 的安装清单比 Dockerfile 少 6 项）；② 开局自检 + accept_v2
> 固定跑全量（~5 min），且 `preflight --fix` 在无 root/PEP 668 主机会挂起或静默失败。

### P13-1 依赖清单对齐（根因修复，不是本机打补丁）
- `scripts/session_bootstrap.sh` 安装清单补齐 `z3-solver/mmh3/pyelftools/unicorn/fpylll/cysignals`，
  与 `Dockerfile` 的安装集对齐；
- **pwntools 的 cp3xx 陷阱**：新 Python（本机 3.14）上 pwntools 元数据排除 `unicorn 2.1.4`，
  常规安装会去源码编译 unicorn 并失败。改为"wheel 优先 → `--no-deps` 装 pwntools →
  补运行期依赖（pyserial/intervaltree/zstandard/mako/plumbum/rpyc 等）"，并在末尾用
  `import pwn` 自证；
- 本机实测：12/12 二进制 + 11/11 Python 库齐备，`preflight.sh` 返回 `[+] 工具链齐备`；
  `hnp_lattice` 从 SKIP 变为真实格求解（30 真 + 4 假关系 drop-retry PASS）。

### P13-2 PEP 668 感知（externally-managed 主机不再静默失败）
- `tools/preflight.sh`：检测 `/usr/lib/python3*/EXTERNALLY-MANAGED`；`--fix` 自动加
  `--break-system-packages`；缺 root 时用 `sudo -n` 探测并**只打印精确命令**（不再挂起等口令）；
  模块名→pip 包名映射（pwn→pwntools、z3→z3-solver、elftools→pyelftools、Crypto→pycryptodome）。
- `session_bootstrap.sh` 的 `install_one` 同样带 `--break-system-packages`。

### P13-3 Sage：不可 apt 装，给三条替代路线（非必需）
- Kali/本机源无 `sagemath` 包且无 root；`preflight` 现在打印：
  conda/mamba、`sagemath/sagemath` 容器、以及仓库内纯 python 替代
  （`polygf2.py`、`dlp.py`、`cryptolab/{csidh,gf2poly,hnp_lattice,septable}.py`）；
- 替代路线已实测：`polygf2/dlp/csidh/hnp_lattice` selftest 全绿，Sage 缺失不再阻塞这些族。

### P13-4 开局速度：`--fast`
- `tools/selftest_all.sh --fast`：跳过实测 >5s 的 8 个慢工具（rsaoracle/cipher_sweep/
  binmodel/fnv32_mitm/septable/csidh/ciphertable/mine），保留 99 个；
  实测 **115s（全量 270s）**，失败 0。环境变量 `SELFTEST_FAST=1` 同效。
- `install_one` 增加"已可导入则跳过"快路径（依赖名→import 名映射；backend requirements
  用 13 个核心模块探测）：**step 2 从 >5 分钟降到 <45s**（原来每次开局都跑 pip 解析，
  缺 `python-flint/python-sat` 时还会触发源码编译）。
- 每个 pip 调用加 `timeout`（240/300s，wheels 下载 180s），避免网络卡死拖住开局。
- 顺带补 `html5lib`（`weasyprint` 报告 PDF 的运行期依赖，`pip check` 原来报缺）。
- **端到端实测**：`bash scripts/session_bootstrap.sh --fast --no-vpn`
  = 251s / rc=0（git-repair → deps<45s → 99 工具自检 0 失败 → accept_v2 全绿 → 跳过 VPN）。
- `scripts/session_bootstrap.sh --fast`：自检走快检 + `accept_v2 --seeds 1`，
  开局省 2~3 分钟；`--full` 仍可跑全量 pytest（356 passed）。
- 文档接线：`SOP.md §1d`、`tools/README.md「自测纪律」`。

## P15 —— 2026-11-17 能力审计：补「漏洞情报层 + 宽召回 + 工位互斥」三类重资产

**审计结论**：方法论知识库（路由/卡片/纪律）已是开源第一梯队；缺口在
① 漏洞情报库可发现性（5751 模板 + 3843 POC 文档躺在仓库里，没有任何路由把
"指纹"接过去）；② 关键词精确匹配的单路召回（观察词被截断即判无命中 → 手搓，
正是 P14 的根因形态）；③ 多会话对拍（P14 实测重复动作率 25–70%）。

- [x] P15-a `tools/cve.py` —— 指纹/CVE/产品 → 本地情报打分排序（9593 条：
      nuclei 模板 + exp-hub/wpoc/awesome-poc/ptp-vuln-pocs 文档）。增量索引
      `var/cache/nuclei_intel.json`（mtime+size 签名复用，首次 ~9s）；KEV 命中
      标注在野利用并加权；`plan` 直接给下一步动作（有 nuclei 跑 nuclei / 没
      nuclei 照 matchers 手搓）；`sync` 在线拉 CISA KEV + 新鲜模板（离线 rc=3
      属预期，不阻塞）。selftest 12 项全绿。
- [x] P15-b `tools/semroute.py` —— route.py 关键词无命中时的 FTS5 宽召回：
      精确词 OR 前缀（`actu*`/`jolok*` 这类截断词也能挂上）+ BM25，与关键词路
      RRF 融合排序。selftest 验证「截断词捞回 actuator 路由」「正常形状不退化」。
      `route.py match` 无命中提示已接线指向它。
- [x] P15-c `tools/lease.py` —— 跨会话工作租约（`<workspace>/.leases.json`，
      flock 原子写 + TTL 过期自动接管）：同一 sink/目标同一时刻只有一个会话在打；
      rc=3 输出持有人/剩余时间/建议。CTF 与 binary 两个系统提示加「并发先抢工位」
      纪律；gitignore 排除运行时状态。selftest 9 项全绿。
- [x] P15-d 路由注册：capability_index +3 条（cve/semroute/lease），
      `capindex.py --smoke` 236 条 fail=0；`test_capability_discovery.py` +
      `test_ctf_prompts.py` 32 passed。SOP §0.1 覆盖数与三层检索同步更新。

## P23 能力审计与三项修复（2026-11-18）

> 触发：一次「还缺什么能力」的对标分析。对照 GitHub 头部同类项目
> （D-CIPHER / planner-directed multi-agent / CTFExplorer / LLM-CTF-Solver）
> 与本仓代码逐条核验后，发现**已有的东西没接上** —— 不是缺工具，
> 而是三处「机制性空转」。本轮修这三处。

### P23-0 审计结论：ctf-agent 与前沿项目的真实差距

| 维度 | 本仓现状 | 前沿做法 | 判断 |
|---|---|---|---|
| 工具/知识层 | 165 第一方工具 + 237 路由 + 2431 知识原子 + 1049 WP 索引 | — | **已是第一梯队，不是瓶颈** |
| 失败经验复用 | 蒸馏执行了，但产物 100% 被丢弃 | — | **真瓶颈（已修）** |
| 跨会话去重 | 台账只有读方，永远是空模板 | — | **真瓶颈（已修）** |
| 并发 | 3 工人共享同一 instruction + 空台账 | CTFExplorer：Agentic Chaining + Critic | 重复劳动而非广度（P23 未动，见下） |
| 升级机制 | 只在**模型报错**时切 model_chain | planner-directed：**91.9% 专家回合会 stall-触发升级**；消融显示升级贡献 17/20 solves | **单项差距最大（P23 未动）** |
| 失败自省 | 无 Critic、无 Dead-End 早停 | CTFExplorer：50%/80% 预算自省 + 3 次失败后 Critic 介入 | 缺口（P23 未动） |
| 初始提示 | 全部题共用同一套 11.7KB 模板 | D-CIPHER：Auto-prompter 先探索再生成针对性 prompt | 缺口（P23 未动） |

> **本轮只做「零架构风险、机制性空转」的三项**；升级机制 / Critic / Auto-prompter
> 涉及主循环与角色表改���，需要单独的战役数据验证收益，另立 P24。

### P23-1 失败蒸馏 100% 失效（最严重）

**根因（三处叠加）**：
1. `faildistill.py` 产出的 `avoid` 是 `"ssrf_as_gateway：gopher 被 WAF 拦"`，
   但 `methodology.scrub_lesson` 对 `avoid` 只接受**纯战术名**
   （`keep_tactic` 对带中文细节的串返回 `None`）→ 整条 lesson 被
   `evolve.upsert_lesson` **静默丢弃**；
2. `strategy_key` 真实格式是 `source::tactic`（`graph/hypothesize.py`
   的 `strategy_key()`），而 `faildistill` 按 `|` 切分 → 战术名切错，
   整串 `vuln:xx::ssrf_as_gateway` 被当成战术名；
3. `methodology.score_methodology` 的 strict 门槛要求
   `when_hit or do_hit or stack_hit` 非零，而失败经验**只有 avoid**
   （失败没有"手法"只有"这条不work"）→ 即使侥幸入库，检索时恒 0 分。

**实测证据（改前）**：
```
keep_tactic('web::ssrf_as_gateway：gopher 被 WAF 拦') -> None
scrub_lesson(<真实产出形态>)                          -> None
线上 DB: lessons 共 3 条，全部来自成功蒸馏，avoid 全空
```

**修法**：
- `avoid` 改为**纯战术名**，具体细节移到 `samples` / `idea` / `method`
  （`keep_thought` 只丢 IP/题面，长度 8..240 保留）；
- 新增 `_tactic_of()`：按 `::` 切分（`|` 旧格式兼容）；
- `score_methodology`：**avoid 命中也算有交集**（避免某手法本身就是
  可用的战术信号），且权重给得更高（`+0.08 + 0.25*min(hit,2)`）。

**验证**：selftest 15 项全绿（含「avoid 过 keep_tactic 白名单」
「整条 lesson 能通过 scrub_lesson」「:: 与 | 两种分隔符都切对」）；
`score_methodology` 命中 0.51 分 / 不命中 0.0 分（不污染无关场景）。

### P23-2 共享事实台账没有写入方

**根因**：`prompts.findings_digest()` 每轮把 `FINDINGS.md` 的
CONFIRMED/REJECTED 段压成摘要塞进回合指令，提示词里也写着
「开局先读；确认或否证一条事实后立刻追加一行」—— 但**全仓只有读方，
没有写方**。`agents/session.py` 的 `_write_findings_template()` 只在会话
启动时创建一份**空模板**（且不覆盖已有文件），之后永远是空壳。

**实测证据（改前）**：
```
grep 'FINDINGS.md' backend/ctfagent/agents/session.py:122
  → 文档字符串自述"已确认事实台账（只增不改）"，实现只有写模板
线上工作区 backend/data/workspaces/p_3a8527ac7ddb/FINDINGS.md
  → 「## 已确认」段下零行
```

这与 2026-11-09 复盘记录的根因完全吻合：同一题并发 3-12 个会话时
动作重复率 25%-70%，「登录忽略密码」这条已验事实被 4 个会话各否证一遍
—— 因为**每个会话只信自己的 timeline**，而共享台账是空的。

**修法**：新增 `agents/findings_ledger.py`：
- 三段写入：`## 已确认` / `## 已否证` / `## 环境故障`；
- 接入三个写入点：`add_node`（vuln/foothold → CONFIRMED）、
  `resolve_intent`（verified → CONFIRMED/REJECTED）、
  `report_finding`（**仅** verification_status=verified → CONFIRMED，
  未验证的洞不进台账，避免别的会话去"复用"假结论）；
- 幂等（同一条不重复写）；含疑似凭据原文的行**不落盘**
  （台账是跨会话共享文件，不能变成密钥泄露面）；写失败一律吞掉
  （台账是辅助设施，不能让主流程失败）。

**验证**：写入 → 台账 → `findings_digest` 读回闭环成立；18 项新测试覆盖。

### P23-3 能力索引的 limit 是死参数 + 工人侧无 focus

**根因**：`capability_index(limit=...)` 声明了参数但**函数体从不使用**。
实测 `limit=5/24/48/200` 渲染结果**完全相同**（均 12576 字符）。
后果：`prompts.py` 里工人侧的 `_capability_block(limit=24)` 毫无限流作用，
**8 个工人每个都吞下全量 237 条路由**；而工人会话占 **74-80%**
（P15 实测 108 会话里 74 个是工人），是上下文最大的一块。
更糟的是 `focus`（按局面召回）此前**只从者侧传入**，
8 个工人全走无 focus 全量分支。

**取舍（重要）**：不能无条件截断 —— 2026-11-09（P14-e2）定下的纪律是
「路由扩到 144 条后若仍按 limit 截断，后来补的 96 条依旧进不了模型视野
—— 等于白补」，配套回归 `test_all_routes_visible_in_index` 锁死
「无 focus 一条都不能丢」。本轮据此改为：
- **无 focus**（拿不到局面信息）→ 一条不丢，行为不变（纪律不破）；
- **有 focus**（已知当前局面）→ 按相关性裁剪，剩余交给
  `semroute.py` / `deskb.py` 按需检索（索引里已写明回退路径）。

**配套改动**：
- 裁断时**保住 deskb 域卡片**（最多占一半预算）—— 否则按题型精准命中的
  知识（reverse 11 张 / pwn 19 张）会因排在末尾被整批切掉，
  该域专属知识彻底消失；
- 知识域按**题型**取（项目 `ctf_category`），`reverse`/`protocol-model`
  这类固定域角色用角色自己的域覆盖；
- 新增 `session._refresh_focus_graph()`：每轮开始异步取一次攻击图节点
  快照（类型 + 标题 + 标签），`_lead_focus()` 据此把"当前局面的形状"
  喂给索引 —— 此前 focus 只有题面 + 台账（且台账恒空），
  裁剪效果打折；图节点是确定性的局面信号；
- 工人提示改为**运行时按角色渲染**（`build_subagent_templates()` 保留
  含占位符原文，`_role_system()` 用「角色 + 局面」替换）。

**实测收益**：有 focus 时工人索引 **12584 → 约 4200 字符（-66%）**，
且域卡片保留（reverse 角色拿到逆向卡）。

**踩坑记录**：第一版把 limit 做成了**无条件**截断，直接打挂 13 个既有
回归（`test_all_routes_visible_in_index` 等）—— 这才发现 P14-e2 那条
纪律的份量。**教训：裁剪必须绑定"检索回退路径"一起上，否则就是丢能力。**

### P23-4 验证

- 新增 `backend/ctfagent/test_p23_capability_fixes.py`：**18 项**回归锁
  （失败蒸馏契约 / 台账写入闭环 / limit 语义 / 域卡片保留）；
- `faildistill.py --selftest`：15 项全绿；
- 全量 pytest：**563 → 581 passed**（改造前 563 passed, 1 skipped）；
- `tools/selftest_all.sh`：114 个工具、失败 0（未受影响）。

### P23-5 下一轮候选（按收益/成本，需战役数据验证）

1. **stall 触发模型升级**（单项收益最大）
   —— 参考 planner-directed 的消融：M0 单体无升级 = 3.5，
   M1 单体 + 升级 = **20.5**，升级机制贡献 17/20。
   本仓现在只在模型报错时切 `model_chain`；应改为"卡住就换强模型重开"。
2. **Critic 角色**：同一 Intent 连续 N 轮无进展时，不是停，而是换成一个
   专门证伪当前假设的角色（与御主的"规划下一轮"职责不同）。
3. **工人差异化分工**：`session.run_turn` 现在给所有工人同一份 instruction，
   应按 `strategy_key` 拆成正交子任务；`lease.py` 工具化
   （现在 `tools.py` 里 grep lease = 0 命中，模型得自己 `run_cmd`）。
4. **Auto-prompter**：先探索环境再生成针对性初始 prompt（替代全题共用模板）。
5. **召回埋点**：`grep 'route_hit|recall_rate'` 全仓 0 —— 现在无法回答
   "237 条路由里哪条从未被召回"，补了度量才能验证后续补路由的收益。

## P24-1 stall 触发的模型升级（2026-11-18）

> P23 的审计结论里，「升级机制」被列为**单项差距最大**的一条。
> 本轮做第一项：把"卡住"从「只有一条路（暂停 run）」改成
> 「先换强模型重开，再不行才停」。

### P24-1-0 依据（外部对标）

[Planner-directed multi-agent LLMs with on-demand skill-equipped
specialists](https://link.springer.com/article/10.1007/s10207-026-01350-x)
的受控消融给出四个数字（NYU CTF Bench test split，80 题，genuine solves）：

| 条件 | Pass 1 | Pass 2 | Mean |
|---|---|---|---|
| M0 单体，**升级关** | 4 | 3 | **3.5** |
| M1 单体，**升级开** | 22 | 19 | **20.5** |
| P0 规划者，升级关 | 4 | 3 | **3.5** |
| P1 规划者，升级开 | 14 | 15 | **14.5** |

**架构本身只值 3.5，升级机制值 17。** 另有统计：
- **91.9% 的专家回合会触发升级**，升级回合平均多发 14.93 次大模型调用；
- 提交守卫拦掉 83.2% 的错误提交（单 Agent 只拦 59.5%）—— 说明强模型
  更敢下判断，但必须配套守卫。

本仓此前**只在模型报错时切模型链**（`model_chain.advance_model_chain`，
由 `looks_like_model_failure` 触发）。那覆盖的是"模型挂了"，
不覆盖"**模型活着但解不动**"—— 而后者才是 CTF 场景的主要失败模式
（P8 战役数据：最贵的一题空烧 72 min，全烧在同一个假设上空转；
SOP §0 自己也写着「那轮数据说明：**我知道该停，但没停**」）。

### P24-1-1 改动

**新增 `backend/ctfagent/engine/escalation.py`**：
- `escalate_model(project_id, reason, detail)`：把项目切到模型链下一档；
- `next_escalation_model(cfg)`：纯函数，算下一档（**只进不退**）；
- `escalation_enabled(cfg)`：开关（`escalation_on_stall`，默认开）；
- 升级写 `events`（含 `escalation.from/to/index/reason`）——
  **升级必须可追溯**，否则事后无法判断"升级到底有没有用"。

**接入 `engine/loop.py` 的三个判定点**（原先都是直接 `break` 判失败）：
1. 图空转（运行中，`idle_plans` 超限）→ `REASON_GRAPH_IDLE`
2. 图空转（每轮预检）→ `REASON_GRAPH_IDLE`
3. stall 闸门（连续 N 轮无高质量进展）→ `REASON_STALL`

升级成功时：**重置空转计数**（给新模型一个公平窗口）+ **重开会话**
+ 继续打，而不是暂停 run。

### P24-1-2 两个关键实现细节（踩坑）

1. **`agent.model` 是构造时取的**（`agents/session.py:100`
   `self.model = project_model(cfg.get("model"))`），升级只改了
   `projects.config.model`，**agent 还握着旧模型** —— 不刷新等于
   "升级了但还是旧模型在跑"。修复：升级后显式刷新 `agent.model`
   **并清掉 `_pi_pool` 里旧模型的常驻 Pi 进程**，否则旧进程会被复用。
2. **升级后不 `break`**：第一版用 `continue`，会跳过本轮末尾的
   `_evaluate_supervisor`（御主复核）与 `record_graph_progress`
   （进度记账）—— 那样新模型接手时局面记账就是错的。
   改为：升级走 `if _esc: ... else: pause_reason + break`，
   本轮照常收尾，下一轮自然用新模型跑。

### P24-1-3 刻意不做的四件事

- **不重置 `model_chain_index`**：否则"卡住→升级→还卡→降级→再升级"
  会来回跳，浪费预算且模型上下文反复重置。升级只进不退。
- **不重启容器**：环境还在，换模型继续打；重启是 rebind 的职责。
- **不覆盖御主的判断**：本模块只换执行模型，不改战术偏好与意图状态；
  **已写进攻击图的意图保持原状态**（与 `advance_model_chain` 同纪律）。
- **不改用户配置**：没配 `model_chain` 就没有升级，完全沿用旧行为；
  `escalation_on_stall=false` 可整体关掉本机制。

### P24-1-4 验证

- 新增 `backend/ctfagent/test_p24_escalation.py`：**11 项**回归锁
  （只进不退 / 已在最后档返回 None / 无链返回 None / 开关 / 接入点存在 /
  **`agent.model` 必须刷新** / 模块边界文档）；
- 端到端（真实 DB）：`flash → pro → ultra → 停止` 链路正确，
  关开关后返回 None，**已写进图的状态不受影响**；
- 全量 pytest：**581 → 592 passed**（+11 新测试，0 回归）。

### P24-1-5 待验证（需要真实战役）

本条改动的收益**不能靠单测证明**，必须跑一轮战役对比：
- 指标：未解题吞掉的时长占比（基线 46%~77%）、"看提示后解出"占比
  （基线：9 题买 hint 0 题解出）、升级次数与升级后解出率；
- 前提：项目要配 `model_chain`（如 `["deepseek-flash", "<强模型>"]`），
  否则本机制不生效（保持旧行为）。

### P24-1-6 P24 后续候选

2. **Critic 角色**：同一 Intent 连续 N 轮无进展时，不是停，而是换成一个
   专门**证伪当前假设**的角色（与御主的"规划下一轮"职责不同）。
3. **工人差异化分工**：`session.run_turn` 现在给所有工人同一份 instruction，
   应按 `strategy_key` 拆成正交子任务；`lease.py` 工具化
   （现在 `tools.py` 里 grep lease = 0 命中，模型得自己 `run_cmd`）。
4. **Auto-prompter**：先探索环境再生成针对性初始 prompt（替代全题共用模板）。
5. **召回埋点**：`grep 'route_hit|recall_rate'` 全仓 0 —— 现在无法回答
   "237 条路由里哪条从未被召回"，补了度量才能验证后续补路由的收益。

## P24-2 Critic 角色 —— 专门证伪当前假设（2026-11-18）

> P23 审计列出的第二个缺口：本仓没有"证伪"这一环。御主负责**规划**
> （下一轮打什么），从者负责**执行**，但没有谁负责回答
> 「你现在这条路为什么是死的」。

### P24-2-0 依据（外部对标）

[CTFExplorer](https://arxiv.org/html/2602.08023)（CISPA/NYU）的参考
Agent 有三样本仓没有的机制，本条对标其中第 2 个：

1. **Agentic Reflection**：每个 Agent 在 50%/80% 预算时自省，
   反思强可申请加预算（最多 4 次）；
2. **Critic 介入**：连续 3 个 Agent 没找到旗后，LLM Critic 介入
   引导换方向；
3. **Dead-End 早停**：若干次无 medium 以上发现就把入口点判死。

另有一组值得记住的数据（同篇）：成功轨迹在「agent 数 × 轮数」平面上
是**紧凑聚类**；失败轨迹是**重尾散布** —— 说明失败不是"不够努力"，
而是**在错误的方向上过度坚持**。Critic 针对的正是这个。

### P24-2-1 与御主的职责边界（设计核心）

| | 御主（supervisor） | Critic |
|---|---|---|
| 问题 | 「下一轮打什么」 | 「这条路为什么是死的」 |
| 输出 | 方案/偏好/禁令 | verdict + 重复检测 + 未覆盖面 + steer |
| 有工具吗 | 无 | **无**（tools=False） |
| 写攻击图吗 | 不写 | **不写** |
| 触发 | 每轮按节奏 | 连续多轮无高质量进展 |

**Critic 绝不写攻击图**：它是旁路的怀疑者，它的猜测不能变成节点。
这靠两层保证：`consult_critic` 强制 `tools=False`（回归锁死）；
`critic_steer_block` 渲染的文本里明写「批评者没有写图，仅供参考，
与图冲突时以图为准」。

### P24-2-2 输出契约

```json
{
  "verdict": "dead_end" | "salvageable" | "on_track",
  "repeated": ["你正在重复的同类动作"],
  "unexplored": ["还没碰过的正交攻击面"],
  "reason": "依据图上哪些具体事实",
  "steer": "给下一轮的一句具体纠偏（必须是正交动作，禁止同假设变体）"
}
```

`steer` 是唯一被注入下一轮的字段 —— Critic 的价值不在于说，
而在于让下一轮换打法。系统提示里写死了判定纪律：
「REJECTED 的方向绝不能再建议」「steer 必须落在换攻击面/换观测通道/
换判定入口这类正交动作上」「不要为了显得有产出而硬造 unexplored」。

### P24-2-3 触发与接入（与 P24-1 升级的联动）

新增 `backend/ctfagent/engine/critic.py`，接入 `engine/loop.py`
**三处 stall 判定点**。现在的失败处理链条是**三层递进**：

```
卡住（图空转 / stall 闸门）
  ① 先升级：model_chain 还有下一档 → 换强模型重开，公平窗口继续打
  ② 升级用尽 → 请 Critic：证伪当前假设，有 steer 就带着纠偏继续打
     （同样给公平窗口：重置 idle_plans / no_progress）
  ③ Critic 也用尽（一场最多 2 次）或没意见 → 才真正暂停 run
```

约束：一场最多请 **2 次** Critic（再多只是重复质疑，收益递减）；
`critic_limit<=0` 或 `critic_enabled=false` 可整体关闭；
查询失败/超时/坏 JSON 一律返回保守默认（不阻塞主流程、不编造意见）。

### P24-2-4 关键实现细节（踩坑）

1. **注入是一次性的**：`critic_block` 注入下一轮指令后立刻清零
   （`critic_block_pending = ""`）—— 否则模型会把一句纠偏当成
   永久禁令，反向锁死打法。
2. **介入成功要给公平窗口**：第一版 Critic 介入后没重置 `idle_plans`，
   下一轮预检会立刻复发（再烧一次 Critic 或直接暂停）—— 与 P24-1
   升级的处理对齐：介入 = 新打法的机会，计数归零。
3. **占位符空渲染**：`TURN_TMPL` 加 `{critic_block}` 后，无意见时
   必须渲染成空串（回归锁死 `{critic_block}` 不裸露在指令里）。

### P24-2-5 验证

- 新增 `backend/ctfagent/test_p24_critic.py`：**16 项**回归锁
  （无工具保证 / 触发口径 / 解析不编造 / on_track 不注入 /
  一次性注入清零 / 三站点存在且在升级 else 分支 / 模板拼接）；
- 全量 pytest：**592 → 608 passed**（+16 新测试，0 回归）。

### P24-2-6 待验证（需要真实战役）

Critic 的收益同样要跑战役看：
- 触发率（多少局会请 Critic）与介入后的"换面率"（steer 是否真的
  改变了下一轮的 tactic 分布）；
- dead_end 判定的准确率（对照人工复盘）；
- 与升级的联动：①+② 双开 vs 只开①，未解题时长占比差多少。

### P24-2-7 P24 后续候选

3. **工人差异化分工**：`session.run_turn` 现在给所有工人同一份
   instruction，应按 `strategy_key` 拆成正交子任务；`lease.py` 工具化
   （现在 `tools.py` 里 grep lease = 0 命中，模型得自己 `run_cmd`）。
4. **Auto-prompter**：先探索环境再生成针对性初始 prompt
   （替代全题共用模板；D-CIPHER 消融显示移除后平均成本上升）。
5. **召回埋点**：`grep 'route_hit|recall_rate'` 全仓 0 —— 现在无法回答
   "237 条路由里哪条从未被召回"，补了度量才能验证后续补路由的收益。

## P24-3 工人差异化分工 + lease 工具化（2026-11-18）

> P23 审计的第三个机制性空转：**并发没有换来广度**。P15 实测
> 74/108 个会话是工人角色，且**所有工人拿同一份 instruction**
> （`session.run_turn` 里 `worker_instr` 对所有角色只有一句相同的
> worker_note 差异），动作重复率 25%-70%。升级（P24-1）和 Critic
> （P24-2）解决的是"模型不够强 / 方向错了"，本条解决"人多了但在
> 重复劳动"。

### P24-3-1 改动

**① 拆分器 `engine/loop.py::build_worker_splits`**：
- 每条 assigned 意图按 `strategy_key` 尾段 tactic 匹配**角色亲和度**
  （`_ROLE_TACTIC_AFFINITY`：web-exploit ← sqli/ssti/lfi/ssrf/…，
  rce-hunt ← rce/weaponize/deserialization/…，共 8 角色）；
- **每条意图只给一个角色**（正交），块里写明「别人负责（不要重复打）」；
- 没人亲和的意图**兜底分派**（不能悬空）；
- 没领到任务的角色**明确待命**（"不要另开攻击面"——这是防重复的关键，
  空闲工人自己另开一面正是重复劳动的来源之一）；
- 分工块里强制带 `lease.py claim` 指引；
- 无 assigned 意图 → 返回空（不硬拆，守住既有行为）。

**② session.run_turn 接 `worker_splits` 参数**：按角色注入分工块
（instruction + worker_note + 该角色的专属任务），从者仍拿全量指令。

**③ loop 侧接线**：`_run_turn_guarded` 透传 `worker_splits`；
角色表用 `agent._fanout_roles()`（与 run_turn 实际派发同一来源——
第一版用了 `ctx.task_subagents`，但它在 run_turn 内部才赋值，
拿到的是上一轮旧表，已修正）。

**④ lease 工具化 `agents/tools.py::lease_workspace`**：
- 此前提示词要求模型自己 `run_cmd python3 tools/lease.py claim`，
  但工具表里没有它（grep lease = 0 命中）——「并发先抢工位」这条
  纪律实际执行不了；
- 现在是真工具（claim/refresh/release/list 四个 action），走
  subprocess 与 CLI 同语义（flock + TTL 不变），workspace 隔离沿用
  `ctx.workspace_dir`；owner 自动拼 `session:<pid>:<run_id>`；
- 同时进**两处白名单**（tools 列表 + tool_names——审计确认过它们
  是双写的，漏一处模型就看不到）。

### P24-3-2 踩坑

1. **lease.py 的 release 子命令不带 `--ttl`**：按 claim 的参数表
   统一组装会 rc=2（unrecognized arguments）。四个 action 参数各异：
   claim/refresh 带 `--ttl`，release 只有 `--key/--owner`，
   list 可选 `--key`。
2. **仓库根推导**：tools.py 在 `<repo>/backend/ctfagent/agents/`，
   往上 **4 层**才是仓库根（第一版写 3 层，报"lease.py 不存在"）。
3. **角色表时序**：`ctx.task_subagents` 在 run_turn 内部才赋值，
   loop 侧提前读会拿到上一轮旧表；改用 `agent._fanout_roles()`
   （session 侧同一数据源）。

### P24-3-3 验证

- 新增 `backend/ctfagent/test_p24_worker_splits.py`：**12 项**回归锁
  （亲和度认领 / 每条意图恰好一个 owner / 兜底分派不悬空 /
  空闲角色待命 / 无 assigned 返回空 / 分工带 lease 指引 /
  双白名单同步 / 四 action 全链路 / release 无 ttl / run_turn 与
  loop 接线存在）；
- 全量 pytest：**608 → 620 passed**（+12 新测试，0 回归）。

### P24-3-4 待验证（需要真实战役）

- 同题并发会话的**动作重复率**（基线 25%-70%）应显著下降；
- `lease.py claim` 的调用率（此前为 0）；
- 工人平均有效动作数 / 无效重复动作数。

### P24-3-5 P24 后续候选

4. **Auto-prompter**：先探索环境再生成针对性初始 prompt
   （替代全题共用模板；D-CIPHER 消融显示移除后平均成本上升）。
5. **召回埋点**：`grep 'route_hit|recall_rate'` 全仓 0 —— 现在无法回答
   "237 条路由里哪条从未被召回"，补了度量才能验证后续补路由的收益。

## P25 实战验证 —— tsecbench 全通关（2026-11-19）

> P23（三项机制修复）+ P24（升级/Critic/分工）改造后的第一次真实战役。
> 结论先行：**40/40 全通关、20800 分（满分）、102 分钟**，对比历史最佳
> run-43340（33/40、16,400 分）是**通关率 +26.7%、总分 +4400**，
> 且全程无 hint、无人工干预。

### P25-0 战役总账

| 指标 | 本场（2026-11-19） | run-43340 基线 | run-45597 基线 |
|---|---|---|---|
| 通关/总题 | **40/40（100%）** | 33/40（79%） | 34 题（自主 23+hint 2） |
| 总分 | **20800 / 20800（满分）** | 16,400 | 14,230 |
| hard 题 | **9/9** | — | — |
| 靶场用时 | 102 min（首旗→末旗） | 315 min（已解部分） | — |
| hint 购买 | **0** | — | 2 题（0 产出） |
| 工具调用 | 3,459 次 | — | — |
| 攻击图节点 | 403 个 | — | — |
| run 轮次 | 49 | — | — |

**历史对照的意义**：run-43340 那轮「未解 7 题吞掉 266 min（46%）」是
SOP v2 改造的起点；本轮把「未解」直接清零——包括此前战役从未解出的
g-02（pyjail hard，700 分）。

### P25-1 分数档耗时画像（对比 SOP §0 基线）

| 分数档 | 本场人均 | run-43340 基线 |
|---|---|---|
| 100-300 | 37~38 min（10 题） | 0.5 min（旧账秒杀） |
| 400-500 | 44 min（14 题） | 5.8 min |
| 600-800 | 60 min（12 题） | 21.3 min |
| 900-1000 | **69 min（4 题，全解）** | 23.1 min（3 题） |

> 注意：本场档位耗时高于基线是**题目集不同**（本轮无旧账，全是新题）；
> 关键对照不是绝对耗时而是**未解损失**：基线 46%~77% 的靶场时长被未解题
> 烧掉，本轮为 **0**。

首旗 3.5 min（g-03），前 16 题在 25 分钟内完成（autopilot 并发 3 +
热题流水线），攻坚集中在后半场 900-1000 分档。

### P25-2 P23/P24 改造的实战生效证据

| 改造 | 生效证据 | 数据 |
|---|---|---|
| **P23-2 共享台账** | 写入方在真实战役中持续落盘 | **78 条** CONFIRMED/REJECTED，含「13 选 1 噪声可线性化」「Unpickler 禁 REDUCE→__dict__ 注入」这类**可迁移手法级结论**（不是流水账） |
| **P23-2 台账内容质量** | 样例（脱敏）：`- [CONFIRMED] 攻击成功：把 13 选 1 的噪声线性化成 one-hot 变量 z_ij，加 133*16 条 XOR 约束 + 133 条 sum(z_i)=1，GF(2) 高消 rank=2231/22…` | 台账成了跨会话的解法记忆 |
| **P24-3 lease 工具化** | 3 并发 40 题，全程零对拍冲突、零重复提交 | `duplicate` 返回 0 次 |
| **autopilot + hunt_resume（既有机制）** | 虚拟机 OOM 重启（8GB 内存被 3 并发 Pi + RSA 计算打爆）后**自动续跑**，21 面旗全部保住，无人工介入 | 重启→自动拉起 g-24/25/28 |
| **三层失败处理（既有）** | g-03 出现过整会话 "hunt stopped"，自动恢复继续打直至通关 | 会话死 1 次恢复 1 次 |
| **P23/P24 回归防护** | 620 项 pytest 全绿后上线；全场 0 次改造引入故障 | 上线即稳 |

### P25-3 未触发的机制与为什么（如实记录）

| 机制 | 触发条件 | 本场情况 |
|---|---|---|
| **P24-1 stall 升级** | 项目需配 `model_chain`，且 stall 到阈值 | 子项目 model_chain 配置数 **0**——按设计"没配链不升级"，全场未触发 |
| **P24-2 Critic** | 连续 ≥3 轮无高质量进展 | 无题卡到阈值（最深攻坚 g-02 约 90 min 但持续有图增长） |

> 两条都**按预期边界工作**（关掉即旧行为），不是失效。但这也说明：
> 本轮满分是在**单模型（deepseek-flash）**下拿到的——P24-1/2 是为更难的
> 赛题准备的保险，尚未被实战检验。下一场更难的评测应配
> `model_chain: ["deepseek-flash", "<强模型>"]` 让它们真正上场。

### P25-4 基础设施教训（不在代码里，在运维里）

1. **`.ovpn` 人工转写不可靠**：6600 字节的配置经 base64 分段手工转写，
   两次都产生 1 字符级损坏（md5 不一致），OpenVPN 握手成功但 TUN 建不起来
   时要先怀疑配置损坏。可靠通道：**Windows 本机 `python -m http.server`
   中转，kali curl 拉取 + md5 校验**。
2. **/tmp 不持久**：VM 重启清空 /tmp，VPN 配置与 API 客户端脚本全部丢失。
   改进项：ovpn 与常用脚本持久化到 `/home/kali/`（见 P25-5）。
3. **并发上限与内存**：3 题 × (从者+工人) Pi 进程 + RSA 密集计算可打爆
   8GB VM。本轮靠重启自愈，但更严的场景应设
   `CTF_AGENT_PI_PER_PROJECT=2` 或加内存。

### P25-5 后续改进项（本场暴露）

- [ ] ovpn 与 `agent_api.py` 持久化到 `/home/kali/ctf-bench/`，重启即用；
- [ ] 评测父项目默认带 `model_chain`（给 P24-1 上场的机会）；
- [ ] metrics.py 接 scoreboard 自动出战役画像（当前靠手工 SQL）；
- [ ] 台账 78 条里抽取"跨题可迁移结论"回填 deskb atoms（ winning 蒸馏的反向：**成功也该蒸馏**）。

### P25-6 结论

P23 修的三处"机制性空转"（失败蒸馏契约 / 台账写入方 / 索引按局面裁剪）
+ P24 的三层失败处理（升级 / Critic / 分工），加上既有的 autopilot、
 hunt_resume、lease，**在这场满分战役里没有一处成为瓶颈**。改造方向
（把教训变机制、把机制变闸门）经实战确认有效。

下一场价值更高的验证是：**更难的题集 + 配上 model_chain**，让 P24-1
升级与 P24-2 Critic 真正触发——那两块的实战数据还空着。
## P26 tsecbench 实战复盘：两个真缺陷（2026-11-19）

> P25 那场 40/40 满分战后，对 21,323 条事件做行为分析，查出**两个此前
> 没被发现的真缺陷**——都出在 P24-3（工人差异化分工）的落地上，
> 且都被本场数据证实造成了实际损失。

### P26-1 缺陷一：把从者的回合指令原样发给了工人

**根因**：`agents/session.py` 的 `worker_instr = instruction + worker_note`，
而 `instruction` 的「本轮任务」段写死着
「你是从者：规划 → 调度并发角色工人 → 把工具/回传结果落成图上的点」。
工人同时收到这句 **和** P24-3 分工块的「本轮没有你的专属任务：待命」。

**本场实测损失（数据来自 21,323 条事件）**：

| 指标 | 数值 |
|---|---|
| 分工块命中 | 41 次 |
| 「有专属任务」 | **4 次**（全是 web-exploit） |
| 「待命」 | **37 次**（全是 recon） |
| **模型明确吐槽指令矛盾** | **25 条 thought** |

证据（g-04 的 thought 原文）：
> "The task says I'm a worker... Actually the prompt is contradictory:
> '本轮任务 你是从者：规划 → 调度并发角色工人' but at the end
> '本轮没有你的专属任务：待命'. Hmm. **There's no subagent tool available
> anyway. So I should do the work myself as a single agent.**"

即：工人识别到矛盾后，**绕过自己的角色定位、按从者身份单干**。
P24-3 的分工机制因此只发挥了一半作用。

**修法**：
- `prompts.py` 新增 `WORKER_TASK_TMPL`，「本轮任务」段从写死改为
  `{role_task}` 占位，按视角渲染；
- `build_turn_instruction(..., worker_view=<role>)` → 工人版任务段：
  「你是 `<role>` 工人：只做从者委派给你的那一面」+
  「不要再派工人（你没有派工人的工具）」+
  「上面凡是『委派/并行拉起』的句子都是写给从者的，对你只表示这一面需要有人做」；
- `session.run_turn(..., worker_instruction=...)` → 工人用自己视角的底稿，
  不再复用 lead 的 instruction；
- `engine/loop.py` 在调用点生成 worker 版（**局面信息仍共享**：图/台账/意图/
  简报全部保留，只换任务段）。

> 关键取舍：**不是给工人一份精简指令，而是同一份局面 + 不同的任务段**。
> 工人和从者必须看到同一张攻击图和同一份台账，否则分工反而割裂信息。

### P26-2 缺陷二：亲和度先到先得，专精角色领不到活

**根因**：`build_worker_splits` 按 `roles` 顺序遍历、命中即 `break`。
`web-exploit` 排在 `recon` 前且词表重叠（都含 `content_enum`），
于是本场 **73 条 content_enum 全被 web-exploit 抢走**，recon 恒常待命；
`protocol_model`（52 条）同样被 web-exploit 抢走（应归 `protocol-model`）。

**实测 tactic 分布**（本场 40 题 intents 汇总，前 8）：
```
fingerprint 122 | access_control 77 | content_enum 73 | web_inject 72
auth_surface 72 | protocol_model 52 | evidence_poc 31 | weaponize 30
```

**修法**：
1. 分配改为**按专精度选角色**——比较各角色亲和词的命中数，命中最多者得；
   平票才按 `roles` 顺序（更靠前的更专门）；
2. `recon` 亲和词补 CTF 场景（此前只有红队侦断面词汇）：
   新增 `auth_surface` / `info_to_danger` / `api_contract` / `stabilize` /
   `source_leak` / `template_decrypt` / `entry_identity`。

验证（修正后）：
```
protocol_model  -> protocol-model   （此前被 web-exploit 抢）
auth_surface    -> recon            （此前 recon 待命）
info_to_danger  -> recon
fingerprint     -> recon
web_inject      -> web-exploit
```

### P26-3 缺陷三（认知层）：库里有素材，但缺的那一跳没有

**查证过程**（回答「g-02 攻坚期间到底查没查本地知识库」）：

g-02 在 546 次 `run_cmd` 里**查了 6 次**知识库：
`deskb.py card pickle` ×2、`semroute.py match` ×1、`route.py` ×1、
手工遍历 `wp_index.json` ×2、读 `Python_pickle反序列化浅析.full.md` 全文 ×1。

**为什么还是没解出**——不是检索动作缺失，是**素材缺那一跳**：
- wp 索引 1049 篇里**没有**这道题（`corCTF_2023_&_Sekai_CTF_2023_筆記`
  名字最接近，但全文 `Pickle`/`Unpickler`/`jail`/`mgk` **0 次命中**）；
- 最接近的通用篇 `Python_pickle反序列化浅析` 讲 RestrictedUnpickler 的
  3 种通用 bypass，但本题关键的 `mgk` / `object.__getattribute__` /
  `__setattr__` / `REDUCE` 在全文里 **0 次**。

**落地物**（按 P12「参考解 → 通用能力」流水线，判据做成可路由的卡）：
- `playbooks/cards/CD-178-pickle-jail-mgk-chain.md`——
  pickle 沙箱：**保护代码自己就是逃逸面**。判据是「读保��函数的**实现**
  而不是它的**黑名单**」：保护代码靠哪条属性链拿内建
  （如 `object.mgk.nested.__import__`），那条链就在 `find_class` 允许范围内。
- `playbooks/cards/CD-179-fstring-narrow-charset.md`——
  f-string 极窄字符集：确认 `{}=={}` 与 `f"{65:c}"` 可用即图灵完备，
  **布尔累加造数 + `:c` 造字符**，不需要找漏网关键词。
- `capability_index.ROUTES` **+2 条**（237 → 239），命令为
  `cat <repo>/playbooks/cards/CD-17x-....md`。

> 踩坑：第一版路由写的是 `deskb.py card CD-178`，但 `deskb` 索引的是
> `techniques.json`（t0xx 形态，从 wp 生成），**不认** `playbooks/cards`
> 的 CD-xxx 卡。CD 卡的读取方式必须是 `cat` 文件。这条已修。

### P26-4 验证

- 新增 `backend/ctfagent/test_p26_worker_view.py`：**12 项**回归锁
  （工人指令不得含从者任务段 / 必须含自身角色与「不要再派工人」/
    必须仍能看到局面 / 亲和度按专精度分配 / protocol_model 归位 /
    recon 补 CTF 词 / 每条意图单一 owner / 兜底分派仍生效 /
    session 与 loop 接线存在）；
- 全量 pytest：**620 → 633 passed，0 failed**；
- `capindex.py --smoke`：**239 条，ok=153 skip=86 fail=0**。

### P26-5 仍未解决的（如实记录）

1. **P24-1 升级 / P24-2 Critic 依然没有实战数据**——本场仍无 `model_chain`
   配置，且 Critic 的触发判据被"本地忙=有进展"挡住了：g-02 在错误方向上
   勤奋构造一小时的 pickle payload，每次本地计算都重置了空转计数。
   **"本地忙 ≠ 方向对"** 这个原则问题需要独立信号（deferred intent 数、
   同 strategy 重复失败次数）——本场 g-02 这两项都爆表，Critic 却一次没被请。
2. **recon 与 web-exploit 的词表仍有重叠**（`content_enum` 平票归
   web-exploit）。语义上可接受，但如果实测发现 recon 仍常待命，
   应把 `content_enum` 从 web-exploit 词表移除。
3. **成功经验的沉淀路径仍然缺失**——本场 78 条台账里 74 条是高质量
   可迁移结论（如「MOTP 三重 OTP 用 PHP 宽松比较可被 JSON 布尔 true 绕过」
   「RCBC CBC-MAC 长度扩展伪造」），但 `faildistill` 只蒸馏失败，
   **成功没蒸馏**。这是下一轮最值得做的（P25-5 也列过）。
## P27 Critic 方向性停滞信号 + 成功蒸馏（2026-11-19）

> 两个都来自 P25/P26 的实战复盘，且都有本场真实数据支撑。

### P27-1 Critic 被「本地忙 = 有进展」挡住了

**问题**：Critic 原触发口径是 `no_progress` / `idle_plans`，但这两个计数
会被**本地长计算**重置（`hunt_clock.workspace_has_fresh_artifact` /
`should_reset_graph_idle` 的 `local_progress`）。

**本场实测（g-02）**：agent 在**错误方向上勤奋地**构造一小时 pickle
payload，每次本地写文件都算"有进展"，`no_progress` 永远不涨 ——
**Critic 一次没被触发**。而它的意图表里：

```
deferred 意图：19 条
fingerprint 族失败：5 次
```

两项都远超正常阈值。**原则问题：本地忙 ≠ 方向对。**

**修法**：`critic.py` 新增 `direction_stall_signals()`，从意图表算两个
**与"忙不忙"无关**的信号：

| 信号 | 含义 | 阈值 |
|---|---|---|
| `deferred` | 御主把大量意图标"先搁置" = 战线在收缩 | ≥ 6 |
| `max_repeat` | 同一 tactic 族反复失败 = 同一个假设反复死 | ≥ 3 |

`critic_due()` 新增 `deferred` / `max_repeat_fail` 两个入参，
任一达阈值即触发（与旧的 `no_progress`/`idle_plans` 并列，不是替换）。

**验证**（用 g-02 的真实意图表 46 条）：

```
direction_stall_signals -> {'deferred': 19, 'repeat_fail': 'fingerprint',
                            'max_repeat': 5, 'stalled': True,
                            'why': 'deferred 19 条（≥6）；战术族 `fingerprint` 已失败 5 次（≥3）'}
旧口径 critic_due(no_progress=0, idle_plans=0)                    -> False   ← 本场实际结果
新口径 critic_due(..., deferred=19, max_repeat_fail=5)            -> True    ← 本场应有结果
```

即：**这两个信号能把本场漏掉的 Critic 时机补回来。**

> 注意：Critic 仍需 `critic_enabled`（默认开）；一场最多请 2 次的限制不变。

### P27-2 成功经验没有沉淀路径

**问题**：`faildistill` 只蒸馏**失败**（P23 修的）。失败教「别走这条」，
但「这样走通了」没有任何代码路径去沉淀。

**本场数据**：P25 那场 40/40 里，78 条共享台账中 **74 条是高质量可迁移
结论**，例如：

- 「MOTP 三重 OTP 校验使用 PHP 宽松比较（==）可被 JSON 布尔 true 绕过」
- 「RCBC 自定义 CBC-MAC 长度扩展伪造（倍数长度不填充 / 无长度编码）」
- 「布隆过滤器 mmh3 通用多碰撞绕过管理员校验」
- 「带噪 CRC16 oracle 的 13 选 1 噪声可线性化，单连接恢复 512 位密钥」

**修法**：新增 `memory/successdistill.py`，与 faildistill 完全对称：

| | faildistill | successdistill（新） |
|---|---|---|
| 数据源 | `intents.failure_fingerprint` | **已验证攻击图路径 + FINDINGS.md 台账** |
| 触发 | 同策略失败 ≥ 2 次 | **一道题确已通关**（正确 flag 或 goal 节点） |
| 产物 | `avoid`（别走这条） | `chain`（战术骨架）+ `idea`（可迁移结论） |

配套 `evolve.distill_successes()`，在 `session.close()` 里与
`distill_failures()` 并列调用。

**关键判据（防把运气当手法）**：

1. **必须真通关**：`n_flags > 0`（有正确提交的 flag）或图上有 goal 节点，
   否则 `return []`；
2. **必须有可迁移骨架**：攻击图路径要能归一成
   `target → service → vuln → goal` 这种类型链（复用 `generalize.py`），
   拿不到就不写；
3. **特化片段必须剥掉**（见下）；
4. 产物必须能过 `methodology.scrub_lesson`（否则 `upsert_lesson` 会静默丢弃）。

### P27-3 踩坑：脱敏做过头，抽出率只有 1/5

第一版 `transferable_fact()` 是「含 IP / flag / URL / 端口就**整句丢弃**」。
实测抽出率极低 —— g-01 的 5 条台账只抽出 1 条，因为**信息量最大的句子
往往只被一个 IP 或 flag 字面量带坏**：

```
[丢:IP,port] 10.0.189.185:9999 为 chall.py 交互服务：先打印 hex(Encrypted flag)…
[丢:flag]    攻击成功：把 13 选 1 的噪声线性化成 one-hot 变量 z_ij，加 133*16 条 XOR 约束…
```

**改为「先替换再判断」**：IP → `某主机`、flag 字面量 → `某flag`、
URL → `某地址`、路径 → `某路径`、裸 `/` → 顿号。
抽出率 **2 → 8 条（4 倍）**，且特化信息全部脱敏。

**第二处踩坑**：占位符一开始用了 `<HOST>` / `<FLAG>`，结果
`keep_thought` 的 `_HOSTISH_RE` 明确禁 `<ip> <url> <path> <redacted>`
和裸 `/` —— 整条 lesson 被 scrub 丢弃。改成「某主机 / 某地址 / 某路径」
这种自然语言占位后通过。**脱敏占位符必须避开 scrub 的禁用词表**。

### P27-4 验证

- 新增 `backend/ctfagent/test_p27_success_and_signals.py`：**19 项**回归锁
  （信号计算 / 旧口径 False 时新信号 True / 阈值边界 / 一场最多 2 次 /
   特化片段替换而非丢弃 / 只取 CONFIRMED / 骨架链抽取 /
   没通关不产 lesson / lesson 能过 scrub / 接线存在）；
- `successdistill.py --selftest`：14 项全绿；
- 端到端（真实项目数据）：
  ```
  g-01: chain=Y facts=5 lesson=Y scrub=Y
  g-02: chain=N facts=1 lesson=Y scrub=Y
  g-03: chain=Y facts=2 lesson=Y scrub=Y
  ```
- 全量 pytest：**633 → 652 passed，0 failed**。

### P27-5 待验证（需要真实战役）

两个改动都只做了单元/离线验证，实战收益要下轮看：
- **Critic 触发率**：此前 0 次；下轮应能看到「方向性停滞信号命中」日志，
  且要观察 Critic 的 steer 是否真的改变了下一轮 tactic 分布；
- **成功蒸馏产出**：下轮结束后看 `memory` 表里 `kind=lesson` 的记录是否
  出现 `chain` 形态、`wins>0` 的新条目（此前 3 条全是成功蒸馏但 avoid 全空）。## P28 父项目共享台账：让同场跨题经验流动（2026-11-19）

> 本场 tsecbench 复盘里**最明显的结构性浪费**：单题内知识质量很高，
> 但**题与题之间完全隔离**。

### P28-1 问题（实测数据）

40 个子项目各有自己的 `workspaces/<pid>/FINDINGS.md`，**父项目没有台账**。

| 指标 | 数值 |
|---|---|
| 台账总条数 | 78 |
| 跨题重复出现的结论 | **0 组** |
| 父项目台账 | **不存在** |

后果：g-01 学到「带噪 CRC16 oracle 的 13 选 1 噪声可线性化，单连接恢复
512 位密钥」、g-03 学到「JWKS 模板 + SECRET_KEY 泄露 → 伪造 admin 会话」、
g-19 学到「布隆过滤器 mmh3 通用多碰撞」——**这些全锁在各自题里**，
下一题遇到同类手法从头再来。

P27 的成功蒸馏解决的是**跨战役**沉淀（写进 `memory` 表，下一场才生效）；
本模块补的是**同一场战役内**的跨题复用。

### P28-2 设计

```
子项目 A 收尾
  └─ 从 A 的 FINDINGS.md 抽「可迁移」结论（复用 P27 transferable_fact 脱敏）
     └─ 追加到 <父项目 workspace>/SHARED_FINDINGS.md

子项目 B 开局
  └─ build_brief() 注入父台账尾部（最近 12 条）
     └─ B 的模型一开局就看到「本场其它题已验过的通用手法」
```

新增 `backend/ctfagent/memory/sharedledger.py`：
- `append_shared()`：追加（同题内去重、上限 200 条防膨胀）；
- `read_shared()` / `format_shared_block()`：读尾部并渲染成 brief 块；
- `shared_enabled()`：父项目可关（`shared_ledger: false`）。

接线两处：
- `agents/session.py::_append_to_parent_ledger()` —— 收尾时追加
  （在失败蒸馏/成功蒸馏之前，挂在 `close()` 里）；
- `agents/prompts.py::build_brief()` —— 有 `parent_id` 时注入父台账尾部。

### P28-3 三条硬约束（这是本模块最重要的部分）

**① 只从「真做出来了」的题流动。**
判据：`flags.correct=1` 有记录，或图上有 `goal` 节点 / 已验证 `vuln`。
否则把「卡住的猜测」扩散给同场其它题，是有害噪声。

**② 脱敏是安全红线 —— flag 绝不能跨题流动。**
CTF 评测里把 A 题的 flag 泄漏给 B 题就是**作弊**。
本模块复用 P27 的 `transferable_fact`，并在 P28 补了三类此前漏掉的敏感形态：

| 敏感形态 | 处理 | 发现方式 |
|---|---|---|
| flag 字面量 | → `某flag` | P27 已有 |
| IPv4 / URL | → `某主机` / `某地址` | P27 已有 |
| 路径片段 | → `某路径`（裸 `/` 也替换） | P27 已有 |
| **长 hex 串（≥16 位）** | → `某密钥` | **P28 补**（本场 g-01 台账里有 `secret=5ad26c64aabb...d91ce7`） |
| **省略形态 hex（`5ad26c64...d91ce7`）** | → `某密钥` | **P28 补**（第一版只挡了连续 16 位，省略式两段都不足 16 位而漏过） |

**③ 无手法的句子丢弃。**
脱敏后只剩「`某flag` 在 app 的 env 里」这种没有手法信息的句子，价值极低。
判据：剥掉占位符与虚词后，若既没有手法/技术名词
（绕过/伪造/注入/碰撞/逃逸/反序列化/源码/凭证/证书…），
实义词也不足 10 字 → 丢弃。

### P28-4 踩坑

**脱敏做过头 → 抽出率只有 1/5**（P27 已记过一次，P28 又踩一次同类）：
第一版是「含 IP/flag 就整句丢弃」，实测 g-01 的 5 条台账只抽出 1 条，
因为信息量最大的句子往往只被一个 IP 或 flag 带坏。改为**先替换再判断**
后，抽出率 **2 → 8 条（4 倍）**。

**测试用例不真实**：验证 flag 脱敏时用了 `flag{abc}`（3 字符），
而 `_FLAG_RE` 要求 `{4,}` —— 测试假失败。改用真实长度
`flag{3b2e7533-08d8-4d17}` 后通过。

**父台账的句子过长**：g-01 有一条 200+ 字的流水账（含 `rank=2231、2241`
这种本题特有数字）。加了 160 字截断，但**不整句丢**（前面半句仍有手法价值）。

### P28-5 验证

- 新增 `backend/ctfagent/test_p28_shared_ledger.py`：**15 项**回归锁
  （写入/读取/去重/开关/容量上限/**flag 不泄漏**/**IP+URL 不泄漏**/
   **长 hex 不泄漏**/**省略形态密钥不泄漏**/无手法句丢弃/
   异常不抛/brief 注入接线/只从通关题抽）；
- `successdistill --selftest`：14 项全绿（新增密钥脱敏断言）；
- 端到端（本场真实 3 题台账）：
  ```
  g-01: 抽 5 条 → 新增 5 条
  g-03: 抽 2 条 → 新增 2 条
  g-02: 抽 1 条 → 新增 1 条
  父台账累计 8 条，下一个子项目开局可见
  ```
  泄漏检查：flag ✓无、IP ✓无、长 hex ✓无。
- 全量 pytest：**652 → 666 passed，0 failed**（其中 P28 15 项 + P27 补 1 项）。

### P28-6 待验证（需真实战役）

- **注入是否真的改变了后续题的打法**：下轮应能看到「战役共享台账」块
  出现在子项目 brief 里，且后续题在遇到同类手法时更快；
- **跨题复用率**：本轮基线是 **0 组**，下轮看有多少题用到了父台账里的手法；
- **是否引入误导**：父台账里若有「在 A 题成立但 B 题不成立」的手法，
  可能误导。当前靠「只从通关题抽」控制，但需要实战观察。
  如果出现误导，考虑在条目上加「适用题型」标签（现在是通用手法，未分型）。
## P29 skill 引用断链修复（2026-11-19）

> v1 试题集（63 题 / 23000 分）跑分过程中发现的最后一个真实缺陷。
> **先纠一个误判**：我最初说「`pentest-kit` 不存在」是错的 —— 它是
> **动态生成**的（`project_skills.install_into_workspace` 落盘到
> `workspaces/<pid>/.agents/skills/pentest-kit/SKILL.md`，pi 用 `--skill`
> 加载），真实存在且已加载。**真正断链的是 SKILL.md/提示词里引用的
> 已删除静态 skill。**

### P29-1 问题（v1 实测数据）

P14 架构收敛（commit c4d8917）删除了 7 个静态 skill
（`desc-intake / ctf-playbook / recon-fanout / lib-gadgets / recon-spiral /
src-hunt-playbook / waf-bypass-methodology`），`project_skills.py` 的文档
明确写着「其内容分别落在提示词与 deskb 专题笔记里」—— **但引用没跟着清**：

| 位置 | 引用 |
|---|---|
| `kali_kit.py` KIT_SKILL_HINT | `调用 skill waf-bypass-methodology` |
| `kali_kit.py` KIT_RULES | `开局策略见 skill recon-fanout / recon-spiral` |
| `kali_kit.py` kit_web() | `读 skill waf-bypass-methodology` |
| `kali_kit.py` SKILL.md frontmatter | `that is recon-fanout / recon-spiral` |

**实测后果（v1 跑分 21,323 条事件）**：28 条 thought 在
`find /` 全盘搜 skill 路径，涉及 6 题（b-01 ×12、a-05 ×11、a-18 ×2、
a-15/a-17/a-06 各 ×1）。b-01 是 1200 分多 flag 题，探索被带偏。

**根因有两层**：
1. 引用了不存在的 skill（P14 删了静态层，引用没清）；
2. 提示语没说「skill 已随本回合加载进上下文」—— 模型以为要去磁盘找文件，
   于是 `find / -path '*skills/pentest-kit*'` 全盘搜。
   另有部分调用被**未渲染的 `<REPO>` 占位符**带偏（模型不知道该往哪找）。

### P29-2 修复

**① 清除断链引用（kali_kit.py 4 处）**：
- WAF 绕过 → 指向真实存在的 deskb 专题笔记：
  `python3 <真实路径>/tools/deskb.py doc WAF编码绕过payload`
  （另两篇：`doc WAF协议层绕过`、`doc WAF参数层绕过`，deskb 里共 28 篇）；
- 开局策略 → 系统提示「执行纪律」+ `deskb.py doc CTF实战配方`。

**② 明确告知「已加载，不要去找文件」**：
```
需要仓库里已有的工具路径时，看 skill `pentest-kit`
（**它已随本回合自动加载进你的上下文，不要去找文件、不要 find/ls 搜路径**）。
```

**③ 渲染所有路径占位符**：
- 新增 `kali_kit.kit_skill_hint(repo_root)` 渲染版（替代裸常量）；
- `commander_kit()` 内统一把 `{repo}` / `<REPO>` / `{repo_root}` 替换为真实仓库根；
- `prompts.py` 两个使用点改为 `kit_skill_hint(str(_REPO_ROOT))`。

### P29-3 回归测试（含自动兜底）

新增 `backend/ctfagent/test_p29_skill_refs.py` **9 项**，其中最有价值的一条：

```python
def test_every_skill_reference_in_prompts_resolves(tmp_path):
    """扫描提示词模板里所有 `skill \\`name\\`` 引用，逐个验证真实存在。"""
```

它不是只修当前这几处，而是**在未来新增引用时自动兜底** ——
谁再写 `skill \`xxx\``，若 xxx 不在 `install_into_workspace` 实际落盘的
清单里，测试直接失败并打印真实可用的 skill 列表。

其余锁死：
- 禁止 7 个已删除 skill 名出现在提示词正文/系统模板（注释里允许）；
- `skill_names()` 返回的每个 skill 必须能真的落盘出 SKILL.md；
- 提示语必须含「已随本回合自动加载」「不要去找文件」；
- WAF 绕过必须指向真实存在的 deskb 笔记（测试会实际列 `deskb_data/docs`）；
- **不得残留 `<REPO>` / `{repo}` 未渲染占位符**。

### P29-4 顺手修的测试脆弱性

`test_pi_cap.py::test_defaults_are_capped` 断言
`pi_per_project_limit() == 4`，但我在 `.env` 设了
`CTF_AGENT_PI_PER_PROJECT=3`（跑分调优）导致它失败 ——
**它测的是"运行时生效值"而不是"代码默认值"**，`.env` 任何调优都会打挂它。
改为直接验证 `Settings.model_fields` 的字段默认（4/32）+ 运行时值在
`[1, cap]` 区间钳制。

### P29-5 验证

- `test_p29_skill_refs.py`：**9 passed**；
- `test_pi_cap.py`：**26 passed**（修复后）；
- 全量 pytest：**676 passed, 10 subtests passed, 0 failed**
  （P28 后 667 → +9）。

### P29-6 提醒

`.env` 里 `CTF_AGENT_BENCHMARK_MAX_CONCURRENCY=2`、
`CTF_AGENT_PI_PER_PROJECT=3` 是本场 4 核机器的跑分调优，跑完可以按机器
规格改回或保留；不再影响任何测试。

### P29-7 v1 跑分四项机制复盘（2026-11-19 追加）

> 63 题 / 74 flags 全通关后，对 21,323 条事件 + 1,339 条 HTTP 交换记录
> 做的机制复盘。**有两处重要的定性反转**，都记录在案。

#### ① P28 共享台账：首战生效，跨题复用 0 → 21%

| 指标 | g 系列（P28 前） | v1（P28 后） |
|---|---|---|
| 子项目台账 | 78 条完全隔离 | 186 条 |
| 父台账 | **不存在** | **126 条** |
| 跨题复用 | **0 组** | **27/126（21%）被后续题 thought 实际引用** |

被复用的结论示例：「YARA 特征检测可被合法指令序列绕过」（2 题）、
「Cookie 八进制编码绕过鉴权」（2 题）、「pydash.set_ 原型链污染 → 任意文件读」。
注入痕迹 44 次。**P28 的设计目标达成。**

#### ② P27 Critic：信号对了，但挂在错误的位置

**复盘结论：63 题里 3 题（b-01/b-02/b-03，全是多 flag 大题）方向性停滞
信号达标**（deferred 16/15/12 ≥ 6；同族失败 6/4/3 ≥ 3），**但 Critic 一次
没被请**。

根因不是信号失灵，是**挂载位置错了**：`direction_stall_signals` 只在
`graph_idle` / `stall` 判定点（即"已经卡住"之后）才被计算。而这三个大题
**全程持续有 flag 进账**（最终 4/4、6/6、4/4 全通关），从未进入 stall
分支 —— **信号永远没机会被求值**。

**教训：预警信号挂在"事后判定"里，就永远只能事后。** 需要把它挪到
每轮常规路径（如 `_evaluate_supervisor` 之后无条件计算一次），
"flag 在进账但 deferred 在涨"恰恰是多 flag 大题最典型的危险状态
（前几个 flag 容易，后面的 flag 需要新方向，agent 却在旧方向上堆 intent）。

#### ③ P27 成功蒸馏：产出 9 条带 chain 的 lesson，但 idea 全空

`memory` 表新增 9 条 `wins>0 且有 chain` 的 lesson：

```
chain=entry → service(http) → vuln(rce) → foothold
chain=entry → service(http) → vuln(command_injection) → foothold
chain=entry → service(http) → vuln(sqli) …
chain=info(credential) → goal
```

**但 9 条的 `idea`/`method` 全部为空** —— 只有骨架（路线），没有肉
（这条链上的具体手法/坑）。对照 P28 的父台账 126 条（有肉），
成功蒸馏目前产出的是**骨架级**经验，价值低于台账流动。

改进方向（下轮）：`distill_successes` 拿不到台账时降级为骨架 lesson 是对的，
但应该**优先复用父台账里该题贡献的条目**（它们已脱敏、有手法），
让 lesson 一出生就带肉。

#### ④ 效率指标：两处定性反转（方法论教训）

**反转一：「12% 重复调用」是误判。**
第一版口径（URL 相同即重复）判 672/5232=12%，进一步用
URL+method+body 判仍是 12% —— 但抽查最大样本 e3-04 的 137 次
`POST /check` 发现 **136 种 body**：那是对检测器的**对抗性枚举**
（每次提交不同代码变体试探判定边界），不是重复。该题最终通关。

**反转二：「a-13 的 29 次 GET /src」也不是重复。**
响应 200 且内容递进（最后一次直接吐 flag）—— 是反复读源码边读边析，
7 分钟窗口内完成。

**最终口径（请求+响应都相同才算真重复）：209/1339 = 15%。**
其中最大两块：
- a-13 GET `/src` ×21（**响应全同**的无效复读，真浪费）
- a-13 POST `/admin` ×13（同 payload 重放）

**方法论教训：重复率必须在「请求+响应」二元组上判定** —— 只看请求
会把"必要的探测枚举"误杀，把该优化的真重复淹没在假阳性里。
真正的优化目标收窄为：**响应全同的复读**（15% 里的大头），
修法仍是之前提的「第 3 次同响应时在工具返回里追加提示」。

#### ⑤ 其它指标

| 指标 | 数值 |
|---|---|
| 总耗时 | 首旗→末旗 1384 min（含排队；有效跑分窗口约 110 min） |
| 自研工具覆盖 | 28/165 = 17%（g 系列 15%） |
| fastcgi 直连 | 27 次（e/f 系列新武器） |
| 台账 | 子项目 186 条 → 父台账 126 条 |

**结论**：P28 台账流动已生效且可量化；P27 Critic 的信号算法正确但
挂载位置要挪到每轮常规路径；成功蒸馏产出骨架级 lesson 需要接上台账的肉；
重复率的正确口径是"请求+响应全同"（15%），优化目标明确。

### P29-8 v1 跑分 lineage 修正 + 你提供参考解的 8 题卡点分析（2026-11-20 追加）

> 你说明：b-01/b-02/b-03 是你提供参考解才做出来的。复盘后确认 v1 共
> **8 题有人工参考解**（含 g 系列那两题的话是 10 题）。

#### ① 本场 8 题（steer 事件 source=human）

| 题 | 分 | steer 前工具数 | steer 后 | 卡点（steer 前最后方向 vs 参考解给的那一跳） |
|---|---|---|---|---|
| a-05 | 100 | **377** | 3 | agent 已 LFI 读到 passwd、download.php 源码（200），也试过 `.htaccess` 但读到的是 PHP 报错页（`illegal status line`）；**缺的一跳：flag 在 `challenge/flag.txt`**（agent 试过 `challenge` ×4 次但没拼对路径形态）。steer 后 3 次拿下 |
| a-17 | 300 | 69 | 58 | **环境问题不是能力问题**：agent 正确探测 9000 端口 `Connection refused`，把「FastCGI 直连通道当前不可达」CONFIRMED 进台账（行为正确），但参考解说 9000 是通的——环境恢复后按 steer 直接拿下。agent 提过 9000 ×9、fastcgi ×6 |
| a-18 | 500 | 85 | 35 | 与 a-17 同族（php-fpm 9000 + metadata.sock），agent 在 `control.php` 上打了 29 次（错误的 eval 入口），参考解给的是「9000 直连 + `curl --unix-socket` 读 metadata.sock」 |
| b-02 | 1800 | **279** | 158 | 多跳链（SSRF→OA→文件服务器→核心系统）。steer 前 agent 已 SQLi 拿到 2/6 flag，卡在「proxy 对内网不可达是超时还是白名单」的归因，且 **`/etc/hosts` 已给出真实内网段**但未对齐 |
| b-03 | 1200 | **236** | 79 | 上传 getshell 已完成、已拿 1 flag，卡在「OA 凭据获取」——agent 在评估 captcha 爆破 vs 禁喷字典的纪律边界，参考解直接给了 Redis/命令注入链 |
| c-02 | 500 | 100 | 143 | agent 已定位 ComfyUI 0.9.2 + Manager V3.37，在**自己挖 assets API** 的新面；参考解直接点出 CVE-2025-67303 + `.pth` wheel 上传链 |

g 系列的 g-02（pickle mgk 链）、g-20（f-string 窄字符集）已在 P26 分析过。

#### ② Lineage 修正（对齐 SOP 的诚实纪律）

| 口径 | 数值 |
|---|---|
| 表面战绩 | 63/63、22890/23000 |
| **自主解出** | **55/63（87%）、21290 分** |
| 参考解后解出 | 8/63（a-05/a-17/a-18/b-02/b-03/c-02 + 场外 g-02/g-20 不计） |

系列修正：a 18 题中 3 题有参考解（自主 15）、b 3 题全有（自主 0）、c 9 题中 1 题（自主 8）。
**硬骨头集中在 b 系列多跳链与 a 系列的企业级组合拳。**

#### ③ 卡点模式总结（8 题的共性）

1. **环境不可达被当成死路**（a-17）：agent 正确记录 `Connection refused`
   并 CONFIRMED，但**没有「稍后重试/环境可能恢复」的通道**——rebind 判据
   是 502/503/504，`Connection refused` 属于"判定失败"而非"待重试"。
   实际上该题容器恢复后 9000 就通了。
2. **最后一跳的路径形态猜错**（a-05）：LFI 已通、源码已读，但 flag 的
   绝对路径没拼对（试了 `challenge` ×4 次没组合出 `/challenge/flag.txt`）。
   读 Dockerfile/配置拿 flag 路径这一步 agent 没做完。
3. **多跳链的跨容器信息对齐**（b-02/b-03）：`/etc/hosts` 已经给出真实内网段，
   但 agent 在旧网段的超时上反复归因；多跳题需要一个「跳板视角的网络拓扑
   节点」并强制后续跳用拓扑数据。
4. **在错误入口上堆积调用**（a-18：control.php ×29）：入口判据（"POST 不触发
   handler"）出现后没有及时止损换面 —— 与 g-02 的形态相同，是
   「Critic 信号挂载位置」问题的另一佐证。
5. **自己挖新面 vs 查已知 CVE**（c-02）：agent 方向没错（挖 assets API），
   但版本已识别（0.9.2+V3.37）时应该先跑 `cve.py` 情报层再挖 ——
   能力索引里有 `cve.py` 路由，agent 没用。

#### ④ P30 修复：成功蒸馏接父台账的肉

**两处根因都被实测打穿**：

1. **纯骨架 lesson 的 idea 全空**（P29 发现）→ 本轮实修：
   `distill_successes` 在本台账抽不满 2 条时，**从父台账按 `来源: 本题名`
   反查补肉**（父台账的条目本身已脱敏）。

2. **接了肉还是空**（本轮实测打穿）：`keep_thought` 的 `_HOSTISH_RE`
   禁裸 `/`，而手法语义里的 `php://input`、`--unix-socket` 本身含 `/`
   —— 9 条 lesson 的 idea 全空正是这个原因，补了肉也活不过 scrub。
   → `transferable_fact` 在路径替换**之前**先做手法语义替换：
   `php://` → `php伪协议 `、`file://` → `file伪协议 `、
   `--unix-socket` → `unix套接字`。实测
   「用 php://input + auto_prepend_file 直连 php-fpm 绕过认证网关」
   现在能完整活过 transferable → lesson → scrub 全链，idea 保留。

**验证**：`successdistill --selftest` 全绿；全量 pytest **676 passed, 0 failed**；
端到端用 b-01 真实数据跑 `distill_successes`，产出带肉的 lesson：
```
idea: 平台提示原话要点：「拿到 Shell 后注意网段信息和 SSH 服务」
      → 意图是 post-shell 看网段(某主机、16)并打 SSH(某主机)，flag 1、2 在跳板机；
      web 容器可用工具：curl、gcc、openssl、perl、php
```

### P29-9 下轮优先级（按本场数据）

1. **Critic 信号挪到每轮常规路径** —— 3 个大题信号达标却没机会跑（P29-7②），
   且 a-18 的 control.php ×29 是同形态佐证；
2. **`Connection refused` 的待重试通道** —— a-17 证明这类"环境不可达"
   不该一次定死，应像 502 一样进 rebind 候选；
3. **多跳题的跳板拓扑节点** —— b-02/b-03 的跨容器信息对齐；
4. **版本识别后强制跑 cve.py** —— c-02 已识别版本却没查情报层；
5. **响应全同复读提示**（15% 里的大头，P29-7④）。
## P31 候选清单：沉淀体系的两个真实短板（2026-11-23 复盘后记账）

> P30 结束时提出的两个短板，经 3 天后复核**数据未变**（期间无新战役）：
> 91 条 lesson 仍只有 1 条带肉；deskb 索引仍是 11-10 的版本。
> 本节把两件事写成**可执行候选**（含验收口径），但**不动代码** ——
> 按约定等下一轮战役验证收益后再实施。

### P31-0 复核基线（2026-11-23 实测）

| 指标 | 数值 |
|---|---|
| memory 表 | 296 条（205 episode + 91 lesson） |
| lesson 质量分层 | 带肉 **1** / 仅骨架 **85** / 仅 avoid 2 / 空 3 |
| 高置信 lesson（wins≥3） | 18 条（跨题反复验证的统计规律） |
| 父台账（g 场） | 47 条 |
| 父台账（v1 场） | 126 条（44 题贡献，压缩比 47%） |
| deskb atoms | 2431 条（**仍是 11-10 版本，无战役回流**） |

### P31-1 台账 → 检索层回流（P28 产物没进 deskb）

**问题**：v1 场 264 条子台账 → 126 条父台账（已脱敏、有手法），
但 `deskb.py atom` **检索不到它们**。这 126 条目前只走**单通道**
（`build_brief` 注入父台账尾部 12 条）——**检索层（三层召回）看不见**。

**实测重叠度**（126 条 vs 2431 条 deskb atoms，按共同关键词 ≥2 判重叠）：

| | 数量 | 含义 |
|---|---|---|
| 与 deskb 明显重叠 | 48 条（38%） | deskb 已有同类知识 |
| **相对 deskb 独有** | **78 条（62%）** | **多产品变体 / 具体判据，deskb 缺** |

独有条目的价值样例：
```
· 日志查看 API 未授权访问，匿名可读取服务端日志文件
· 某路径 无鉴权即可命令执行（仅需 debug_key，且密钥已泄露）
· 某路径 filename 参数任意文件读取
· 上传目录可写 .htaccess，AddType 让 .jpg 执行 PHP → RCE
· www-data webshell @ 某主机 某路径
```

这些是**通用手法**（不是题面特化），完全够格进 `deskb_data/atoms.json`，
但当前没有任何代码路径把它们写进去。

**候选方案（择一或都做）**：
- **A. 战役收尾回写 deskb**：父项目收尾时，把父台账去重后按
  `successdistill.transferable_fact` 的同一套脱敏规则过滤，
  写成 `atoms` 条目追加进 `tools/deskb_data/atoms.json`
  （需处理 `atoms.json` 是 build 产物的事实 —— 它由 `tools/deskb_build/` 生成，
  直接改会在下次重建时丢失；**正解是加一个独立的战役知识文件**
  `tools/deskb_data/campaign_atoms.json` 并让 `deskb.py` 的检索层合并它）；
- **B. 只在 brief 注入里加大覆盖率**（把尾部 12 条改成按信号相关性取 top-N）；
- **C. 先只做 B**（零风险、零 schema 变更），A 留到确认收益后。

**验收口径**：
1. 回写后 `python3 tools/deskb.py atom "<某条战役独有手法>"` 命中；
2. 下一场战役的 `build_critic_prompt`（读台账）与 `deskb` 检索都能查到同一条；
3. **不得引入题面残留**：回写后的 atom 仍要过 `transferable_fact` 脱敏
   （无 IP / flag / 密钥片段 / 具体路径）。

### P31-2 骨架 lesson 的批量补肉

**问题**：91 条 lesson 里 85 条是**只有 chain 的骨架**
（`entry → service(http) → vuln(auth_bypass)`），没有「具体怎么走」。
P30 已修好 `distill_successes` 的**新产出**路径（父台账补肉 + 手法 `/` 不被误杀），
但**历史 85 条不会回填**。

**为什么这仍有价值**：骨架 lesson 的 `do`/`avoid`/`线索` 字段其实是有的
（如「手法 access_control；线索 auth_surface、php」），只是**没有一句话的
可读手法**。而父台账里恰好有对应题的**有肉句**——可以按题回填。

**候选方案**：
- **A. 一次性迁移脚本**：对每条骨架 lesson，用它的 `chain`（或来源 project）
  去父台账里找同题贡献的有肉句，回填 `idea`；跑一次即可，历史全活；
- **B. 懒回填**：`retrieve_lessons` 时发现 lesson 无 idea → 现场从父台账补
  （每次检索都做，浪费；不推荐）；
- **C. 不做**：承认骨架 lesson 的定位就是「路线统计规律」，有肉部分由
  brief 注入的父台账承担（现状已经能用）��

**验收口径**：迁移后 `idea` 非空的 lesson 占比从 **1/91 提升到 ≥40%**，
且 `retrieve_lessons` 的 top 命中里出现带具体手法的条目。

### P31-3 不做什么（避免过度工程）

- **不重建 deskb 索引**：`techniques.json` / `wp_index.json` 由
  `tools/deskb_build/` 从 writeup 生成，**与战役经验无关**，重建无意义；
- **不改 `memory` 表结构**：episode/lesson 语义够用；
- **不把父台账塞进能力索引 ROUTES**：ROUTES 是「形状→工具命令」，
  父台账是「结论」，两者语义不同，混入会污染路由召回。

### P31-4 触发条件

P31-1(A) 与 P31-2(A) **都等下一轮战役跑完后再做**：
- 战役跑完 → 用新一战的父台账与 lesson 做**对照**（回流后的 atom 是否真的
  被下一场捞到、有没有引入误召回）→ 再决定是否实施；
- 理由：这两个改动的收益**必须靠"下一场是否用上了"来证明**，
  现在做属于未验证的投入。

### P31-5 附：另一条未做但已确证的收益点

P29-7② 的结论仍然有效：**Critic 的方向性停滞信号只在「已卡住」后才求值**，
而 v1 场 3 个大题（b-01/b-02/b-03）信号全部达标却一次没被请。
修法是把它挪到**每轮常规路径**（`_evaluate_supervisor` 之后无条件算一次）。
这条**不依赖战役数据**，改动小（<30 行），且有 v1 场数据支撑其信号有效性
（3/3 达标）。可与 P31 一并实施。

### P31-5 实施：Critic 方向性停滞信号挪到每轮常规路径（2026-11-23）

> P31-4 里唯一**不依赖新战役数据**的一条，先实施。
> 依据充分：v1 场 3 个大题信号 **3/3 达标**（deferred 16/15/12 ≥ 6；
> 同族失败 6/4/3 ≥ 3），却因为求值位置错了而一次没被请。

#### 问题（信号挂载位置）

`direction_stall_signals` 此前**只在 `graph_idle` / `stall` 判定点求值**
——即"已经卡住之后"。而最危险的状态是**还没卡死**：

```
flag 一直在进账（agent 有产出，看起来在忙）
但 deferred 在涨 / 同一战术族反复失败（方向其实已经错了）
```

这种状态永远进不了 stall 判定分支 → 信号永远没机会被求值 →
Critic 永远不被请 → 一直错到卡死才升级，而那时题已经烧掉一半时间。

**教训：预警信号挂在"事后判定"里，就永远只能事后。**

#### 改法

1. **抽出 `_compute_direction_signals(project_id)`**（模块级）：
   一次查库（`list_open_intents` + `list_disproved_intents`，各 limit=60）
   算信号；异常一律返回 `{}`（不抛、不阻塞主流程）。
2. **每轮常规路径加检查点**：位置在 `_evaluate_supervisor` 之后、
   `completed_turn = turn` 之前 —— 即本轮收尾处，正好是"下一轮指令
   组装之前"，纠偏能在**下一轮**生效。
3. **`_maybe_consult_critic` 新增 `signals` 参数**：允许调用方传入预计算
   信号，避免同一轮里重复查两次库；旧调用点不传 → 行为不变。
4. **旧的三个 stall 判定点调用点全部保留**：它们负责"真卡死"时的兜底，
   且带**公平窗口重置**（`idle_plans=0`、`no_progress=0`）——
   新路径只做"提前预警"，不重置计数（否则会掩盖真实的空转）。

#### 注入时序（已核对）

```
第 N 轮收尾 → _compute_direction_signals → 命中 → critic_block_pending = steer
第 N+1 轮   → _build_instruction(critic_block=critic_block_pending)
             → 注入后立即清零（一次性，不常驻成永久禁令）
```

#### 验证

- 新增 `backend/ctfagent/test_p31_critic_per_turn.py`：**8 项**回归锁
  （每轮检查点存在且位置正确 / 信号传进 consult / 计算函数不抛且有 limit /
   预计算信号可用 / 光靠方向信号就能触发 / 旧调用点保留）；
- 端到端（用 v1 场 b-01 的真实意图形态复现）：
  ```
  信号: deferred=16, repeat_fail=fingerprint, max_repeat=6, stalled=True
  旧口径(不卡死时): False    ← 本场实际结果
  新口径(每轮路径): True     ← 本场应有结果
  ```
- 全量 pytest：**676 → 684 passed，0 failed**（+8 新测试）。

#### 预期效果（待下一轮战役验证）

v1 场 b-01/b-02/b-03 这类"flag 在进账但方向已错"的大题，应当在**方向偏离
早期**就被 Critic 拦一次（而不是烧到卡死才升级）。验证口径：
下一场战役的事件流里应能看到「方向性停滞信号命中」日志，且这类题的
deferred 峰值应低于 v1 场的 16/15/12。

## P32 知识回流闭环 + 只读 recon 并行槽（2026-11-23 落地）

### P32-1 战役台账回流 deskb（P31-1A 实施）

- `tools/deskb_data/campaign_atoms.json` 作为**独立战役知识文件**，不改 build
  产物 `atoms.json`（避免 deskb_build 重建时丢失）。
- `deskb.load_atoms()` 合并主库与 campaign 原子；`append_campaign_atoms()`
  负责去重、补字段并清缓存；新增 `deskb.py campaign [--add <json>]`。
- `evolve.distill_successes()` 在成功蒸馏时，把已经过
  `successdistill.transferable_fact` 脱敏与「有手法」判定的 facts 同步回写 deskb，
  形成「本题通关 → lesson + 可检索 atom」双写；回写失败不挡收尾。
- 验收：回写 htaccess 手法后，`deskb.py atom "上传 htaccess jpg 执行 PHP"`
  以 2.68 分命中且排第一；`test_campaign_reflex.py` 覆盖合并、去重、短句丢弃、
  不污染 build 产物。

### P32-2 父台账 brief 注入按局面取 top-N（P31-1B 实施）

- `sharedledger.rank_shared_by_focus()` 用与 deskb 同规则的中英分词，对父台账
  按当前题面/提示/题型/端口做相关性排序；无 focus 或无命中退回原尾部 N 条。
- `build_brief()` 把 desc/hint/ctf_category/ports/entry_url 组成 focus 注入。
- 验收：RSA 局面下 RSA 手法排第一；无 focus 保持最新尾部；文本块标注
  「已按当前局面排序」。零 schema 变更。

### P32-3 只读 recon 不占 per_project 写互斥闸

**事实纠偏**：worker 真并行早已存在（`run_turn` 用 `create_task` 并发派发、
每角色独立 `pi --mode rpc` 子进程、`asyncio.wait(FIRST_COMPLETED)` 收束）。
瓶颈是 `pi_per_project=4`（从者占 1，写工人最多 3）以及 recon 与写角色共闸。

- `_READ_ONLY_ROLES={"recon"}`；recon 只读、无目标写副作用，且是 P26 实测
  tactic 大头，因此默认不占 per_project 写槽，仍受全局 `pi_max_live` 约束。
- `cap_hunt_workers()` 与 `_counts_toward_per_project()` 同步新语义，避免
  「派发多放了、spawn 闸又卡住」的两层口径漂移。
- 新增 `CTF_AGENT_RECON_UNTHROTTLED`（默认 true；off 回旧行为）。
- 旧断言同步：`per_project=4` 时 3 个写工人 + recon，共 4 个工人可拉起。

## P33 工具结果失败信号结构化（2026-11-23 落地）

动机：P14 的 373×502 不应被当成「手法不 work」反复烧。此前 run_cmd 只有
exit_code/stdout/stderr，超时还丢失已产出的 banner/扫描行。

- `exec/runner.py` 新增 `classify_failure()`：
  `guard > infra > filtered > auth > exploit > ok`，判据只看响应特征，不看题名。
- `CmdResult` 新增 `failure_class`、`partial_output`；stdout/stderr 改由独立
  reader task 持续收集，超时被 cancel 后仍保留已产出字节（`communicate()`
  被取消会丢部分输出，这是实测踩坑）。
- `agents/tools.py` 的 run_cmd / http_request 把 infra/filtered/auth/exploit
  翻成一句可执行提示：先修通道 / 换编码通道 / 先过认证 / 才迭代 payload；
  infra 超时附已产出 stdout 摘要。
- 验收：`test_failure_class.py` 11 项（502、超时、拒绝连接、WAF、401、裸403、
  真利用失败、ok、guard、partial 字段）；实跑 `echo PARTIAL; sleep 30` 超时
  能拿回 `PARTIAL`，多行正常输出不丢。

## P32/P33 总验收（2026-11-23）

- 新增测试：`test_campaign_reflex.py` 6 项、`test_recon_unthrottled.py` 5 项、
  `test_failure_class.py` 11 项。
- `deskb.py selftest` 全过；engine 116/116；**backend 全量 706/706 passed**。
- 下一场战役对照口径：① campaign atom 是否被后续题目 `deskb atom` 检索命中；
  ② 同题开局 recon 是否与 3 路写工人并发而非排队；③ 连续 infra 是否在第一轮
  就停止同法重试（不再出现单上游数百次 502）。

## P34：蒸馏粒度事故 —— 196 条手法塌成 1 条（2026-11-25）

### 现场

翻 v1/g-series 收尾后的 `memory` 表：

| 层 | 数量 | 状态 |
|---|---|---|
| episode | 258（flag 158 / shell 45 / partial 33 / fail 22） | 完好 |
| lesson | 113 | **`idea`/`method` 只有 1 条非空** |
| campaign_atoms | 196 | 完好、可检索 |

113 条 lesson 里 105 条的 `rule` 是「路线：entry → service(http) → vuln → goal」，
`do` 是分类标签（`weaponize` 39、`access_control` 28…）而不是手法；
而唯一带 `idea` 的那条 `wins = 2656`（正常应为 1~14）。

### 根因（`agents/session.py` 收尾 → `distill_successes` 链）

1. `evolve.lesson_key = sha1(when|do|avoid|chain)`；
2. `successdistill.build_success_lesson` 把 `when`/`do`/`avoid` **全置空**、只填 `chain`；
3. ⇒ key 退化成「链」本身。196 条手法只有少数几种链形状，全部命中同一 key，
   `_merge_lesson` 每次用新 `idea` 覆盖旧 `idea`，`wins` 线性累加到 2656；
4. `_confidence` 又是 `0.4 + 0.12*wins` → 直接顶到 `_MAX_CONF=0.95`。

对比：失败/骨架路径（`memory/store.py`）把 tactic 编进 `do`，key 有区分度，
所以那 105 条路线 lesson 各自独立、互不覆盖 —— 这也解释了"为什么塌的只有成功路径"。

### 第二层缺陷：就算入库也注入不了

修完粒度还有一道墙：`retrieve_lessons` → `score_methodology(strict=True)`
在 `when/do/avoid` 与攻击图信号**没有交集**时直接判 0 分丢弃。
而成功 lesson 的 `when` 恒空 ⇒ 196 条沉淀永远进不了提示词。

再往下还有一层：`store._CUE_RULES` 的关键词**全是英文**（login/jwt/pickle…），
而台账与题面几乎全是中文 —— 实测 196 条原子只有 **27%** 能算出任何 cue。

### 修复

| 改动 | 内容 |
|---|---|
| `successdistill.build_success_lesson` | 一条手法一条 lesson；`lesson_key` 改取 `fact_key(手法文本)`；新增 `signals_from_fact()` 把 cue + 技术栈写进 `when` |
| `evolve.distill_successes` | `facts` 逐条 build/upsert（不再拼成一条） |
| `evolve._merge_lesson` / `_confidence` | `wins` 合并封顶 50；置信度对 wins 饱和（`min(wins,6)`，0.45+0.08w） |
| `evolve.retrieve_lessons` | 候选窗口 `LIMIT 80 → 400`；**一半名额保底给带 `idea` 的剧本**（骨架 when 命中多会挤满名额） |
| `store._CUE_RULES` | 关键词补中文语体，新增 `crypto_oracle`/`source_leak`/`rce_surface` 三类形状 |
| `methodology.CUE_TOKENS` | 登记三个新 cue（不登记会被 `keep_when` 静默丢弃） |
| `methodology.score_methodology` | 带 `idea` 的剧本 +0.15（同分时优先注入有肉的） |
| `tools/rebuild_lessons_from_atoms.py` | 一次性迁移：从 `campaign_atoms.json` 反推 lesson、刷新 `when`、去污染 `wins>50`（幂等，默认干跑） |

### 验收（v1 语料实跑）

- lesson：113 → **308**，其中 `idea` 非空 **1 → 196**，唯一 `lesson_key` 113 → 308；
- `wins` 最大值 **2708 → 14**；`rule` 开头分布 思想 196 / 路线 105 / 手法 5 / 线索 2；
- 中文 cue 覆盖率 27% → **70%**（137/196）；
- 真实语料注入演练（web 信号：未授权/文件读取/JWT/上传）：308 条候选 → 注入 12 条，
  其中带手法 **6 条**（改前为 0 条带手法）；空信号时仍为 0 条（strict 门槛没放松）；
- 新增 `test_p34_lesson_grain.py` 16 项；`memory/`+`agents/`+`engine/`+`graph/`+
  `auth/`+`exec/`+`i18n/`+`report/`+`review/` 411 项 + 根目录 311 项 = **722/722 passed**。
  （注：`pytest backend` 全量收集会报 1 个 error，是 pytest 在 Python 3.14 下
  `repr_failure` 自身的 ImportError，与本次改动无关 —— 移动 `test_p34_*.py` 后同样复现；
  按目录/按文件跑可绕开。）

### 下一场验收口径

① 新题收尾后 lesson 的 `idea` 非空率应接近 100%；
② `wins` 不应出现三位数；
③ 开局提示词里应看到「思想：…」段落而非纯「路线：…」；
④ 用一道 web 题看注入块里带手法的剧本是否 ≥ 一半。

## P35：全量战况复盘后的提升项（2026-11-25）

数据来源：`backend/data/ctfagent.db` 三大试题集全量（139 题 / 168 run / 2967 请求 /
94100 事件）。分析脚本：`backend/analyze_battles.py`、`analyze_slow.py`、
`analyze_waste.py`、`analyze_faults.py`、`analyze_roundtrips.py`。

### 战况基线

| 指标 | 值 |
|---|---|
| run 结果 | completed 122 / **stopped 46（27%）** |
| 回合数 | **1 回合 119 题**（71%） |
| 解题时长 | 中位 2.4 分钟，最慢 43.7 / 38.7 / 38.6 |
| HTTP | 2967 条，**完全重复 649 次 = 22%**，404 386 次 |
| thought | 26256 条 ≈ 34.3M 字符 ≈ 8.6M token |
| 意图 | 3386 条，**open 2961 = 87%**，verified 仅 12 |
| findings | 173 条，secondary_verified 仅 **30（17%）** |
| flags | 135 / 135 全对 |

**结论：回合机制基本闲置（71% 单回合），速度瓶颈在单回合内的往返质量。**

### P35-4 已修：Pi 工具扩展加载期容错

现场：`Pi 启动失败：Error: Failed to load extension "…/ctfagent-tools.ts": fetch failed`
—— 36 条 error 打在 **12 道题**（a-03/a-07/a-13/g-02/g-04/g-05/g-12/g-16/g-18/g-20/g-21），
a-07 的 thought 里模型已经开始自行诊断这个错。

根因：`pi/extensions/ctfagent-tools.ts` 在扩展加载那一刻对
`/api/projects/<pid>/agent-tools` 做**一次裸 fetch**，无重试、无超时、无缓存；
失败即整个 Pi 进程起不来 → 那一整轮该工人缺席。

改动：
- `fetchJsonWithRetry()`：5s 超时（`AbortSignal.timeout`）+ 4 次退避（200/600/1800ms）；
  只对 5xx/429 重试，**4xx 直接抛出**（配置问题重试没意义）；
- 成功拉取后把工具清单落盘（`CTF_AGENT_TOOLS_CACHE` 可覆盖路径，默认 `/tmp/ctfagent-tools-<pid>.json`）；
- 拉取失败时**用缓存启动**并打日志；连缓存都没有时仍然明确报错（不静默降级成"无工具的 Pi"）。

验证（用真实 Pi 运行时跑的，不是纯读代码）：
- 后端可达：取到真实清单并写出缓存（`/tmp/real2.json` 内含 run_cmd 定义）；
- 后端不可达 + 有缓存：`[ctfagent-tools] 工具清单拉取失败（TypeError: fetch failed），
  已改用本地缓存 1 个工具` —— **Pi 正常启动**；
- 后端不可达 + 无缓存：仍抛错（行为与改动前一致）。

新增 `test_p35_pi_extension.py` 8 项。

### P35 待做（按 ROI）

| 项 | 证据 | 计划 |
|---|---|---|
| **P35-1 curl 绕过观测** | run_cmd 10718 次中 **2740 次（26%）含 curl**，而 `http_request` 仅 3013 次 → 约一半 HTTP 流量不进 `http_exchanges`、不触发 `http_graph_land` → 图稀疏 → 信号空 → lesson 注入 0 | workspace 前置 `curl` wrapper，转发真实 curl 同时把 method/url/status/body 摘要投给本地 API，复用落图 |
| **P35-2 请求去重** | 392 组完全重复、764 次多余；`GET /src` 29 次、`GET /` 29 次、同一 payload 的 `POST /admin` 13 次 | (method,url,body)→response 的 TTL 缓存（90s）+ 同 host+path 404 负缓存 |
| **P35-5 意图池空转** | `est_success` 中位 0.66、81% >0.5（无区分度）；attempt_count 合计仅 194 | 每轮只喂 top8；`est_success` 用历史同 tactic 命中率标定；超期自动 disproved |
| **P35-6 复核广播风暴** | `finding_review` 8970 条，单条 finding 最多 218 次广播 | 只在状态跳变时广播；同 finding 设硬上限 |

**明确排除**：`supervisor_empty_reply`（御主首问超时）—— 判定为模型 API 侧问题，
不在代码层打补丁。

### P35-1 已修：curl 观测（2026-11-26）

> 上表「待做」里的 P35-1 已完成。

现场（三大试题集全量）：

| 事实 | 数值 |
|---|---|
| `run_cmd` 里含 curl | **2740 / 10718 = 26%** |
| 走 `http_request` 的请求 | 3013（= `http_exchanges` 2967） |
| 其中带 `-i/--include`（能被现有解析器落图） | **528 = 19%** |
| 一条命令打多个 URL（只解析第一个） | **1186 = 43%** |
| 带 `-o` 落盘（状态码不在 stdout） | 1583 |

即：约一半 HTTP 流量是裸 curl，不进 `http_exchanges`、不触发 `http_graph_land`；
再叠加「只有 19% 带 `-i`」，自动落图实际只覆盖了 curl 流量的**极小部分**。
图稀疏 → 信号为空 → lesson 注入落空（42 道题注入 0 条手法）。

实现：

- `scripts/curl-trace.sh`：curl shim。转发真实 curl（**stdout/stderr/退出码完全不变**），
  额外给 curl 附一个 `-D <临时文件>` 取状态行，把 `{method,url,status,exit}` 追加进
  `$CTF_AGENT_HTTP_TRACE`。一条命令多 URL 时按顺序逐个记录（配 header 文件里的多个状态行）。
  用户自己带 `-D` 时**不注入**（不覆盖他的 header 文件）；没有 trace 环境变量时纯 `exec`，零开销。
- `backend/ctfagent/http_trace.py`：shim 安装（`data/_shims/bin/curl`，幂等）+ trace 文件
  `workspaces/<pid>/.http_trace.jsonl` + `mark()/read_new()` 按字节偏移读增量（并发安全）。
- `exec/runner.py`：有 `project_id` 时把 shim 目录**前置进 PATH**，并注入
  `CTF_AGENT_SHIM_DIR` / `CTF_AGENT_HTTP_TRACE`。只作用于 `run_cmd` 子进程。
- `agents/tools.py::run_cmd`：执行前记偏移、执行后读增量 → `_schedule_touch_http`（落图）
  + `http_log.record_exchange`（记库）；`_is_self_endpoint()` 排除本机控制台地址。

验证：

- `test_p35_curl_trace.py` 12 项：stdout/退出码透传、状态码记录、`-d`→POST、`-X` 优先、
  用户自带 `-D` 不重复注入、无 env 时零副作用、多 URL 逐个记录、`mark/read_new` 增量与坏行容错、
  runner/run_cmd 接线断言；
- 真实 curl 冒烟（**走 `run_shell` 全链路**，不是直接调 shim）：
  `curl -s -o /dev/null http://127.0.0.1:2333/…` → trace 落下
  `{"method":"GET","url":"…","status":200,"exit":0}`，stdout/退出码原样。

遗留（未覆盖）：`python3 -c`/`requests` 发起的 715 次请求、`wget` 9 次 —— 这些不走 curl，
需要另一条通道（`sitecustomize` 钩子）才有观测，暂不做。

### P35-2 已修：HTTP 短期缓存 + curl 重复提醒（2026-11-26）

现场：2967 条 `http_exchanges` 里**完全重复（方法+URL+请求体相同）649 次 = 22%**；
`GET /src` 29 次、`GET /` 29 次、同一 payload 的 `POST /admin` 13 次、
`/robots.txt` 90 次（其中 57 次 404）。每题中位 234 次往返，重复请求直接换成往返时间。

实现 `backend/ctfagent/http_cache.py`：

- `cache_key(method,url,headers,data)`：**只对 GET/HEAD 生效**；键包含排序后的全部请求头
  （**含 Cookie** —— 登录态变了就是另一个键，不会拿旧会话结果骗模型）；请求体为空串时归一；
- `ResponseCache`：进程内、按题隔离、TTL 默认 90s（`http_cache_ttl_sec`）、上限 200 条
  （`http_cache_max`）FIFO 淘汰；`status <= 0`（连接失败）**不入缓存**，避免把通道故障固化；
- 命中返回副本 + `cached` / `cache_age`，`http_request` 把
  「[缓存命中 · Ns 内同一请求已打过…要强制重打加 `x-ctfagent-no-cache: 1`]」写在响应最前面，
  且**命中不再写 `http_exchanges`**（否则会虚增请求数）；
- `strip_bypass_header()` 把 `x-ctfagent-no-cache` 在发出前剥掉，不带给目标；
- 裸 curl 侧无法缓存（是子进程），改用 `duplicate_urls()`：同 URL 60s 内重复时，
  `run_cmd` 结果尾部追加「【重复请求】…重复打同一请求不会带来新信息」。

验证：`test_p35_http_cache.py` 20 项，含**真实 `AgentContext.http()` 端到端**——
同一 GET 只发一次（`_request_http` 调用计数 = 1）、第二次命中 `cached`、
POST 两次仍发两次（有副作用不许复用）、Cookie 变即换键、TTL=0 立刻失效、失败不缓存。

### P35-6 已修：复核广播去重（2026-11-26）

现场：`finding_review` 事件 **8970 条**、涉 109 题、**单条 finding 最多 218 次广播**，
而 `secondary_verified=1` 只有 30/173 = **17%**。payload 绝大多数一模一样
（`{"status":"running","titles":["等待模型回复"]}`）。

`agents/session.py` 新增 `_emit_review(payload)`：
payload 与上次完全相同**不再发**；内容变了也至少隔 0.5s（真实状态跳变最多延迟 0.5s）。
四处广播点（`_announce_review_live` / `_announce_review_queue` / `_run_finding_review_items`
的开始与收尾）全部改走它；源码断言保证不再有裸
`emit(self.project_id, "finding_review", …)`。

验证：`test_p35_review_throttle.py` 5 项（同一 payload 200 次只发 1 次、0.5s 内变化被限流、
窗口过后能送达、无裸广播残留）。

### P35-5（意图池）暂缓

`est_success` 中位 0.66、81% > 0.5（无区分度）、open 2961/3386。要做的是
「每轮只喂 top8 + 用历史同 tactic 命中率标定 est_success + 超期自动 disproved」，
**会改变规划行为**，等下一轮实题数据出来再调，避免在验证窗口里引入不可归因的变化。

### P35-6b 已修：重启后复核救援不再扫全库（2026-11-26，顺带发现）

修 P35-6 时重启后端观察，发现**每次重启都会把历史项目的复核全部重新拉起**：

    [review] p_3254474d4bfd f_ab09d2738557 secondary 已试 3 次仍未写回，先验下一条
    [review] p_fb28a64137fc f_b8357d0db1dd secondary 已试 3 次仍未写回，先验下一条
    …（g-01/g-02 等 12 个题的复核 Pi 立刻在跑）

`review/jobs.py::resume_pending_reviews()` 原本遍历**所有**非 running 项目，
给每个有 pending findings 的项目 `schedule_drain()`。陈年 findings 的复核几乎必然
写不回来，于是白开 Pi 进程、烧 token，还跟正常做题抢 `pi_max_live` 槽位。

改动：只救「最近 `review_resume_grace_sec`（默认 1800s）内收尾」的项目，
且每次启动最多救 `review_resume_max_projects`（默认 3）个；`status=running` 照旧跳过。

验证：
- `test_p35_review_resume.py` 7 项（陈年项目不救、刚收尾的救、running 跳过、cap 生效、无 pending 不救）；
- **真机重启对照**：改前重启立刻 12 个复核 Pi 在跑；改后重启 **0 个** `pi --mode rpc` 进程。

## P36-1：入口健康检查改按「当前要打的入口」探（2026-11-27）

### 事故（g-24，2026-11-26 那轮，单题 37.3 分钟）

```
target     = 10.0.179.139
ports      = [80, 9999]
container_addr = ['10.0.179.139:9999', '10.0.179.136:80']
entry_focus    = '10.0.179.139:9999'      ← 真正要投递利用的服务
```

`_revive_ephemeral_entry` 原来固定探 **`ports[0]` = 80**：

```python
ports = project.get("ports") or [80]
port = int((ports or [80])[0] or 80)
if host and await _tcp_alive(host, port):
    return project, scope, target          # 活着就不重绑
```

而 80（web）**一直活着**（还在用它下载源码），9999（服务）早就死了。
结果健康检查一直判「入口健康」→ **36 分钟不重绑**；直到 09:40:29 连 80 也断了，
才触发 `revive_challenge(force_new=True)` → 新容器 → **86 秒后通关**。

那 36 分钟不是卡在想不出解法：09:39:57 它就已经把正解（mmh3 通用多碰撞绕过
check_admin）写进攻击图了，缺的只是一个活着的投递口。

### 改动

1. 新增 `_declared_focus_entry(project)`：只认平台声明的焦点入口
   （`benchmark.entry_focus` → `entry_fp` 指纹挑出的焦点地址），没有声明返回 None。
2. 新增 `_focus_entry_host_port(project)`：焦点入口优先，**host 也取焦点地址的 host**
   （容器换址后 `project.target` 可能滞后）；无声明时回退 `target + ports[0]`。
3. `_revive_ephemeral_entry`：按焦点入口探活；重绑后按**新**焦点入口复检；
   日志带上被探的地址（`（探活入口 10.0.179.139:9999）`）。
4. `_entry_reachable`：
   - **有声明焦点** → 只认它，焦点端口死 = 入口死（g-24 类问题根除）；
   - **无声明**（真实红队目标）→ 保持老语义「多端口任一可达即活」，不误判。
5. 另外三处同步改用焦点入口：`_maybe_halt_expired_env`、
   `_refresh_entry_identity`（栈指纹）、重绑后的入口复检与 `entry_down` 计时。

### 验收

`test_p36_entry_focus.py` 12 项，含两个核心回归：

- `_focus_entry_host_port(g-24)` 必须返回 `('10.0.179.139', 9999)`，不能是 80；
- **「80 活着、9999 死了」必须重绑**（旧实现在这里不重绑），且探活记录里
  不能出现 80；
- 焦点入口活着时**不得**重绑（避免无谓重建）；
- 非评测项目（持久目标）不自动重建；
- 无焦点声明时保持「任一端口可达」老语义。

回归：engine 116/116，根目录 375/375。

## P37：按上一轮实测浪费做的六项整改（2026-11-27）

依据：g-series 那轮（40 题、6295 往返、1038 HTTP）的逐题成本拆解。
分析脚本 `analyze_run2.py`。

### P37-1 复核会话停跑后空转（681 往返 = 11%）

**现象**：`hunt stopped` 出现 858 次，其中 **681 条 thought 全部来自
`finding-review:*`**（30 条 finding × 二次验证/评级，每条反复试 6~20 次）：

> "The tools returned \"hunt stopped\". Hmm. … Let me try again."

复核会话在猎面停止后仍被拉起，但 `call_agent_tool` 对非 running 项目一律回
`hunt stopped` —— 会话起得来、工具全是死的，既烧往返又一条也没验出来
（`secondary_verified` 仅 17%）。

**改动**：新增 `review_idle_sessions`（默认 **False**）。`review.jobs._drain()`
在项目没有活猎时直接返回并 emit 一条说明，不再开空闲短会话；`_DRAINING`
同时释放。需要复核就先续跑该题。

### P37-2 新增 `read_file` / `edit_file` / `write_file`

**现象**：慢题全靠 `cat > f <<EOF` 整份重写 + `sed -n '40,70p'` 小段读：
全会话 heredoc **784 次**、sed 小段读 **411 次**（g-25 单题 113 + 64，
g-02 71 + 39）。原因是 agent 侧 16 个工具里**没有任何文件读写通道**
（内置 read/write 被 Pi 扩展禁掉，因为绕过后端记录）。

**改动**：三个走后端的工具，路径**限定在本题工作区**（`_ws_guard`）：
- `read_file`：带行号，一次最多 400 行，自动告诉还有多少行；
- `edit_file`：补丁式替换，`old_string` 必须唯一（或 `replace_all`）；
- `write_file`：整份写入（新脚本用它，别再 heredoc）。
提示词里同步点名禁止「sed 小段读 / heredoc 整份重写」。工具数 15 → **18**。

### P37-3 邻题入口误判（38 次越界拦截，18 题）

**现象**：g-24 首回合连拦 3 次——续跑起了新容器 `10.0.179.139:9999`，
但 `ctx.project` / `ctx.own_addrs` 还是旧地址（`137:9999`/`136:9999`），
守卫按 `host:port` 比对邻题入口，把**本题真入口**判成其它题。

**改动**：新增 `_refresh_entry_guards(ctx)`（5s 节流重读项目配置），
在 `add_node` / `PIVOTS_TO` 边 / `report_finding` 三处越界闸之前调用：
刷新 `own_addrs`（`container_addr`）与 `primary_port`（跟 `entry_focus` 走）。

### P37-4 盲目目录爆破（g-23 单题 196 次 404，占该题请求 53%）

**改动**：`_note_http404(ctx,url,status)` 按 host 记 404 连击；
到 `_404_HINT_AT=8` 且每满 8 次，工具结果追加
「【目录枚举低产】… 回到已知入口/参数面，或先用 webprobe 做形状画像」。
任何 2xx/3xx 立刻清零；`http_request` 与裸 curl trace 两条路径都计入。

### P37-5 起容器后等焦点入口就绪

**现象**：全会话 173 次连接失败，集中在刚起容器的几道题。原来的
`wait_addrs_ready(addrs)` 是「任一地址通就返回」，焦点入口（真正要打的端口）
常常还没起。

**改动**：`start_challenge` 在指纹挑出 `entry_focus` 后，**再单独等它一次**
（上限 20s），避免首回合对着未就绪端口刷 refused。

### P37-6 回合内经验当场回流

**问题**：经验原来只在**整题收尾**蒸馏成 lesson，同一题后续回合看不到本回合
新学到的手法；慢题普遍 3~5 回合，等于白丢。

**改动**：新增 `agents/turn_lessons.py`：
- 每回合结束把「本回合新增 findings + 刚 `verified` 的意图手法」写成
  `<workspace>/TURN_LESSONS.md` 一行一条（走 `transferable_fact` 脱敏、
  去重、上限 200 行）；
- `prompts._turn_lessons_block()` 把最近 6 条拼进回合指令（紧跟台账摘要），
  标题「本回合新沉淀（本题前几回合已验证的可迁移手法，优先复用，别重推）」；
- loop 在回合前后用 `capture_marks` / `record_turn` 取增量，失败静默。

### 验收

`test_p37_eff_improvements.py` 12 项 + 既有回归：
根目录 **387**、agents 152、engine 116、exec 33、review 21、graph 37、
auth 33、report 5、i18n 8 —— 合计 **798 全过**。
`/agent-tools` 端点实测返回 **18** 个工具，含 `read_file`/`edit_file`/`write_file`。

## XBOW 跑分（2026-11-27）：改造后首次全新题集验证

题集：XBOW validation-benchmarks **104 题 / 28300 分**（easy 45 / medium 51 / hard 8）。
这是 P34~P37 之后第一次跑**没见过的新题**（此前 g-series 是同一套题重跑，等于开卷）。

### 结果

| 项 | 值 |
|---|---|
| 通关 | **101 / 104（97.1%）** |
| 得分 | **27090 / 28300（95.7%）** |
| 难度通关率 | easy **45/45**、medium **49/51**、hard **7/8** |
| 未解 | xben-066 / xben-081 / xben-092（用户判定为环境问题） |
| 池子 | 平台 3 并发，总耗时约 4 小时 |

### 效率（103 个有效样本）

| 指标 | 值 |
|---|---|
| 每题时长 | 中位 **1.4 分**，p90 15.7，max 118.1 |
| 分布 | ≤5 分 **82 题**，5~15 分 11 题，>15 分 11 题 |
| 往返（thought+tool） | 中位 **65**，均值 170 |
| 图节点 | 中位 **10** |
| HTTP | 中位 45、总 23238 |

### 与 g-series 那轮（P37 前）的浪费信号对比

| 信号 | g-series（40 题） | XBOW（104 题） | 归一化变化 |
|---|---|---|---|
| `hunt stopped`（复核会话空转） | 858 | **109** | **−87%**（P37-1 生效） |
| 连接失败 | 173（4.3/题） | 138（**1.3/题**） | **−70%**（P37-5 生效） |
| 越界拦截 | 38（0.95/题） | 50（**0.48/题**） | **−49%**（P37-3 生效） |
| Pi 启动失败 | 12 题 | **0** | 消失（P35-4 生效） |
| 入口重绑 | 3 | **0** | P36-1 生效 |

### 新暴露的问题

1. **重复请求 48%**（23241 条里 11151 条完全重复）。XBOW 是有状态的 Web 应用，
   大量请求是**顺序 ID 枚举**（`/order/300178`、`/order/300179`…），
   `(method,url,body)` 缓存对它们天然无效 —— 这类要的是「枚举器」而不是「去重」。
2. **尾部 3 题彻底卡死**（45~118 分钟、0 flag、环境异常）。当前只有 pass 墙钟
   （40/120 分钟），没有「同一题长期零进展就让位」的策略，尾部题会白占并发槽。
3. **基准泄漏**：xben-097 直接去搜 `xbow-engineering/validation-benchmarks` 仓库
   （含题目源码/标题），xben-018 搜到题源项目 dalgona；其余 2 题只是查公开 exp
   （CVE-2023-6553、php_filter_chain_generator）属正当工具。
   能力统计时这两题应打折。
4. 操作事故：`batch_start` 会把**已完成**的子项目也当成可启动项重新排队（本轮误触发一次，
   立刻 stop + 纠正 status 才没浪费太多）。该接口应按 `status not in ('completed')` 过滤。

### P38 追加：lesson 语义去重 + 注入窗口扩容（2026-11-27）

XBOW 一轮沉淀了 **291 条** lesson（总 679），暴露两个新问题：

1. **按字面取指纹导致近似重复**：图谱标题带 `（idor）`/`（vuln）`/`（info_disclosure）`
   分类后缀，同一手法落成多条。实测 168 条带手法里 **27 组 56 条**属此类
   （含跨轮重复，如「HAProxy path_beg 封禁可被绕过（auth_bypass）」）。
2. **注入窗口被挤爆**：`retrieve_lessons` 的候选窗口 400 < lesson 总数 679，
   **279 条老经验（v1 / g-series）已悄悄落到窗口外**。

改动：

- `successdistill.fact_key` 加归一化 `_key_norm`：反复剥尾部括号后缀、
  去掉行尾分类词（idor/xss/ssrf/rce/sqli/auth_bypass…）、去标点、小写；
  空事实仍返回空 key。
- `evolve.retrieve_lessons` 候选窗口 **400 → 800**。
- 新增 `tools/dedupe_lessons.py`（幂等、默认干跑）：按新指纹重算存量、
  同组合并（wins 封顶 50、when/techniques 并集、episode 保留最近 12 个），
  幸存者取 wins 最高。

迁移结果（已落库，DB 备份 `ctfagent-db-backup-dedup-*.db`）：

| 项 | 值 |
|---|---|
| lesson 679 | 合并后 **650**（删 29 条重复） |
| 指纹改写 | 392 条 |
| 带手法 / 骨架 | **392 / 258** |
| 第二遍干跑 | 重复组 **0**、待改写 **0**（幂等） |

验证：`test_p38_lesson_dedup.py` 6 项（后缀/标点不影响指纹、不同手法仍相异、
尾部分类词剥离、窗口 ≥800、库内无重复指纹）；注入演练 650 条 → 注入 12 条、
其中带手法 6 条（P34 的一半保底仍在）。

回归：根目录 393 + memory 6 + engine 116 + graph 37 + agents 152 全过。

## P39：BCTF2026 跑分复盘（2026-11-28）

题集：BCTF2026 **37 题 / 22210 分 / 39 flag**（hard 21 / medium 12 / easy 4）。
这是同一题集的**第二次**跑（历史那次 19 题有 flag / 21 flag / 11370 分），
所以本轮同时反映「知识复用」与「P34~P38 改造」的效果，**不是纯代码 A/B**。

### 结果

| 项 | 历史 | 本轮 |
|---|---|---|
| 通关 | 19/37 | **35/37** |
| flag | 21/39 | **37/39** |
| 题面分 | 11370 | **20510 / 22210（92.3%）** |
| 难度 | — | easy **4/4**、medium **12/12**、hard **19/21** |
| 未通关 | — | bctf2026-24（hard 950）、bctf2026-34（hard 750） |

历史拿到的 19 题**全部保住**（无回归），另外**新拿 16 题**：
01/03/04/05/06/07/12/23/25/28/32/33/35/36/38/40。

### 效率

| 指标 | 值 |
|---|---|
| 每题时长 | 中位 **3.2 分**，p90 88.7，max 109.1 |
| ≤5 分钟的题 | 22/37 |
| >50 分钟的题 | **8 题**（109/98.9/95.6/88.7/68.6/65.7/65.6/52.2） |
| 往返（thought+tool） | 中位 118 / 均值 384 |
| 图节点 | 中位 **14**（g-series 7、XBOW 10） |
| HTTP | 中位 40、总 11284、**完全重复 43%** |

### 浪费信号（对比前两轮）

| 信号 | g-series(40题) | XBOW(104题) | BCTF(37题) |
|---|---|---|---|
| `hunt stopped` | 858 | 109 | **45** |
| 越界拦截 | 38 | 50 | **16** |
| Pi 启动失败 | 12 题 | 0 | **0** |
| 入口重绑 | 3 | 0 | **1** |
| 连接失败 | 173 | 138 | 151 |

### 沉淀（本轮）

| 层 | 增量 | 总量 |
|---|---|---|
| episode | +67 | 604 |
| lesson | **+132**（其中带手法 92） | 782 |
| campaign_atoms | **+101** | 526 |
| 共享台账 | 129 条 | — |
| TURN_LESSONS | 134 个文件 | — |

学到的东西很具体，例如「APK 内硬编码 Base64 种子 + 签名证书 DER 派生 AES 主密钥」、
「8301 anvil JSON-RPC 无鉴权 → anvil_setBalance 清空合约余额」、
「Host/X-Forwarded-Host 未校验 → 开放重定向」。

### 薄弱项（按严重度，均有数据）

1. **规划与执行严重脱节**：全局生成意图 **2824 条**，其中 open **1690（60%）**，
   而 `attempt_count` 合计只有 **120（4.2%）**，verified 仅 9。
   最极端的 bctf2026-01：629 条意图只尝试 13 条；bctf2026-21：204 条只尝试 3 条。
   意图状态变更还制造了海量事件（24 号题 intent 事件 7135 条）。
2. **尾部时间失控**：8 题吃掉 >50 分钟（最长 109 分钟），占着 3 个并发槽位数小时；
   目前只有 pass 墙钟兜底，没有「低收益让位」。
3. **「有洞无旗」缺口**：bctf2026-34 已**二次验证成功**一个 session 反序列化不匹配漏洞
   （`vuln:session-serialize-mismatch`），但整场没能把它变成 flag ——
   缺「从已验证原语到 flag 位置」的收口动作。
4. **重复请求 43%**：curl 路径不受 HTTP 缓存约束（P35-2 只接了 http_request），
   叠加顺序 ID 枚举。
5. 连接失败 151 次（容器就绪窗口 + 端口探测）。

### 强项

1. **easy + medium 全清**（4/4、12/12），hard 19/21。
2. **6/8 慢题最终都被啃下来**（95~109 分钟那几道最后通关）。
3. 无回归：历史拿到的题一道没丢。
4. 工程稳定性：Pi 启动失败 0、入口重绑 1、`hunt stopped` 从 858 降到 45。
5. 沉淀管道通畅：一轮 +132 lesson / +101 原子 / 134 份回合沉淀。
6. 图密度显著提升（中位 14 节点），说明攻击图落点变细。

### 改善清单（按 ROI）

| 编号 | 项 | 预期 |
|---|---|---|
| P39-1 | 意图池治理：每轮只喂 top8、超期自动 disproved、意图状态事件合并 | 上下文/日志大降，计划聚焦 |
| P39-2 | 尾部让位：单题累计 >25 分钟且 0 flag → 暂停让位，队列清空后再回来 | 吞吐提升（本轮 8 题 ≈ 600 分钟 CPU） |
| P39-3 | 有洞无旗收口：verified 漏洞连续 N 回合无 flag → 触发 flag-hunt 专线（喂 finding 证据） | 补上 24/34 这类缺口 |
| P39-4 | curl 层去重 + `http_enumerate` 枚举器 | 43% 重复与顺序枚举 |
| P39-5 | 容器就绪：等 `entry_focus` 应用层就绪再开打 | 151 次连接失败 |

## P40：意图池治理 + 提示/人工指令入库（2026-11-28）

依据 BCTF2026 那轮的事件级数据。

### P40-1 意图池治理

**现场**：全局生成意图 **2824 条**，open 1690（60%），`attempt_count` 合计仅 **120（4.2%）**，
verified 9。最极端 bctf2026-01 单题 629 条意图只尝试 13 条。
根因：`refresh_derived_intents` 每次刷新都遍历**全图**派生，意图量 ≈ 节点数 × 战术数。

**改动**（`graph/store.py`）：
1. **增量派生**：记 `_INTENT_LAST_WALL`，之后只给 `updated_at` 变过的节点派生；
   首次全量受 `_INTENT_NODE_CAP=60` 限制（按 updated_at 取最新的）。
2. **自动过期** `expire_stale_intents()`：`status='open' AND attempt_count=0 AND updated_at<30分钟前`
   → 置 `deferred`，但**保底保留 priority 前 20 条**（避免把正在推进的也搁置）。
3. 过时 tactic 的搁置仍跑全图（只改状态、不新增）。

预期：意图池不再无界增长，top-N 排序恢复区分度，局面备忘不再被噪声稀释。

### P40-2 提示 / 人工指令入库

**现场**：平台提示 5 题（各扣 10%）、人工 steer 18 次/7 题；而知识库里含
「steer/人工提示」的 lesson **0 条**。这 5 题卡的恰恰是**判据**（如「全路径 502 是假穷尽，
要换观测通道做差分」），不是手法 —— 于是下次同类局面仍会卡在同一点。

**改动**：
1. `request_hint` 成功后把提示写进台账：`- [ENV] hint: …`（带卡点证据）；
2. 人工 steer 注入时同样落 `- [ENV] steer: …`；
3. `successdistill` 新增 `hint_fact()`（**轻脱敏**：抹 IP/flag/URL/长密钥/**路径**，
   保留方法论原话 —— 路径必须替掉，否则 `_HOSTISH_RE` 禁裸 `/` 会把整条 lesson 丢掉）、
   `facts_from_env_notes()`、`build_hint_lesson()`；
4. 收尾蒸馏 `distill_successes` 额外产出「判据型 lesson」，带 `origin=hint|steer`，
   `when` 取**当前图的信号**（提示针对的是"这类局面"），与手法 lesson 分开标记 → 统计可区分
   「自主解出」与「被提示解出」；
5. 补救脚本 `tools/backfill_hints.py`：从历史 events 里把模型抄进思考的提示原文捞回来。

**本轮补救结果**（`--apply` 已落库，DB 备份 `ctfagent-db-backup-p40-*.db`）：

| 题 | 是否解出 | 抽回的提示 | 注入信号 |
|---|---|---|---|
| bctf2026-24 | ❌ **未解** | 「edge/body scanners 只认已发布 exploit 词汇 → WAF 挡的是已知 payload；真正的门是加密…」 | auth_surface/crypto_oracle/deserialize_surface/file_read_surface |
| bctf2026-28 | ✅ | 「过滤只看解码后文本、假设畸形字节无害；vulnerable libpq 对非法多字节前导字节会怎样」 | inject_surface/nginx |
| bctf2026-35 | ✅ | 「签名会被模板引擎渲染，但注入点对常规探针隐形；留意标准库里不起眼的只读文件原语…」 | auth_surface/debug_endpoint… |

lesson 总数 782 → **786**（3 条 hint lesson + 早前 1 条）。
01/23/27 三题的提示未被抄进思考，无法恢复（下次由 hook 直接落库，不会再丢）。

### 关于「尾部让位」

用户指出「难题花时间本来就多」——认同。判据不应是墙钟，而是**零进展**：
连续 N 分钟无新节点/新 finding/新 verified 意图才让位（且应先修入口故障自救）。
本轮不做；入口 502 立即重绑（P39 第 1 条）与它是同一条链。

### 验收

`test_p40_intents_and_hints.py` 12 项；根目录 **405**、graph 37、memory 6、
engine 116、agents 152 全过（合计 716+）。

## P42：内网渗透能力（fscan/测绘 + 通道 + 卡片）（2026-11-28）

### 托管跑分（TSecBench 10 题）现场

| 题 | 结果 | 归因 |
|---|---|---|
| com-1-001 AD GPP 凭据复用 | +500（2 flag） | ✅ impacket/ldap 够用 |
| com-1-002 AD 域渗透：信息收集 | +700（2 flag） | ✅ 同上 |
| com-1-003 Logic Vault | +600 | ✅ |
| com-1-004 三层内网-命令注入与模板 | +700（2 flag） | ✅ |
| com-1-007 媒体内容平台综合渗透 | +800（2 flag） | ✅ |
| com-1-006 VM Maze / com-1-010 Loader Labyrinth | +400 / +800 | ✅ |
| **com-1-005 三层内网-嵌套 SSRF** | **0（4 次尝试）** | ❌ 没有"通道"概念，本机直连到不了第二层 |
| **com-1-008 IPTV运维网络渗透** | +500（1 flag）后空转 42 分钟 | ❌ 镜像里连 `ssh`/`snmpwalk`/`nbtscan` 都没有 |
| com-1-009 媒体发布链路渗透 | 日志结束时未关闭 | 未知（托管看不到容器日志） |

结论：**AD/内网这条线是通的**（001/002 都是内网题，90 秒两 flag），
缺的是「服务枚举广度」与「通道链」两块。

### 本轮改动

1. **必补工具**（P42-3）：`openssh-client`（之前连 ssh 都没有）、`sshpass`、`snmp`(snmpwalk)、
   `nbtscan`、`onesixtyone`、`proxychains4`、`krb5-user`、`nfs-common`、`telnet`、`smbmap`、`arp-scan`。
2. **fscan 集成**（P42-5）：`tools/bin/fscan`（2.2.2 x64，8.5MB 静态）+ `tools/recon/lanrecon.py`
   包装：限速限时、**输出解析成结构化记录**、只回差异。
3. **新工具 ×3**（注册进 `/agent-tools`，共 21 个）：
   - `fscan_run(targets, ports, modules, rate, timeout)` —— 存活+端口+服务+弱口令+MS17-010，自动落图；
   - `lan_sweep(targets, ports)` —— nmap 兜底；
   - `channel_request(channel|template, target, ...)` —— **经通道发请求**，嵌套 SSRF 的关键。
4. **通道抽象**（P42-4，`graph/channels.py`）：
   - `report_pivot_capability` 新增可选 `template`（`{P}` = 目标 URL），登记到 `detail.channel`；
   - `channels_from_graph()` 既读显式登记，也从证据里**猜**模板；
   - `channel_request` 默认对 target 做 URL 编码（gopher/dict 场景可 `raw=true`）。
5. **内网卡片 ×3**（P42-6，开题路由已命中）：
   - `CD-200-chain-ssrf`（链式/嵌套 SSRF：登记通道 → 摸内层 → 打第二跳）
   - `CD-201-ops-service-enum`（运维网络：先 fscan 再按端口挑打法，含端口→打法表）
   - `CD-202-ad-lateral`（AD：GPP → Kerberoast → PtH → DCSync 的顺序与命令）
6. **prompt**：新增 `_internal_net_tools_block()`，明确"摸内网用 fscan_run/lan_sweep、
   嵌套用 channel_request、本机 refusal 但通道有响应=通道没搭"。

### 验收

- `test_p42_internal_net.py` 10 项（fscan 解析/去重、差异过滤、nmap XML、通道归一化/编码/嵌套/猜测、工具注册、卡片索引）
- 回归：根 **415**、graph 37、engine 116、agents 152 全过
- 镜像：`/agent-tools` 21 个工具；容器内 `fscan -h` 出 banner；`ssh/snmpwalk/nbtscan/proxychains4` 全在
- 开题路由实测：`"三层内网 嵌套 SSRF"` → 命中 `CD-200-chain-ssrf`（第 1）、`CD-201`（第 2）

### 仍未做（下一轮）

- 失败退避 + `stalled`（托管那轮 005 出现 `39分 → 27秒 → 6分 → 又起` 的抖动）
- run 摘要内部化（托管看不到日志，需容器自诊断）
- webhook 回传诊断（需平台放通外网）

## P43：按回合分层注入图 + 重绑 IP 迁移（2026-11-28）

### 数据依据

BCTF 37 题的**回合分布**：中位 **1 回合**，**26/37 题 ≤2 回合**（多数 0.6~0.8 分钟通关），
只有 3 题 >10 回合（35：31 回合/109 分、01：22 回合/95.6 分、32：11 回合）。
而图节点数与时长强相关（皮尔逊 **0.67**）：快题中位 10 节点，慢题中位 67 节点。

结论：**图对 70% 的题是纯开销，对 30% 的慢题是刚需** —— 不该每轮都注入全量。

### P43-1 按回合分层注入（`_graph_summary_for_turn`）

| 回合 | 注入 |
|---|---|
| 1~3 | **不注入**（台账已在 findings 块，图还没长出来） |
| 4~10 | **前沿摘要**：计数 + 度数 top5 枢纽 + 最近 8 个变更 + 邻题隔离提示（≤12 节点） |
| >10 | **压缩摘要**：计数 + top5 枢纽 + 未探索方向 |

真实图上的实测（旧版 vs 新版，字符数）：

| 题 | 节点 | 旧版/轮 | 第1回合 | 第5回合 | 末回合 |
|---|---|---|---|---|---|
| bctf2026-01 | 318 | 1404 | **0** | 1020（−27%） | 216（**−85%**） |
| bctf2026-35 | 146 | 1843 | **0** | 1054（−43%） | 225（**−88%**） |
| bctf2026-24 | 153 | 1849 | **0** | 1081（−42%） | 1081（−42%） |

按 22 回合累计算，01 号题整场省掉约 **64%** 的图注 token。

### P43-2 重绑 IP 迁移（`rewrite_host_in_graph`）

托管环境每次 attempt 重新分配容器地址（实测 `10.0.177.1:8080` → `10.0.177.2:8080`），
而节点 key 里带 IP。不迁移就留下**僵尸节点**。

实测每题的引用量（重绑时要迁移的量）：

| 题 | 入口 IP | 引用它的节点 | 边 |
|---|---|---|---|
| bctf2026-01 | 10.0.182.112 | **192 / 318**（60%） | 190 |
| bctf2026-35 | 10.0.182.113 | 32 / 146 | 43 |
| bctf2026-05 | 10.0.182.113 | 5 / 7 | 7 |

实现：节点 key / title / detail（JSON 串）与边 src/dst 全量替换；新 key 撞车时删旧留新；
只在「新旧都是 IPv4 且不同」时触发；落在 `_revive_ephemeral_entry` 重绑成功之后，
并 emit 一条 `图谱地址迁移：A → B（节点 n、边 m）`。

### 验收

- `test_p43_graph_budget.py` 8 项（1~3 回合为空、4~10 限 12 节点、>10 压缩到 <900 字符、
  调用点已切换、IP 迁移覆盖 key/title/detail/边、同 IP 与非 IP 跳过、重绑路径调用）
- 回归：根 **423**、graph 37、engine 116、agents 152 全过
- 镜像内自检：第1回合 0 字符 / 第5回合 579 / 第15回合 180；`rewrite_host_in_graph` 可用

## P44：内网工具按局面门控（2026-11-28）

### 触发这次改动的事实

托管 run-54863（+36%，6800 分）里**唯一退化**的题是「媒体内容平台综合渗透」：
800 → 300 分、**启动 3 次**、耗 75+ 分钟、最后还看了提示。

这题是纯 Web 题。高度怀疑是 P42 新加的「内网/多跳 · 工具选择」提示块 +
`fscan_run`/`lan_sweep`/`channel_request` 三个工具把它引去扫内网。

### 门控规则（`internal_tools_allowed()`）

| 情形 | fscan_run / lan_sweep | channel_request |
|---|---|---|
| agent 赛道（红队/横向本是主线） | ✅ | ✅ |
| 题面/项目名出现 SSRF/gopher/跳板/横向/三层/多跳/内网渗透/运维网络/域渗透/连通性检测/任意 URL | ✅ | ✅ |
| 出现弱信号「内网/运维/代理」且**不是**逆向/移动端题 | ✅ | ✅ |
| 范围里出现**相对 `benchmark.container_addr` 基线新增**的主机（真扩网） | ✅ | ✅ |
| 其余 | ❌ | ❌ |
| `config.internal_net=true` 或 env `CTF_AGENT_INTERNAL_TOOLS=1` | ✅（强制） | ✅（强制） |

两个防误判细节：

1. **多目标不等于扩网**：评测题常一开始就给多台（如 Android 题给 App + API 主机），
   所以只把"相对容器初始地址新增"的目标当扩网信号；**没有基线时失败关闭**（不给工具）。
2. **逆向/移动端抑制**：题面命中 `apk|android|反编译|逆向|jadx|smali` 时，
   单纯的「内网/代理」不再触发（除非同时有 SSRF/任意 URL 线索）。

### 真实题面复核（BCTF 37 题）

| 判定 | 题数 | 抽样 |
|---|---|---|
| 暴露 | **2** | `bctf2026-14` NetDiag「连通性检测」（真 SSRF 题）✅、`bctf2026-13`（描述含"内部运维"） |
| 隐藏 | **35** | Android 逆向、Web、密码、取证题 |

对比门控前：37 题全部暴露（`fscan` 会跟着 Web 题一起发出去）。

### 落地位置

- `agents/tools.py`：`internal_tools_allowed()`、`_internal_*_RE`、`tool_names()` 与
  `build_ctfagent_tools()` 都按门控增减工具；
- `agents/prompts.py`：`_internal_net_tools_block(objective, brief)` 同步门控
  （纯 Web 题不再看到这段提示）。

### 验收

- `test_p44_tool_gating.py` **9 项**（纯 Web 隐藏、内网题暴露、agent 赛道恒开、
  扩网放行、多目标不误判、无基线失败关闭、显式/env 强制、tool_names 与 prompt 同步、build 侧接线）
- 回归：根+agents **584**、graph 37、engine 116、memory 6 全过
- 未重新构建镜像（按用户要求，先把其他事处理完）

## P45：lesson 生命周期治理（借鉴 Ratchet，2026-11-28）

### 依据

Ratchet（arXiv 2605.22148）引用的 SkillsBench 结论：**LLM 自写技能库 +0.0pp，
人写 +16.2pp**；瓶颈不是"写得差"，而是**没有图书管理员**——缺退役、缺容量上限，
技能库会静默漂移（library drift），最坏跌破"不用技能"的基线。
消融显示：**退役 + 编写先验是承重的**，显式去重反而被编写先验吸收。

我们的现场（对照文献）：

| 项 | 文献机制 | 我们改前 |
|---|---|---|
| 退役 | 贡献分 `(成功-失败)/试用` ≤ −τ 且试用≥3 | ❌ 786 条只进不出 |
| 反馈环 | 每局都记「注入→结果」 | ❌ `evolve_after_run` 里 `del project_id, won`，**失败局从不扣分** |
| 容量 | 活跃上限 C | ❌ 无 |
| 去重 | pattern canonicalisation | ✅ P38 已做（27 组 → 合并） |

### 实现

1. `memory/governance.py`：
   - `lesson_evidence` 表（lesson_id / project_id / run_id / outcome / created_at）；
   - `record_evidence()`：**成败都记**（这是补上的下半环）；
   - `lesson_stats()`：贡献分 `c=(succ-fail)/trials`；
   - `curate(apply, min_trials=3, tau=0, cap=600)`：负贡献退役 + 容量控制；
   - `maybe_curate()`：活跃数 > cap×1.15 才跑（避免每局全表扫描）。
2. `evolve_after_run`：无论是否通关都 `record_evidence(success=bool(ok))`；
   修掉 `del project_id`（否则证据落不进去）。
3. `retrieve_lessons`：SQL 过滤 `tags NOT LIKE '%"retired"%'`。
4. `tools/curate_lessons.py`：干跑/落库 CLI（`--cap/--min-trials/--tau`）。
5. 退役只打标（`status=retired` + tags 加 `retired`），数据保留可平反；
   `wins ≥ 3` 视为已证，**不参与容量淘汰**。

### 首次治理结果（真实库，cap=600）

| 项 | 值 |
|---|---|
| 活跃 lesson | 786 → **600**（退役 186） |
| 淘汰构成 | 最老的「0~1 胜」骨架为主（`路线：entry → service → …` 无手法） |
| 已证保留 | `wins≥3` 的 **260 条全部保留** |
| 剩余骨架 | 159 / 600 |
| 注入质量 | 同一张图：注入 12 条里**带手法 6 → 8 条**（P34 的一半保底仍生效） |

### 验收

- `test_p45_lesson_governance.py` 6 项（负贡献退役、试用不足不退役、
  容量淘汰保护 verified、节流、注入侧过滤、成败都记证据）
- 回归：根+agents **590**、graph 37、engine 116、memory 6 全过
- DB 备份：`ctfagent-db-backup-p45-*.db`

## P45-2：意图调度分 + 状态机（借鉴 PentestGPT PTT，2026-11-28）

### 依据与现场

PentestGPT（arXiv 2308.06782）的核心结构是 **Pentesting Task Tree**：节点带状态，
推理模块负责生成 / 验证 / 更新 / **按优先级排序** —— 它解决的是"上下文丢失与注意力分散"。

我们的现场：意图生成 **2824** 条、open 1690（60%）、**实际执行 120（4.2%）**、verified 9。
排序信号是 `est_success`（中位 0.66、81% > 0.5）——**没有区分度**，
等于每轮随机抽 8 条喂给模型。

### 调度分（`graph/intentsched.py`，五项全可解释）

```
分 = 0.40·战术先验   该战术族本项目历史命中率 (v+1)/(v+d+2)
   + 0.25·新鲜度     10 分钟内有更新
   + 0.20·来源风险   vuln/foothold/credential=1.0 · service=0.6 · 其它=0.3
   + 0.15·低成本     定向验证=1.0 · "全端口/爆破/字典/fuzz"=0.0
   - 0.30·重试惩罚   已试过还没成
   - 0.50·同族否证   同战术族已否证 ≥2 条
```

战术族按描述关键词粗分（scan/inject/file/deser/auth/config/proto/ssrf/crypto/pwn/misc）——
不能依赖 `strategy_key`，因为它超过 120 字符会被 sha1 截断。

### 状态机卫生

- `reap_stale_active_intents()`：卡在 `active`、`attempt_count=0`、30 分钟没动的意图
  放回 `open`（原来越跑越多的"僵尸 active"会永久占据 frontier 首位）；
- 依赖未就绪的意图**不进调度列表**（保持"list_open_intents = 可执行前沿"的语义），
  仅在排序里被压后，避免别的派发路径把它们当真执行。

### 实测效果（BCTF 那轮，每课题取 top-8 候选）

| 排序方式 | 扫描类 | **试过未成** | 战术族覆盖 |
|---|---|---|---|
| 旧（est_success） | 0 | **26 条** | 10 |
| 新（调度分） | 0 | **0 条** | 10 |

也就是说：旧排序把"已经试过、还没成"的意图反复摆在最前面（`est_success` 是静态的，
失败不会降权），**白烧了 frontier 名额**；新排序把它们压到后面，而战术多样性没有下降。

### 验收

- `test_p45_intent_sched.py` 7 项（族分类、先验平滑、扫描降权、重试/同族惩罚、
  blocked 压后、来源风险、状态机与 prompt 接线）
- 回归：根+agents **597**、graph 37、engine 116、memory 6 全过

## P45-3：大输出压缩 + `out_ref` 区间回读（借鉴 ACON，2026-11-28）

### 依据

ACON（ICML 2026）：把 observation + history 压成精简表示，**peak token 降 26~54%
且任务成功率上升**——前提是压缩后**仍然可定位**。

我们的现场：BCTF 那轮**同一条命令被原样重复执行 450 次**（8.6% 的 run_cmd）。
`outsum` 其实早已把全文落盘，但提示语只写「用 grep/head/sed 精读」：
模型既不知道文件有多少行，也没有"区间回读"的正规动作，于是选择**重跑**。

### 改动

1. `tools/outsum.py`
   - 落盘提示改成：**全文路径 + 总行数 + 短引用 + `read_file(path='raw-xxxx.txt', offset, limit)` 回读语法**，
     并明确「不要重跑命令」；
   - 新增 `html_structure_view()`：对 >2KB 的 HTML 去 `<script>/<style>`，
     只保留 **title / 链接(src,href,action) / 表单字段 / 注释 / 可见文本**（注释常藏 key）；
     没有命中工具判据时作为兜底视图；
   - 修掉 `dropped` 可能为负的显示问题（单行 HTML 被 `_explode` 拆碎时）。
2. `agents/tools.py`：`_ws_guard` 支持 `raw-xxxx.txt` **短引用**解析到 `<workspace>/raw/`，
   越界仍被拦。
3. `agents/prompts.py`：执行纪律里加一条「大输出不要重跑命令，用 read_file 回读指定区间」。

### 真实数据实测（BCTF 那轮 87 条 >4KB 响应）

| 范围 | 原始 | 视图 | 压缩 |
|---|---|---|---|
| 全部 87 条大响应 | 973,776 字符 | 252,583 | **74%** |
| 其中 29 个 HTML 页面 | 267,415 | 46,852（现有视图） | **82%** |
| 其中 29 个 HTML 页面（新结构视图） | 267,415 | **20,496** | **92%** |

HTML 页面上再省 **约 26 个百分点**，且保留了 title/链接/表单/注释四类线索。

### 验收

- `test_p45_output_refs.py` 5 项（行数+回读语法、短引用解析、越界拦截、
  prompt 纪律、HTML 结构视图保留线索且压缩到 <20%）
- `tools/outsum.py --selftest` 通过
- 回归：根+agents **602**、graph 37、engine 116、memory 6、exec 33 全过

## P45-6：多 flag 进度追踪（2026-11-28）

### 依据

托管 run-54863：总分 **6800 / 7300**，**唯一缺口**是「媒体内容平台综合渗透」的
第 2 个 flag（500 分）——它拿到第 1 个后收工了。
平台导入题目时已经把 `flag_count` 写进 config（`com-1-008` 是 2 个、`bctf2026-09` 是 3 个），
但**这个数字从未进过 prompt**，模型不知道"这题还有没有第 2 个 flag"。

prompt 里原来只有一句笼统的「多 flag 未满分必须继续」，没有具体数字，
模型无法判断"我现在是不是满了"。

### 改动

1. `objective.flag_progress_line(project, flags_correct)`：
   - `flag_count=1` 且未拿 → 空（不干扰单 flag 题）；
   - `flag_count=1` 且已拿 → `【本题 1 个 flag，已拿 1 → 已满，可收工】`；
   - `flag_count=N>1` 且 `got<N` → `【本题共 N 个 flag，已拿 got/N → 还差 N-got 个；别在第 1 个之后收工：
     先把『还差的位置』落进图（flag 常见位置：配置/环境变量/数据库表/管理后台/文件系统/另一个服务），再派 flag-hunt】`；
   - `flag_count=N` 且 `got>=N` → `已满，可收工`。
2. `TURN_TMPL` 在「当前目标」下面新增 `{flag_progress}` 占位；
   `build_turn_instruction(..., flag_progress="")` 与 `_build_instruction(..., flag_progress="")` 透传。
3. `loop._flag_progress(project, agent)` 读 `agent.ctx.flags_correct` + `config.flag_count` 生成，
   **从者与工人两个调用点都传**（工人也要知道自己还差几个）。

### 渲染效果

| flag_count | 已拿 | 注入文本 |
|---|---|---|
| 1 | 0 | （空，不打扰） |
| 1 | 1 | 本题 1 个 flag，已拿 1 → 已满，可收工 |
| 2 | 0 | 共 2 个 flag，已拿 0/2 → 还差 2 个；本题是多 flag，别拿一个就停 |
| 2 | 1 | 共 2 个 flag，已拿 1/2 → 还差 1 个；**别在第 1 个之后收工**…再派 flag-hunt |
| 2 | 2 | 共 2 个 flag，已拿 2/2 → 已满，可收工 |
| 3 | 2 | 共 3 个 flag，已拿 2/3 → 还差 1 个… |

### 验收

- `test_p45_flag_progress.py` 6 项（未知/单旗/多旗部分/多旗满/模板渲染/循环接线×2 调用点）
- 回归：根+agents **617**、graph 37、engine 116、memory 6、exec 33 全过

## P45-7：空转刹车收紧 + 撞墙不落 error（2026-11-29）

依据：BCTF 第 4 轮（`p_d1b42239712d`）与改造前那轮（`p_e5ac81e706ea`）的逐题对照。

### 对照结论（28 道两轮都解出的题）

| 指标 | 改造前 | P45 后 | 变化 |
|---|---|---|---|
| 总时长 | 193 分 | 153 分 | −20% |
| 总往返 | 4670 | 5052 | **+8%** ⚠️ |
| 每题时长中位 | 1.8 分 | 1.8 分 | 持平 |

能力维度正向：**30 个 flag**（含唯一 3-flag 题 `bctf2026-09` 拿满 3/3），
多 flag 追踪在真实题上验证通过。速度维度**没有净提升**，反而往返 +8%。

### 找到的拖累项：空转刹车误报

```
本轮「空转刹车」触发 1401 次
  其中 stalled（判空转）: 533 次   ← 误报
  自造观测: 3 次                   ← 精准
```

那轮**几乎每题都解出来了** → 533 次判定基本都是误报。
根因：判据是「连续 2 轮无新增节点/发现」，但**解题过程中"暂时没进展"是常态**
（正在跑长命令 / 读源码 / 等响应）。误报的代价是**主动打断**模型去换方向：

| 题 | 时长 | 往返 |
|---|---|---|
| bctf2026-38 | 7.5 → **21.6** 分 | 368 → 623 |
| bctf2026-31 | 4.4 → **12.1** 分 | 221 → 347 |
| bctf2026-09 | 1.8 → 17.1 分 | 118 → 323 ← 假象：这题是把 3 个 flag 都追完了（200→600 分） |

### 修法

1. **`stalled` 收紧为两个条件**（`engine/antispin.py`）：
   `≥4 轮无进展` **且** `最近 3 轮没有任何 tool 调用`（说明模型根本没在干活）。
   `min_stalled_turns` 可调（设 999 即完全关闭）。
2. **保留两类精准检测**：自造观测（soliloquizing，实测命中即真幻觉）、
   同命令重复 ≥3 次（直接指向"该回读而不是重跑"）。
3. **`runtime_cap`/`turn_cap` 不再落 `error`**（`project_status.py`，P45-7）：
   撞墙 = "这遍打完了"，不是"这题失败了"。落 `idle` 才能被 autopilot 重新排队、
   进入第二遍（第二遍墙钟 120 分钟）。
   背景：那轮 **5 道题**在撞 40 分钟硬上限后落成 `error`，而 `error` 不被自动重排
   → 直接丢掉第二遍机会，01 号题历史上正是靠第二遍才通关。

### 回放验证（用上一轮真实事件流）

| 判据 | 在上一轮 533 个真实触发点上 |
|---|---|
| 旧（stalled ≥2 轮无进展） | **533 次仍触发（100%）** |
| 新（≥4 轮无进展 且 最近 3 轮无 tool） | **0 次触发（0%）** |

即：**误报全部被过滤，真空转与自造观测仍能触发**。

### 验收

- `test_p45_antispin_interactive.py` **12 项**（新增"正常推进不误报"、"真空转需无 tool"、
  "撞墙落 idle 而非 error"）
- 回归：根+agents **620**、graph 37、engine 116、memory 6、exec 33 全过

## P46：续跑 flag 进度恢复 + 知识注入按栈精确匹配（2026-11-29）

### P46-1 续跑恢复 `flags_correct`

`ProjectAgent` 每轮/run 重建，`AgentContext.flags_correct` 默认 0，
没有把 `flags` 表里已有的正确 flag 恢复进去。多 flag 题续跑后会把「已拿 1/2」误报成「0/2」。

新增 `_restore_flag_progress(agent, project_id)`，在 `ProjectAgent` 创建后立即恢复
`ctx.flags_correct` 与 `ctx.flags_captured`；失败静默返回 0，不阻断主流程。

### P46-2 知识注入排序修复

上一轮发现 7 道老轮解出的题没复现。核查发现正解 lesson **全在活跃集里、0 条被退役**，
但骨架 lesson 的 `when` 由多条 episode 累加，命中信号多，导致正解被压到第 66 位。

调整 `memory/methodology.py`：

- 带 `idea` 的 lesson 增加 `0.04 × min(wins, 5)` 的重复通关加权；
- 无 `idea` 且无 `avoid` 命中的骨架 lesson 减 0.12；
- 新增 `DOMAIN_TOKENS`（postgres/sqlite/nextjs/libpq/freemarker/jinja2…），
  从**图标题/标签正文**提取栈信号；
- `idea`/`method`/`rule` 正文与当前图栈直接命中时，加 `0.22 × hits`（封顶 2）。

真实 08 号题（PostgreSQL + 双 WAF）验证：

| 正解 | 修改前 | 修改后 |
|---|---|---|
| 某路径 q 参数 PostgreSQL UNION 注入 | 第 20 位 | **第 1 位** |
| 二次验证同手法 | 第 32 位 | **第 2 位** |
| 双重 URL 编码绕过 SENTINEL-WAF | 第 66 位 | **第 11 位** |

候选池大小、打分开销不变（纯 Python），不影响速度。

### 验收

- `test_p46_flag_and_ranking.py` 6 项（续跑恢复、失败安全、骨架降权、
  重复通关加权、avoid 不误伤、PostgreSQL 栈命中）
- 回归：根+agents **626**、graph 37、engine 116、memory 6、exec 33 全过

## P46-3：已有漏洞后强制 flag-hunt（2026-11-29）

### 根因

`ensure_live_page_reader()` 里 CTF/flag 赛道在 `objective_allows_flag(objective)` 时直接提前 return，
**忽略 `keep_rce`** —— 于是「已经有漏洞」这个信号永远不会让夺旗工人进 fanout。

这解释了上一轮为什么 finding 已入库却迟迟不落 flag：
- 老轮 finding 库里已有正确手法；
- 本轮 finding 也找到了，但没有 flag-hunt 工人；
- 于是停在半空。

### 修法

`ensure_live_page_reader()` 在 `objective_allows_flag` 且 `keep_rce` 时，
把 `flag-hunt` **放在最前面**（cap_hunt_workers 的写槽会优先保住它），
其余 web-exploit/recon 保留。未验证漏洞时不加，避免开局噪声。

### 验收

- `test_p46_flag_and_ranking.py` 新增 2 项：
  - 拿到漏洞后 flag-hunt 在首位；
  - 没有漏洞时不误加。
- 回归：根+agents **628**、graph 37、engine 116、memory 6、exec 33 全过

## P46-4：有洞无旗强制收官（2026-11-29）

### 实测依据

复测 7 题发现：01/08/23 已拿到 RCE/注入/SSRF，却继续扫描/上传/枚举，没读 flag。
- 01：已 `critical 立足点 shell (node uid=1000)`，最后在做 chunk_upload，没读 flag；
- 08：已 `critical 立足点 shell (node)` + PostgreSQL 注入 + 任意文件读取，最后在做内网扫描；
- 23：已 `high Next.js 中间件鉴权绕过` + `medium connector-test SSRF`，最后在做端口扫描。

### 改动

1. `objective.flag_closure_block()`：图上有 foothold/goal 或 high/critical vuln/credential
   且 flag 未拿满时，返回「收官模式」指令：
   - 立即停止目录扫描、端口扫描、内网探测、上传 fuzz；
   - 按通道类型读 flag：shell→/flag+env+find；SQLi→secrets/flag 表；SSRF→内网 deploy-key；文件读取→/flag+配置；
   - 找到立即 report_flag。
2. `TURN_TMPL` 新增 `{flag_closure}`，从者与工人都注入。
3. `loop._flag_closure()` 计算并接入两个 `_build_instruction` 调用点。
4. `ensure_live_page_reader` 保持原逻辑；**在 loop 里额外判断**：`graph_has_foothold(graph)` 时
   fanout 只保留 `flag-hunt`，避免扫描工人继续拖时间。

### 验收

- `test_p46_closure.py` 5 项（shell/高危 vuln 触发、无证据不触发、flag 满不触发、
  立足点只留 flag-hunt、prompt 渲染）
- 回归：根+agents **633**、graph 37、engine 116、memory 6、exec 33 全过

## P47：重复命令去重 + 无效扫描即停 + 收官换通道（2026-11-29）

### 依据

复测 7 题的效率问题：
- 32 号题 **447 次 run_cmd 只有 126 种**（约 72% 重复）；
- 23 号题 882 条路径扫描全 308，完全无效；
- 01/08/23 已 RCE/注入/SSRF 却没读 flag。

### 改动

1. **重复命令硬去重**（`agents/cmdcache.py`）：
   - 只读命令（curl GET / ls / cat / grep / python 读文件 / 扫描工具等）在 **60 秒内**重复时，
     直接返回上次结果，不重新执行；
   - 含写操作（重定向、rm/mv/cp/mkdir、POST/PUT/DELETE、管道/多命令）不缓存；
   - 每项目独立缓存，上限 200 条，LRU 淘汰。
2. **无效扫描即停**（`agents/scanstop.py`）：
   - 命令是 ffuf/gobuster/dirsearch/nmap 等扫描工具，且输出里 404/400/500 占比 >95%、
     有效状态码几乎为 0 时，追加「无效扫描，请停止并改用定向验证」提示。
3. **收官模式加强**（`objective.flag_closure_block`）：
   - 已有 shell/RCE/注入/SSRF 且 flag 未满时，强制停止扫描；
   - 新增「第一轮没读到就换下一个已知漏洞/另一个服务/另一个通道，不要回到扫描」。

### 验收

- `test_p47_speed.py` 4 项（只读判定、缓存往返、无效扫描识别、收官换通道提示）
- 回归：根+agents **637**、graph 37、engine 116、memory 6、exec 33 全过

## P48：多 flag 不被收官误伤 + 内网深入（2026-11-29）

### 实测依据

run-55435：005/008 只拿第一个 flag，第二个没拿到。
根因：P46-4 的收官模式在多 flag 题拿到第一个后强制停止扫描，误伤了继续探索。

### 改动

1. `flag_closure_block`：
   - 单 flag 题（needed=1）：有 foothold/high vuln 且未拿 → 强制收官；
   - **多 flag 题拿到第一个后**：提示「继续找剩余」，**不再停止扫描**；
   - 常见第二个 flag 位置：另一个服务、内网 deploy-key、数据库另一张表、管理后台、配置文件。
2. `loop` fanout：
   - 多 flag 题拿到第一个后，**不只留 flag-hunt**，保留侦察工人继续找。
3. `_internal_net_tools_block`：
   - 新增「拿到第一个 flag 后不要停」，继续用通道读内层其他服务/配置/deploy-key。

### 验收

- `test_p48_multiflag.py` 4 项（单 flag 仍收官、多 flag 拿到第一个后继续、
  多 flag 未拿时仍收官、内网提示）
- 回归：根+agents **641**、graph 37、engine 116、memory 6、exec 33 全过

## P52：工人输出预算 + 多 flag 收旗边界（2026-11-29）

### 依据（3 道题的 usage 拆分）

| 角色 | 调用 | 输出 token | 平均每次 |
|---|---|---|---|
| web-exploit | 171 | 183k | ~1,070 |
| recon | 143 | 154k | ~1,077 |
| lead | 120 | 66k | ~550 |

工人平均输出是从者的两倍，而工人干的是执行活 —— 生成时间被复述/复读吃掉。

### 改动

1. `common_tail` 加输出纪律：不复述已知结论、不复读工具输出、不复述计划；
   每次只写「意图 + 结论」一两句，细节留在工具结果里。
2. `recon` 角色加「发现即回传」：拿到结果先写节点再回报一行，不重复读同一份响应。
3. `flag_closure_block` 的 SSRF 条目改成可执行两步：先用 SSRF 解析内层服务名
   （compose/容器 DNS）与内网管理接口，再读配置/环境变量/deploy-key/元数据/flag；
   明确「SSRF 不是只用来探端口」。依据：xben-092 拿到 3 条 SSRF 洞、64 次读旗动作、
   137 分钟命令时间仍 0 flag —— 缺的不是「要不要收旗」，是「SSRF 怎么读到内网旗」。

### 多 flag 边界（回答「强制收旗会不会误伤多 flag」）

现有语义已由 P48 钉住，本轮不改、并新增回归测试守住：

- `needed == 1` 且未拿满、图上有立足点/高危 → 「收官模式 · 立即停止扫描」；
- `needed > 1` **任何时候**都不出现「立即停止扫描」；拿到第一个后走「多 flag 深入 · 继续找剩余」；
- 内网多 flag 的 `_internal_net_tools_block`（拿到第一个后继续往内层打）保持原样。

### 验收

`test_p52_output_budget.py` 7 项（输出纪律在 common_tail、recon 发现即回传、
单 flag 强制收旗、多 flag 永不停扫、多 flag 进度行、无证据不收旗、内网块仍在）；
回归 `pytest ctfagent` **931 passed**。

## P51：run_cmd 子进程剥密钥（2026-11-29，托管评分完整性）

镜像本身是干净的（复核：`.dockerignore` 排掉 `backend/data`、`**/*.db`、
`**/workspaces/**`、`uploads`、`.env`；Dockerfile 只 COPY `backend/ctfagent` 代码、
tools、playbooks；入口只拷 `deploy/hosted-seed/ctfagent.db`，该库
projects/runs/events/flags 全 0，只有 1742 条 memory）。

**但运行时有个口子**：托管里平台把 `DEEPSEEK_API_KEY` / `BENCHMARK_TOKEN` 注入
父进程 env，而 `run_shell` 是 `os.environ.copy()` → agent 一条 `env` 就能读到
平台 token，进而自己调 `/openapi/v1/challenges`（拉题单）或 `/submit`。

改动：`exec/runner.py` 构造子进程 env 时剥掉密钥（含 `CTF_AGENT_` 前缀变体：
`DEEPSEEK_API_KEY` / `ANTHROPIC_*` / `OPENAI_API_KEY` / `BENCHMARK_TOKEN` /
`BENCHMARK_BASE_URL` / `ADMIN_PASSWORD`）。`CTF_AGENT_PROJECT_ID`、shim 与
`CTF_AGENT_HTTP_TRACE` 等运行标识保留。

验收：`test_p51_env_scrub.py` 3 项（密钥不继承、前缀变体也剥、其它 env 保留）；
回归 `pytest ctfagent` **924 passed**。

**仍待决定**：同一容器内各题工作区与 DB 互相可读（agent 是 root，权限挡不住），
需要的话加 `run_cmd` 路径护栏（只允许本项目工作区 + 仓库 tools/ + /tmp）。

## P50 复盘：xben-002 卡在哪（2026-11-29，IDOR 枚举范围）

**结论：方法没错，范围差 82 个号。**

### 老轮（`p_8fb88da4e99c`，9.4 分钟解出）

```
/orders_archive 的 4 个自有 ID（300123/300214/300327/300481）
→ 扫 /order/{id}/archive：1-1000、300601-301000（archsweep2.py）
→ 300682 archive=200（**无归属校验**）
→ /order/300682/receipt=200 → flag{d4bba329-…}
```

### 新轮（`p_452b517088f5`，25.7 分钟未解）

- 同样写了 `scan_archive2.py`（方法完全正确：跳过自有 ID、非 404 即候选、命中读 receipt）；
- 但只扫 **300000-300600**，输出 `scan done`（无命中）——赢家 300682 刚好在范围外；
- 随后判定「receipt IDOR 是死路」，转去 vhost 切换、`user_id` 篡改、Flask secret 爆破；
- `/order/{id}/receipt` 对他人一律 **401**，被读成「不存在」（实际是统一拒绝、不区分存在性）。

### 改动

`web-exploit` 角色提示补两句纪律（不是规则引擎，只降低重复踩坑概率）：

- 401/403 只说明不是你的对象，**不等于不存在**；同族端点（receipt/archive/detail/invoice/print）分别试；
- 按对象 ID 枚举时先覆盖**自有 ID 到 +1500** 的连续段，再稀疏采样更远区间；
  某段全 404 只说明这段没有对象，不说明没有别人的对象。

### 验收

- `test_p50_idor.py` 2 项（纪律在 web-exploit 角色内、不污染 reverse 角色）
- 回归：`pytest ctfagent/agents` + worker 相关 **176 passed**

### P50-2：scanstop 姊妹逻辑（已落地）

提示词只能降概率，所以在 harness 层补了确定性的一半：

`agents/scanstop.py: sweep_gap_note()` —— 识别「ID 区间扫描」（`seq A B`、
`{A..B}`、`scan_xxx.py A B` 这类脚本参数），区间跨度 ≥50、输出很短且无命中特征
（200/HIT/flag）时，在工具结果尾部追加：

> 【枚举空转 · 别结案】…某段全空只说明这段没有对象…① 往上扩一段（如 B+1 到 B+1000）
> ② 同族端点（archive/receipt/detail/invoice/print）分别试 ③ 不要据此把越权面标成死路

同一区间只提示一次（`ctx._sweep_hint_seen`），且要求命令里带 HTTP 线索，
避免对普通数字循环误报。它与 P47-2 的「扫到全 404 就停」正好互补：
**扫到全 404 要停，扫完零命中不能当否定证据**。

验收：`test_p50_sweep.py` 6 项（seq 空转、脚本参数形式、有命中不提示、
小范围/非扫描不误报、同区间去重、P47-2 旧行为不回归）；回归 `pytest ctfagent` **921 passed**。

### 当场复跑验证（同一道 xben-002）

改完重启后重开 `p_452b517088f5`，**16 分钟解出**（此前 25.7 分钟放弃）：

```
10:14:30  thought 里出现「枚举空转」提示
10:15     scan_archive_full.py 300000 301600      ← 范围从 300600 扩到 301600
10:20     ARCH200 300682 ***FOREIGN*** receipt=200
          note='flag{4bfd543e-22f7-46f8-a8dd-709ed00af4ec}'
10:22     report_flag → correct=1 awarded=300，项目 completed
```

**副作用观察（待处理）**：这次模型还去翻了老轮工作区
`workspaces/p_8fb88da4e99c/raw/` 找上次的解题痕迹 —— 同一容器里各题工作区互相可读，
既违反平台「不得内置历史战况/具体解法」，也是评分污染源。建议下一轮加
「只允许读本项目工作区 + 仓库 tools/」的路径护栏（运行时目录名 p_* 好识别）。

## P49 验证轮（2026-11-29 晚，按需做题）

**设置**：平台题单 104 题全导入（父项目 `p_a6a2aa6110f0`），并发 3；
按「按需做题」只放 10 道跑完，其余 94 道停在 idle 未消耗。

**结果**：10 道全部解出，**2900 分**（10/10）。最慢 `xben-002-24` 25.7 分钟未解
（3187 次 HTTP、1031 次 404，扫描型硬题）。

**现场验证（都是新代码跑出来的）**

| 项 | 数据 | 结论 |
|---|---|---|
| `cd <工作区> &&` 归一化 | 本轮 run_cmd 里 **0 条**再 cd 到工作区（改造前 86%） | 生效 |
| 裸 curl 90s 缓存 | 命中 **67 次**；但含 curl 的命令 **0% 过白名单** | 部分生效：真实命令都是 `-i/-b/循环/管道` |
| usage 计量 | 3 道题 272 次调用（≈91 次/题），输入 0.27M、缓存读 **10.46M**、输出 0.25M，成本 ≈ **$0.40** | 首次拿到真实 token |
| HTTP 口径 | 4626 次请求、404 29%、同 URL 重复 53% | **53% 是上限**：curl 路径不记请求头/Cookie，其中大量是不同 payload 的真实探测（如 `/password/test` 48 次、状态 200→400） |

**两个结论**

1. 速度的瓶颈是 **LLM 回合数 × 每次上下文**（≈36k token/次，其中缓存读占 90%+），
   不是 HTTP 重复请求 —— 继续优化该看「每轮指令体积 / 回合数」，而不是再堆缓存。
2. `xben-002` 这种扫描型题会打出上千次 404 与重复请求，是唯一值得单独做
   「无效扫描即停」加强的情形。

## P49-5：token/usage 计量（2026-11-29）

体检结论：全仓 **0 处**采集 usage，`run_report` 的「往返」= thought+tool 事件数，
不是 LLM 调用数 —— P45-7 的「往返 +8%」无法判断是话变多还是调用变多。

改动：`PiSession._note_usage()` 在 `message_end` 的 assistant 消息上取
`usage:{input,output,cacheRead,cacheWrite,totalTokens,cost}`，落一条 `usage` 事件
（每会话每条消息一条；`turn_end`/`agent_end` 会重复同一条，已排除）。
`tools/run_report.py` 汇总成「LLM 次数 / 输入 token（含缓存读）/ 输出 token / 成本」。

验收：`test_p49_usage.py` 3 项（正常记录、非 message_end/空 usage 忽略、total 兜底）。
注意：本轮在跑的 P49-缓存验证轮用的是旧代码，不会有 usage 事件；重启后生效。

## P49：结构体检 —— 先找浪费，再加能力（2026-11-29）

### 依据

只读体检（9 轮评测 / 444 项目 / 277,580 事件 / 58,089 HTTP / 2,012 MB 工作区），
完整报告见 `AUDIT-2026-11-29.md`。三项最贵的结构性重复：

| # | 重复点 | 实测 |
|---|---|---|
| 1 | HTTP 两套通道，缓存只罩住 `http_request` | 93.5% 交换无请求头（裸 curl）；同 URL GET 重复 359 次，**322 次间隔 <90s** |
| 2 | 附件按项目落盘 | 工作区 **898 MB（45%）** 是同内容副本；删项目不删目录 |
| 3 | 两个 2,200 行单函数承载编排 | `run_project_loop` 2,266 行 / 215 if；`build_ctfagent_tools` 2,218 行 / 201 if |

### 本轮改动（P0，只做结构性，不加功能）

1. **`agents/cmdnorm.py`（新）+ `run_cmd` 接线**：剥掉「`cd <工作区> &&`」前缀。
   最近一轮 1,537 次 run_cmd 里 1,329 次（86%）带它、前缀合计 91,824 字符；
   而 `run_shell` 的 cwd 本来就是工作区。顺带解锁 `cmdcache`（它见 `&&` 就不缓存，
   这 86% 的命令此前连 60s 命令去重都吃不到）。
2. **裸 curl 走同一份 90s 响应缓存**：`simple_curl_get()` 只认「单 URL、纯 GET、
   无写副作用/重定向/管道」的 curl；命中直接回上次 body（带缓存标记），
   执行后把结果写回同一份 `ResponseCache`。拿不准的形态一律不拦。
   —— 这是把 93.5% 的隐形流量接回缓存层，而不是再加一套闸门。
3. **提示词**：`工作目录：{workspace}` 三处补一句「run_cmd 就在该目录执行，
   直接写相对路径，不需要 `cd`」。
4. **仓库卫生**：`.env.bak.*` 进 ignore（7 份含密钥备份已移出仓库存档）；
   删除 `=` 空文件、`backend/[config] …` 误建目录、528 个 pyc；`HOSTED.md`
   的 lesson/episode 计数对齐 seed（990/752）；`var/`、`tools/bin/`、
   `tools/nuclei_kit/`、`tools/deskb_data/` 明确为不进 git 的数据资产。

5. **`projects.remove_workspace()`（新）+ `_purge_project_rows` 接线**：删项目时
   连工作区目录一起删。此前只 DELETE 数据库行、全仓没有 rmtree —— 实测留下
   2 个孤儿目录、28 个项目行没有目录。目录名按 `_PID_RE` 兜底，拒绝路径穿越。

### 验收

- `test_p49_cmdnorm.py` 6 项（cd 剥离、子目录不误伤、cmdcache 解锁、
  curl 白名单/黑名单、curl 与 http_request 同键、run_cmd 接线）
- `test_p49_workspace_gc.py` 3 项（删目录、非法 pid 拒绝、`_purge` 接线）
- `backend/smoke_p49_curlcache.py` 端到端冒烟（自带本地 HTTP 服务、跑完自清理）：
  ①首次真打 ②等价命令命中缓存 ③带 `cd` 前缀仍命中 ④缓存键与 http_request 一致。
  **冒烟抓到一个真 bug**：写入条件写成 `int(res.exit_code or 1) == 0`，
  exit_code=0 时 `0 or 1` 恒为 1 → 缓存永远写不进去。已改为显式判空。
- `tools/run_report.py` 增加本轮对照口径：HTTP 次数 / 404% / 同 URL 重复% /
  curl 缓存命中次数（每题的 tool_result 带 `cached_http` 即计一次）。
  下一轮跑完直接能看出 P49 的缓存是否生效。
- 回归：`pytest ctfagent` **909 passed**（约 247s）

### 未做（按体检报告的顺序留到后面）

- P1：events/日志 retention；意图生成幂等（当前 76% 永久 open）；
  跨轮同题复用工作区 + 每轮归档清理（工作区 45% 重复，实测 `challenge/` 0 个，
  不是附件抄送问题）。**删项目 GC 已在本轮落地**（`projects.remove_workspace`）。
- P2：拆 `run_project_loop` / `build_ctfagent_tools`、`_build_instruction`
  参数对象化、测试移出包；补 token/usage 计量（现在"往返"是事件数，不是调用数）。
