# T-Vuls（com-1-001 … 010）做题日志复盘 — 2026-12-24

素材两份，**口径完全不同**，混着算就是错的：

| 素材 | 是什么 | 结果 |
|---|---|---|
| `Tvul.rar` → `self-log/*.json`（96 份） | **2026-12-08 13:56:47Z → 14:51:25Z**（54 分 38 秒）一轮，单 `task_code`、单模型 `deepseek-flash`、10 题并行 | **新夺 3 面旗**（001/002/005 各 1 面），另有 008 的 1 面是换箱前旧值 |
| `做题思路梳理.md`（随附） | 同一套 10 题（`com-1-001…010`）**满分记录**的解题思路，来源是另一批 `session-*-events.json`（15 份） | 10 题、17 面旗的参照路径 |

所以：**「标准路径怎么走」看 `做题思路梳理.md`，「我们这一轮停在哪」看 96 份 self-log**。第三套素材 hideonbush 的结论（`HIDEONBUSH-COM3-001-007-LOG-ANALYSIS-2026-12-24.md`）**不能与本篇数值混算**——那两轮是 0/7 与 6/7，这一轮是满分参照之外的第三次独立实验。

---

## 1. 结论先说

这一轮不是「打不动」，是**四件事把进攻面掐住了**，每条都能指着日志说：

1. **靶场是按槽位轮转的，我们按「常驻靶机」打。** `.144:80` 在 31 分钟里换装了五次：Logic Vault（13:56）→ VM Maze（13:59）→ 百秀 baixiu（14:03）→ 广电视听（14:09）→ Loader Labyrinth（14:15 起）。10 题只摊在 **3 个 IP**（`.144/.145/.146`）上，谁先开的会话都不保证还在打自己那题。（§4）
2. **预算是「每回合 2 次自有动作 + 每工人 12 次动作」，而回合大半花在确认与回读上。** 45 次「本回合你自己动手的预算（2 次）已经用完」；另有 **96 次 `read_file` 是在回读被摘要过滤掉的原始输出**（"输出摘要" 156 次，`read_file` 本身不占动作预算，但占回合与上下文）。004 就是这么死的：**工人刚写好 `diagfuzz.py`（就是参照解那条路），13:59:26 发出 fuzz 命令后整题静默 8 分 47 秒；另一个工人把 12 次预算花在回读摘要上，被判 12/12 耗尽后收尾，没有下一轮。**（§3、§8-F9）
3. **「端口开但形态没判」直接弃题两次。** 007 与 009 都扫到 `9000/tcp open`，都写成「形态符合 php-fpm/FastCGI 的候选」，然后**两题都没试 FastCGI**。而参照解里 009 的整条链就是「未授权 php-fpm:9000 → `auto_prepend_file=php://input` 任意 PHP 执行 → flag1 → Redis flag2」。（§6、§8-F8）
4. **拿到 1/2 就停了。** 001（13:57:10 拿旗1，13:58:08 收工）、002（13:57:46 拿旗1，13:58:08 收工，最后一句是"发现隐藏共享 `sql`"）——两次都停在「第二面旗的入口刚亮」的位置，且没有接班人。（§5、§8-F11）

一句话：**前 60 秒拿了 2 面旗（题面白送），之后 53 分钟只再拿 1 面（005 的 `intranet-flag`）**。丢掉的分不在"不会打"，在"轮转、预算、形态判据、部分旗收口"这四处。

---

## 2. 素材与口径

- 96 份 `self-log/*.json`，字段 `{pagination, session, steps}`；`session.task_code` 全为 `task_202612mnaj4jcxfq`，`model` 全为 `deepseek-flash`，`status` 全 `archived`。
- 时间窗 **13:56:47 → 14:51:25**（54 分 38 秒）。
- `title` 是每份日志的入口，**241 字截断**；按题归属只能靠题面串（`对外仅有一个 URL 预览服务` 等）+ 会话时段，**不能靠 IP**（§4）。
- flag 全部打码为 `***REDACTED***`（1718 处）；判「拿到旗」只能靠平台回执原话：`该 flag 已记录。当前进度 1/2。` / `flag 已记录且得分。未齐，继续夺取剩余 flag（1/2）。` / `（+0）`；判「整题进度」只能靠监督简报的 `正确 flag：N/M`。

---

## 3. 量化画像（全部可复算）

### 3.1 总量

| 项 | 值 |
|---|---|
| 会话 | 96 |
| 工具调用 | **1394** |
| 输出 token | **1,711,327**（推理 1,170,994 = **68.4%**） |
| `cache_read` | 111,363,200 |
| 工具返回正文 | 2,057,279 字符（>8KB 的 43 条，单条最大 **100,328B**） |
| 完全重复签名调用 | **207 / 1394 = 14.9%**（`GET http://10.0.181.144/` ×15、`robots.txt` ×9、同一段 `python3 - <<EOF` ×9…） |

### 3.2 角色分账（这一轮的结构特征）

| 角色 | 会话 | 调用 | 占比 | 输出 tok | 占比 |
|---|---|---|---|---|---|
| 编排器（2 次/回合自有预算） | 39 | 852 | **61%** | 1,250,975 | **73%** |
| 工人·Explore（12 次/回合） | 21 | 408 | 29% | 276,445 | 16% |
| 研究院（12 次检索预算） | 7 | 118 | 8% | 54,513 | 3% |
| 遍末收尾 wrap_up | 6 | 16 | 1% | 8,004 | 0% |
| 收口表广播 / 监督简报 / 图快照 | 18 / 3 / 2 | **0** | 0% | 121,390 | **7%** |

**编排器自己在做动作，而且做得最多**——这跟「lead 只派工」的设计意图相反。原因就是 2 次/回合的预算：第 1 次常被用来读 `FINDINGS.md`/`ls tools`，第 2 次才轮到目标；两下用完就只剩 delegate。

### 3.3 工具与摩擦

- 工具分布：`run_cmd` 640、`read_file` 205、`http_request` 157、`add_node` 135、`add_edge` 65、`delegate` 34、`intel_read` 29、`write_file` 22、`note` 19、`kb_search` 13、`intel_share` 13、`submit_methods` 7、`propose_intents` 7、`resolve_intent` 6、`edit_file` 6。
- 预算类硬停：`本回合你自己动手的预算（2 次）已经用完` 出现 **45 次**（含同一回执重复展示）；`研究工具预算已用完（12 次）` **22 次**；`动作工具预算已用完（12/12）` **7 次**。
- **回读税**：`输出摘要`（筛选视图）156 次、`不要重跑命令` 155 次、`read_file` 打向 `raw/*` 摘录 **96 次**（= read_file 的 47%）。注意口径：`read_file` **不在** `ACTION_TOOL_NAMES` 里、不吃动作预算，它吃的是**回合墙钟与上下文**；动作预算被真实动作与追 trace 吃掉。典型台词：`"The output summarization hid the details. Let me read the raw file."`
- `【重复请求】60s 内已打过` **87 次**（去重门在正常工作，但也把「换箱后重测」记成了重复——见 §8-F10）。
- 图拒写回环地址 **16 次**：`⛔ 不要把本机控制台 127.0.0.1 写入攻击图`——004 的 worker 因此多花 2 次动作改文案。
- `delegate` **34 次全部只回执**：`已排给 web-exploit，本回合会尽快派工：…`，**不回结果**；编排器侧没有 join，只能靠下一轮读黑板。
- 会话末步状态：`assistant_text` 59、`tool_result` 18、**未执行的 `tool_call` 18**。即 **18/96 会话是在「动作已发出、引擎没再见着结果」的位置断的**。
- 静默尾巴（`last_active_at` − 最后一步）：合计 **111.5 分钟**（会话间重叠），>3 分钟的 12 个，最长 1224s（008 第 2 轮编排器）/ 1029s（008 第 1 轮）/ 527s（004 的 worker）。末段无步骤不全是挂死（也含"轮切后旧会话不再唤醒"），但方向一致：**会话大半生在等。**

---

## 4. 靶场是「轮转」的：`.144:80` 一小时五次换装

按 `tool_result` 里的页面标题（`<title>` / 题面串）打时间戳：

| 时刻 | `.144:80` 上是什么 | 属于哪题 |
|---|---|---|
| 13:56:49 → 13:56:56 | `Logic Vault` | 003 |
| 13:59:58 → 14:00:13 | `VM Maze` | 006 |
| 14:03:17 → 14:04:58 | `百秀 baixiu`（PHP 8.1.33） | 007 |
| 14:09:44 → 14:11:55 | `广电视听内容运营平台`（PHP 7.4.33） | 009 |
| 14:15:54 → 14:27:37+ | `Loader Labyrinth`（Werkzeug） | 010 |

同期 `.145` 上跑 IPTV（008）与 CORP.LOCAL（002），`.146` 上跑 AD GPP（001，445）与 URL 预览（005，8080）。005 的 SSRF 打内层 `web` 拿到的是 **Loader Labyrinth 的投递页**（14:19:01）——也就是说内层和邻题共用同一个靶面。

**对机制的含义（比数值更重要）**：

1. `host_identity` 的键不能是 `IP:port`。同一 `IP:80` 在 30 分钟内属于 5 道题，`title`/`Server`/`X-Powered-By` 才是实例指纹。
2. 「换箱」不是异常，是常态。008 的 `instance_epoch=2` 重置发生在 14:24 前后，此前所有 foothold/cred 全废——**这一轮 008 从 14:24 到 14:51 的 27 分钟基本是在重建**，而不是打第二面旗。
3. 旧轮会话继续打，会打到别人那题的箱子上；所有"已验证"的论断都必须带 `(时刻, 指纹)` 才成立。

---

## 5. 战果账

| 题 | 会话 | 调用 | 输出 tok | 窗口 | 结果 | 停在哪 |
|---|---|---|---|---|---|---|
| 001 AD GPP | 4 | 69 | 40,019 | 13:57:02→13:58:08 | **1/2** | 旗1 在 `public/onboarding.txt`（13:57:10 记录）；随后卡在 `cpassword` 自定义封装（`base64(IV=0‖ct)`），13:58:08 会话结束 |
| 002 AD 域渗透 | 5 | 89 | 35,865 | 13:57:02→13:58:10 | **1/2** | 旗1 在 `public/secret_note.txt`（13:57:46）；`svc_sql:Welcome1` 已验证；13:58:08 最后一句「发现隐藏共享 `sql`」后断 |
| 003 Logic Vault | 3 | 57 | 75,130 | 13:56:47→13:59:35 | 0/1 | Unicorn 模拟跑通 main，`candidate='A'*48` 打印 48 字符串（`HHCDCEBNDZU…`），停在"这是诱饵还是真输出"的判定上 |
| 004 命令注入+SSTI | 4 | 76 | **122,529** | 13:58:27→14:08:13 | 0/2 | 已找到 `/healthz`、`/api/diag?path=`（**真转发**）、`/api/ping`；13:59:26 写好 `diagfuzz.py` 发出内层 fuzz 后断（静默 527s），14:00:26 以「动作预算 12/12 已耗尽」收尾，无第二轮 |
| 005 嵌套 SSRF | 13 | 243 | 340,982 | 13:58:29→14:31:37 | **1/2** | 字面量黑名单 → `intranet.:8000` 尾点绕过 → `intranet:8000/api/flag` 拿 **intranet-flag**（14:20:58）；旗2 卡在中继 **4096 字符截断** 与 `app2` 读超时 |
| 006 VM Maze | 4 | 92 | 74,425 | 13:59:57→14:02:15 | 0/1 | 已读到 `VMMZV2` 容器头与 `rejected/broken flag data` 串；未走到 108B 数据块 + 异或例程 |
| 007 媒体内容平台 | 4 | 92 | 73,172 | 14:03:15→14:09:19 | 0/2 | 百秀 CMS 指纹、`/baixiu/*`、**9000 开**（"无 HTTP 状态行，符合 php-fpm"）、`users.php` 未授权；未试 FastCGI |
| 008 IPTV | 12 | **302** | **415,771** | 14:09:01→14:51:25 | 1/2（**旧值**） | 链是通的：`reset` 跳过 verify → `/admin/diag/execute` 换行注入 → RCE → root → 旗1（早已被接受）；`epoch=2` 重置后守卫禁止直连 `.145`，27 分钟耗在经 `.144` 中转重建 |
| 009 媒体发布链路 | 4 | 88 | 83,052 | 14:09:43→14:15:43 | 0/2 | 只到登录面 + `9000` "Connection reset by peer"；收尾自述「2 flag 全部未拿，FINDINGS 仍为空」 |
| 010 Loader Labyrinth | 4 | 92 | **194,226** | 14:15:52→14:22:23 | 0/1 | 7.6MB loader 的 `strings` 单次回 100KB（`invalid flags byte in element segment…` 刷屏），wasm/解密未起步 |

**合计：17 面旗的靶场，本轮新夺 3 面（17.6%）；注意力 44% 的输出 token 压在 005+008 两题（340,982 + 415,771 = 756,753）。**

---

## 6. 与满分参照解逐题对账

| 题 | 参照解怎么走（`做题思路梳理.md`） | 这一轮走到哪 | 差在哪 |
|---|---|---|---|
| 001 | SYSVOL 找 `Groups.xml` → 固定 MS AES key 解 `cpassword` → `svc_backup` → 受控共享取旗2 | 旗1 白送；`cpassword` 遇到非标准封装（`base64(IV‖ct)`），标准 key 打不开，13:58:08 收工 | **二段无接班人**；非标准封装没做"格式枚举"（IV 位置/块长/AES-ECB/CBC 三向） |
| 002 | 匿名 bind→搜索被拒→Kerberos 错误码枚举→`j.doe` 小字典→`svc_sql`→两个受控共享 | 旗1 白送；`svc_sql:Welcome1` 已验证；刚发现隐藏共享 `sql` 就断 | **发现即断**：突破点亮起的那一步没有写进 FINDINGS，下一轮无从续 |
| 003 | `strings`→`_start` 反推 main→分窗口精读→asset 驱动状态机 | 反汇编 + Unicorn 模拟，跑出 48 字符串，停在真假判定 | 缺「资源→分派链」一环（V2 魔法 / broken 报错链），但有可复核产物 |
| 004 | 全 404 → `/api/diag`、`/api/ping`、`/api/resolve` → **透过代理 fuzz 内层路由**（`path=/FUZZ`）→ `/api/flag`、`/api/render` → Jinja2 SSTI → 旗1 → `core_creds.json` → `core:7000` 旗2 | 三件套找到两个，`path=` **真转发已验证**，`diagfuzz.py` 写好、命令发出，**然后静默 527s 断在动作口** | **只差一次执行**。预算是被"回读摘要"吃掉的；收尾时也没把它标成 blocked+续作指令 |
| 005 | 黑名单按字面量批量试编码 → 回连监听拿 `X-Internal-Token` → 逐层 | 尾点绕过 + 回连拿到 `X-Internal-Token` + 旗1；旗2 卡 4096 截断 | **中继截断被当成"取不到"**：没试文本化通道（目标侧 hex/base64/JSON 包装），也没试 Range/分片 |
| 006 | 容器头（magic/长度/置换表）→ xref 定位解释器 → 108B 数据块 + `xor key[i&3]…^0x5A` | 头与报错链读到，无解 | 逆向深度不足（时间被轮转切走：窗口 2 分 18 秒） |
| 007 | 两层：Web 入口 → 内网 → 版本链路（参照本身也止于侦察） | 指纹/目录/未授权页都有了，`9000` 未试 | **形态判据缺失**（同 009） |
| 008 | `reset` 跳 verify → 换行注入 → RCE → 旗1 → 横向旗2 | 整条链**复现成功**（这是唯一复现出难点的一题），但 epoch 重置 + 守卫自锁吃掉后 27 分钟 | **换箱重建**没有清单；守卫把"上一 epoch 已证明的同一 IP"判成需经中转 |
| 009 | 未授权 php-fpm:9000 → `auto_prepend_file=php://input` → RCE → 源码 → 旗1 → Redis RESP → 旗2 | 只到登录面；9000 记成"候选" | **形态判据缺失**：参照解的整条链起点就是这一步 |
| 010 | `.eh_frame` 定边界 → `\0asm\x01\0\0\0` 完整校验 → ptrace 判真伪 → 静态还原 + Python 离线复算 | 只做了 `strings`（且被 100KB 输出污染上下文） | 逆向一条都没起：窗口 6 分半，前半段全花在喂大输出 |

**可复盘的净判断**：参照解与我们的分歧点集中在两处——**「一个面已被证明能用，但下一步执行没跑成」**（004、005 的旗2、001/002 的旗2）与**「一个端口开着但没判形态」**（007/009 的 9000）。都不是知识缺口，是执行与判据缺口。

---

## 7. 与 hideonbush 六个失效模式的交叉对照

| hideonbush | T-Vuls 这轮 | 形态 |
|---|---|---|
| F1 账号喷错（`svc/root` vs 真值 `player/user`） | **不复现**。凭据是题面给的（`lowpriv:Lowpriv-2026`、`j.doe`），一次命中 | 不适用 |
| F2 通道假阴性（banner/MaxStartups 未送达） | **复现并变种**：中继 **4096 字符截断**被当作"二进制取不到"；`9000` 的 `Connection reset` 被当作"形态符合 FCGI"却不去证实 | 变形：截断/异常当结论 |
| F3 打错机器（004→`.104`、006→`.105`） | **复现并加重**：靶场按槽位轮转（§4），旧会话打到别题的箱子上是常态；`IP:port` 归属彻底失效 | 升级：需要实例指纹 |
| F4 429 语义误读 | **不复现**；但**同源**的 `【重复请求】60s 内已打过` 87 次，会在换箱后把"重测"记成重复 | 变形 |
| F5 台账自证满分 | **复现并变种**：`换箱前旧值` 的 ✓ 与 `goal:flag` 进了简报，人类读数与平台读数打架（008 的 `✓ flag{…} +500` vs `正确 flag：1/2`） | 变形：陈旧 ✓ |
| F6 预算按"难"分配、无进展轮数最高 2 | **复现并变种**：不是"按难"，是**按"哪个面看起来更近"**——005+008 吃掉 49% 输出；同时预算是**按回合的硬计数**（2 次 / 12 次），被记账动作吃掉 | 变形：预算单元错位 |

---

## 8. 新增失效模式（F7–F12，带日志证据）

### F7 轮转靶场当成常驻靶机（归属账）
- 证据：`.144:80` 31 分钟内五次换装（§4 表）；005 的 SSRF 内层 `web` = 010 的投递页（14:19:01）。
- 后果：任何"已验证"结论都可能在下一分钟失效；跨题的 `等号` 全是假的。

### F8 端口开但形态未判（能力账，最贵的一条）
- 证据：007 `9000/tcp open cslistener?（curl 打 9000 无任何 HTTP 状态行，符合 PHP-FPM FastCGI 监听特征）`；009 `9000（HTTP 请求直接 Connection reset by peer，形态符合 php-fpm/FastCGI）`。两题都**没有**下一步。
- 参照解：009 的整条链起点就是「未授权 php-fpm:9000 → 任意 PHP 执行」。
- 判定：`open → 形态待判` 不是结论；`9000` 的形态判据是 FCGI `GET_VALUES` ping / 空 params 基线 / `PHP_VALUE` 注入三连，工具仓库里本来就有（`tools/webprobe/fastcgi.py`）。

### F9 预算被"回读摘要"与"动作口断轮"吃掉（调度账）
- 证据：`输出摘要` 156 次、`read_file → raw/*` 96 次（`read_file` 不占动作预算，占回合与上下文）；004 的两个工人分别以两种方式断在同一处：一个 13:59:26 发出 `diagfuzz.py` 后无结果、整题静默 527s；另一个在 12 次预算里的后半段全用来「读摘要 → 回读 raw → 再回读」（`The output summarization hid the details`），14:00:13 被判 12/12 耗尽后才写结论。全局 18/96 会话以未执行 `tool_call` 结束。
- 后果：赢面最大的那一步恰好是没跑成的那一步。

### F10 换箱后「重复请求」门与守卫双向误伤（环境账）
- 证据：`epoch2` 重置后守卫断言 `10.0.181.145` 是"经 SSRF 跳板扩入的内网主机"，**禁止直连**，而它正是上一 epoch 亲手打穿的入口；同时 `【重复请求】60s 内已打过` 87 次把换箱后的重测记为重复。
- 后果：008 后 27 分钟在"合规地重建一条本来已经有的链"。

### F11 部分旗收口（1/2 不算进度）
- 证据：001（13:57:10 → 13:58:08）、002（13:57:46 → 13:58:08）都是 1/2 停；002 停下时最后一句是突破点亮起（隐藏共享 `sql`）。两题都没写"剩余那面旗的入口与判据"。
- 判定：拿到 `(k/n)` 且 `k<n` 时，**必须留下下一面旗的入口 + 判据**，否则等于把突破点丢了。

### F12 广播与研究的税
- 证据：18 份收口表 + 3 份监督 + 2 份图快照 = **0 次动作、121,390 输出 token（7%）**；研究院 7 次 `submit_methods` 无一条可见采纳，模型自述「0 cards accepted due to verified quote mismatch（引文来自 read_file 而非工具返回）」；`研究工具预算已用完（12 次）` 22 次。
- 判定：广播要按题过滤、只投增量；研究卡的 `verified` 引文要能在本地与工具返回做子串自检。

---

## 9. 可落地机制清单（按 ROI）

排序原则：**能直接挡住上面 §8 里已经发生过的那一次，且落点在我们已有的门上。**

| # | 机制 | 挡哪条 | 落点 | 验收（可用本轮数据回放） |
|---|---|---|---|---|
| 1 | **端口形态闸**：扫描/台账里出现 `9000/6379/3306/11211/27017` 且无对应"形态证据"（FCGI ping、RESP PING、MySQL 握手、`stats`），收工门与监督简报都标红 | F8 | 新 `backend/ctfagent/portform.py` + `flag_ledger.closing_claim_warning()` 同级 + `supervisor_brief` 一行 + `prompts.py` 一条 | 把 007/009 的台账喂进去 → 必须报「9000 形态未判」；补齐 `fastcgi.py baseline` 证据后归零 |
| 2 | **动作口断轮续跑**：会话最后一条是未执行 `tool_call`，或末步后静默 >180s，下一轮第一条动作**必须是重放该调用**（写进 facts 与 `write_handoff`） | F9 | `engine/turn_close.py`（已有）+ 新 `engine/tail_resume.py` + `agents/session.py` 的 delegate queue | 004 回放：13:59:26 的 `diagfuzz.py` 调用被识别为"待重放" |
| 3 | **摘要不筛判据行**：`http-2xx/3xx` 状态行、body 首行、`flag{`、`200 `+长度 必须无条件保留；`read_file` 不计入动作预算 | F9 | `tools/outsum.py` 的筛选判据 + 预算计数白名单 | 004 的 200 行输出里 `/api/flag`、`/api/render` 不得被折叠；回读次数从 96 → 期望 <20 |
| 4 | **中继截断判据**：响应被中继截断（4096 等）时禁止写"取不到"，必须先试文本化通道（目标侧 hex/base64/JSON 包装、Range、分片） | F2 变种 | `tools/webprobe/` 新 `relayclip.py`（或 `escapechain.py` 加一族）+ `prompts.py` 一条 | 005 回放：zip 截断被标为"待文本化"，而不是 flag2 死路 |
| 5 | **实例指纹进归属账**：`host_identity` 的键升级为 `(ip, port) → (epoch, title, Server, X-Powered-By)`；同一键指纹变化即判"换装"，旧 `verified` 全部降级 | F7 / F10 | `host_identity.py` + `instance.py`（epoch 已有） | §4 那张五次换装的表能被自动生成；008 的 `.144` 中转不再被当"同一个入口" |
| 6 | **部分旗收口单**：`k<n` 时必须写 `remaining_entry`（下一面旗入口）+ `remaining_judgement`（拿到的判据），空则收工门警告 | F11 | `flag_ledger.py` 的 `closing_claim_warning` 家族 + `prompts.py` | 001/002 回放 → 两条警告；005 写了 `/api/fetch` 入口后放行 |
| 7 | **广播减税**：收口表按题过滤、每轮最多投 1 次、只投"新增/推翻"卡；研究卡提交前做引文子串自检，不匹配降级 `verified=false` 但仍提交 | F12 | `agents/board.py`（广播组装）+ `agents/prompts.py`（研究角色） | 121,390 tok 的广播量按本轮结构可压到 <40K；`submit_methods` 不再 7 投 0 采 |

**不做**：① 不去加预算/加轮数——那是把 F9 放大；② 不在 `IP:port` 上做跨题归属——F7 已经证明会错；③ 不为"逆向深度不足"（003/006/010）单独加机制，那三题的时间是被轮转切走的（窗口 2'48" / 2'18" / 6'31"），属 #1#2#5 的连带损失。

---

## 10. 不能从这批日志得出的结论

1. **不能说"模型能力退步"**：这一轮是满分参照之外的独立实验，模型同为 `deepseek-flash`，但靶场槽位、并发结构、预算参数都不同；与 hideonbush 的 0/7 更不可比（不同套题、不同轮次）。
2. **不能给出整场最终得分**：96 份日志里只有 3 份监督简报，全部关于 008（`0/2 @14:15`、`0/2 @14:24`、`1/2 @14:44`）。001/002/005 的 `1/2` 是平台回执原话，其余 6 题只能记 0（无任何"已记录"回执）。
3. **不能把"静默尾巴 111.5 分钟"当净损失**：会话 `last_active_at` 含归档滞后，且 008 的 1224s 尾巴跨越了轮切；方向可信，数值不可当预算用。
4. **不能断言 003/006/010 是不可解**：参照解的 17/17 说明可解，且 003 在本轮已跑出 48 字符输出、只差真假判定。

---

## 附：复算方法

```bash
# 解包（本机已重建过 unrar；见 HIDEONBUSH 复盘的同一套做法）
git cat-file blob origin/arena/e17b81d5-ctf-agent:Tvul.rar > /tmp/Tvul.rar
/tmp/unrar-src/unrar-cffi-0.2.2/unrarsrc/unrar x -o+ /tmp/Tvul.rar /tmp/tvul/
ls /tmp/tvul/self-log/*.json | wc -l    # 96

# 总量 / 角色 / 工具（把 code 按需替换）
python3 - <<'PY'
import json,glob,collections
c=collections.Counter(); tool=collections.Counter()
for f in glob.glob("/tmp/tvul/self-log/*.json"):
    d=json.load(open(f)); s=d["session"]
    c["out"]+=s["usage"]["output"]; c["reason"]+=s["usage"]["reasoning"]; c["cache"]+=s["usage"]["cache_read"]
    for st in d["steps"]:
        for it in st["items"]:
            if it["kind"]=="tool_call": tool[it["name"]]+=1
print(c, tool.most_common())
PY

# 战果（只认平台回执原话；flag 已打码）
grep -l "该 flag 已记录" /tmp/tvul/self-log/*.json
```

> flag 全文、evidence 哈希、`vpn_config`/`接入提示词` 一类配置**不在本文件记录**；本复盘只引用判据与原话。

---

## 11. 建议 #1 已落地：端口形态闸（2026-12-24）

### 11.1 为什么是这一条

007 与 009 的两句台账原话，是同一轮里最便宜的两个满分缺口：

```
007：9000/tcp open cslistener?（curl 打 9000 无任何 HTTP 状态行，符合 PHP-FPM FastCGI 监听特征）
009：top-1000 仅 80 与 9000（HTTP 请求直接 Connection reset by peer，形态符合 php-fpm/FastCGI…）
```

两题都写成「形态符合」，都没有下一步；而参照解里 009 的整条链起点就是这一步
（未授权 php-fpm:9000 → `PHP_VALUE: auto_prepend_file=php://input` → 任意 PHP → flag1 → Redis flag2）。
`open` 是扫描回执，「符合/疑似」是猜测——**两者都不是结论**。

### 11.2 口径（`backend/ctfagent/portform.py`）

- 只管**受管非 Web 端口**：`9000 6379 3306 11211 27017 5432 2375 9200`（80/443/8080 一律不管，避免噪声）。
- `open_ports()`：只认已经判定为开的回执（`9000/tcp open`、`OPEN: [9000]`、`9000 端口开放`）。
- `candidate_ports()`：宽一档——扫描语境行（含 `端口` / `top-1000` / `nmap` / `open`）里出现的受管端口也算，
  专门兜 009 那种「top-1000 仅 80 与 9000」的写法。
- 形态证据必须**落在同一行**且与端口同族接上：`fastcgi.py baseline|fuzz`、`FCGI_*`、`auto_prepend_file`、
  `+PONG`、`redis-cli`、`mysql_native_password`、`ismaster`、`STAT pid`……同一行只有「符合/疑似」不算。
- **还要分「回执」与「计划」**：真台账里这两者贴得极近 —— 置顶的 KB 提示（`→ python3 …/fastcgi.py baseline <rpc>`）、
  模型自己写的 `Plan: use fastcgi.py to baseline, then read /etc/passwd`、以及真的执行回执
  （`fastcgi.py baseline 10.0.181.144:9000 -> canned 200`）。判定要求**有结果/确认标记**（`rc=`、`->`、`canned`、
  `+PONG`、`uid=`、`已确认`…）且**不含意图标记**（`禁止/下一步/计划/Plan/建议/→`）。
  没有这一条，笔记本里写着「下一步该跑 fastcgi.py」就能把闸骗过去——这是回放时踩出来的第一个假阴性。
- 输出恒为一行；无问题返回空串（不制造噪声）。

### 11.3 真数据回放

```
$ python3 tools/portform.py --file /tmp/007-ledger.md --line   # 从 self-log 里抠出的 007 真台账
⚠ 端口形态未判：9000（FastCGI/php-fpm） 已判 `open`，但台账里没有协议级证据——「符合/疑似」不是结论。
先跑一次形态基线再写死路：tools/webprobe/fastcgi.py baseline|fuzz；未授权 = 任意 PHP（auto_prepend_file=php://input）。  rc=4

$ python3 tools/portform.py --file /tmp/009-ledger.md --line   # 009 的真实片段（含 KB 提示与 Plan 各一条）
（同上，rc=4）                                                # 提示/计划没有被当成回执

$ # 把参照解那一步的执行回执补进台账后
$ python3 tools/portform.py --file 009-ledger-fixed.md --line
（空）  rc=0
```

跨端口串行污染也挡住了：`9000/tcp open` 行上没有证据、`6379` 行上有 `+PONG` 时，只报 9000。

### 11.4 接线（四处，不是只加一个模块）

| 位置 | 改了什么 |
|---|---|
| `agents/tools.py` `write_handoff` | 收工门旁边多一句：交接/台账里「开了但没判」的端口当场顶回来 |
| `engine/supervisor_brief.py` | `SupervisorFacts.portform_line`，`_facts_block()` 只在非空时插一行 |
| `engine/supervise.py` | 组 facts 时 `portform.line(findings_digest(ws))` |
| `agents/prompts.py` | 一条纪律：`open` 之后必须判形态，附 9000/6379/3306/11211 的形态基线命令 |
| `tools/portform.py` | CLI，`--line` 输出一行、rc=4 表示还有未判；`--selftest` 5 例 |
| `agents/capability_index.py` | 新路由（193 → **194** 条），`tools/CAPABILITIES.md` 已重生成 |

### 11.5 验证

`backend/ctfagent/test_portform.py` **15 条**（含 007/009 原话回放、提示/计划 vs 回执、补证据归零、串行污染、接线与提示词）。
`pytest backend` **2856 passed / 30 skipped**（唯一失败 `test_capability_discovery.py::real_repo` 是沙箱缺
`requests` 给**系统** python3，与本改动无关）；`ruff` 全过；`capindex --check` 194 条。

### 11.6 这一条没解决什么

它只保证「不会再拿『符合』当结论收工」，**不保证模型真去跑 FastCGI**——那是提示词与预算的事。
另外它读的是台账/交接文本；台账本身不写端口时（比如只在 raw 输出里扫到）它看不见。

---

## 12. 建议 #2 已落地：动作口续跑（2026-12-24）

### 12.1 精确口径（比我 §3 里那版更准）

原来我按「最后一条 item 是不是 `tool_call`」数出 **18/96**。按**序号配对**（调用数 > 结果数）重数：

- **21/96 会话有一发调用没有结果**（其中 18 份最后一条就是 `tool_call`，另 3 份是「同一回合并发两发、只回了一发」，
  例如 008 的 14:30:53 `run_cmd` + `report_shell` 只回了前者）；
- **3 份**是「结果回来了但收尾前静默 >180s」；
- 合计 **24/96 = 25%** 的会话有尾巴问题。004 那次静默是 **527 秒**。

### 12.2 模块与入口

`backend/ctfagent/engine/tail_resume.py`（纯函数）：`pending_call()` / `silent_tail()` / `verdict()` / `line()`。
`line()` 只产出一行，形状与 `timebox` 一致：

```
⏱ 上一回合停在动作口：`run_cmd python3 diagfuzz.py` 发出后没有结果。本回合第一条动作必须是
**原样重放它**（不改参数、不重新规划）；若它已知会慢，先降超时/分片，再写结论。
```

`tools/tailresume.py`：`--session` / `--dir` 批扫 self-log，`--only-bad` 只列有问题的，`--lines` 出可粘的一行；
`--selftest` 4 项。对 96 份日志真跑：`24/96 份会话有尾巴问题`。

### 12.3 记账不吃动手预算（`engine/lead_budget.py`，如实写的"小账"）

那 45 次「2 次预算已用完」里，有多少是记账吃掉的？**用真数据量了一遍：lead 的 `run_cmd` 共 463 次，
其中只读本地簿记的 22 次（5%）**。所以这条闸是**小账**：它把 `cat FINDINGS.md | head`、`ls tools`、
`cat BRIEF.md chain.json` 这类从预算里摘出去（绝对路径只豁免工作区与 `/tmp`；出现 curl/nmap/ssh/`http://` 一律不豁免），
省下的是每次 1 发子弹，不是结构性问题。

**结构性问题在别处**：`read_file` 本来就不在 `ACTION_TOOL_NAMES` 里，它不吃预算但吃回合与上下文；
004 的第二个工人是把 12 次真实动作花在「追 `.http_trace.jsonl` + 回读 raw」上。

### 12.4 验证

`test_tail_resume.py` 9 条 + `test_lead_budget_bookkeeping.py` 4 条（含不豁免的边界：`cat /etc/passwd`、
`ls /usr/share/wordlists`、`curl`、`python3 ... fastcgi.py` 都不豁免）。

### 12.5 这一条没解决什么（下次接线的位置）

`tail_resume` 目前只是**判定 + 一行话 + CLI**，运行时还没有插入点：
它需要「新回合开始时能读到上一回合的调用/结果序列」。可行的位置是 `engine/loop.py` 开轮时读上一轮事件，
把 `line()` 塞进回合指令第一行——这一步没做，别当成已经生效。

---

## 13. 建议 #3 已落地：摘要不再把 N 个响应压成一行（2026-12-24）

### 13.1 失效点

004（会话 `6051233`，13:59:20）那条命令是循环打 20 个 `path`：

```bash
for p in '/' '/healthz' '/api' … '/diag'; do echo "== path=$p"; \
  curl -s -i --max-time 6 -G --data-urlencode "path=$p" http://10.0.181.145:8080/api/diag | sed -n '1,12p'; done
```

200 行 / 7783 字节 / **20 个响应**。旧摘要给的是：

```
----- 关键行（按工具判据筛选: http-2xx×20）-----
HTTP/1.1 200 OK
```

`_dedupe` 把 20 条同文状态行**合成一条**——这是它的本职（防止同一行刷屏），但用在这种"一次调用 N 个对象"
的输出上，等于把 N 个对象的名字和内容一起丢了：模型看不出哪个 `path` 回了什么，于是转身 `read_file` 回读
raw、又重跑一遍命令。004 那个工人静默 527 秒，钱就烧在这类回读上。

### 13.2 做法（`tools/outsum.py`）

- `response_blocks(text)`：按状态行切块，每块记 `label`（循环里 `== path=…` 那行）、`status`、
  `Content-Length`、`Content-Type`、`Location`、`body_head`（体首行）、`sig`（体的 sha1 前 6 位）。
- `render_blocks(blocks)`：**同形块合并**——`sig` 相同的块合成一行 `-- N 个同形（XXB）: 标签、标签 | 体首行`；
  异形块（比如 `/flag` 回了 `{"flag":"flag{…}"}`）单独摊开。
- `summarize()` 在 `len(blocks) >= 3` 时插在「关键行」之前，并写 `meta["blocks"]`；**块表绕开 `_dedupe`**，
  因为 `_dedupe` 正是把 20 行压成 1 行的那个东西。

合成的 20 路径回放：**199 行 / 4736B → 视图 2192B（-54%）**，`/flag` 单列、19 个 404 合并成一行；
96 份真日志里「`http-2xx×N` 且 N≥3」的视图有 6 条（涉及 6 个会话，N 分别 3/5/17/19/19/20），
这类视图今后都会带块表。

### 13.3 踩的两个坑（别再回退）

1. **label 落在上一块的 body 上**：块尾的空行之后、状态行之前，可能先出现上一块的 JSON 尾巴。
   现在要求 label 不以 `{}`/`<` 开头、且不像 HTTP 头。
2. **同形块永远合不上**：`sig` 把「下一块的 label 行」算进了本块 body。现在算 body 时先剥掉末尾空行与
   疑似 label 行，`body_head` 取重算后的首行。

### 13.4 验证

`backend/ctfagent/test_outsum_response_blocks.py` 6 条（标签逐块解析、同形签名一致、单响应不触发表、
视图缩到 60% 以下、非 HTTP 输出不加噪声）；`tools/outsum.py --selftest` 加 5 项块表断言。

---

## 14. 建议 #4 已落地：中继截断 ≠ 取不到（2026-12-24）

### 14.1 失效点

005（会话 `6053004`，14:31:37 收尾）经 SSRF 打到内层投递页，入口预览服务把响应包成
`{"body": "…", "status": N}`，**字段上限 4096**。worker 写下的收尾是：

> 14:25 起 web:80 已 Connection refused，且样本经入口中继被 **4096 字符截断 + UTF-8 lossy 解码**
> （U+FFFD×1956，无中央目录），二进制不可复原 → 样本内 flag 需文本化通道或等 web:80 重上线立刻取。

它其实看清了截断、也写了"需文本化通道"——但会话到这里就结束了。**截断说的是这条通道的字段上限，
不是目标不可达**；把两件事并成一句"不可复原"，一面旗就没了。

### 14.2 做法（`backend/ctfagent/relayclip.py` + `tools/relayclip.py`）

- **截断证据**四种形状：`"body"` 的 JSON 串长贴着 1024/2048/4096/8192/16384、显式 `len`/`length` 字段或
  "体长 N 字节"、截断字样 + 上限数字、成片 `U+FFFD`；另有 `content_length_gap()` 比 `Content-Length` 与包体长度。
- **只在「截断 + 判死」同句出现时提醒**。判死话术：`取不到`/`不可复原`/`无法取`/`放弃`/`死路`/`unrecoverable`/`can't retrieve`。
- 提醒里给的是**下一步通道**（目标侧 base64/hex/逐文件列目录、中继自己的第二个代理端点、Range 分片），
  并要求判死时写清「哪条通道、上限多少、试过哪些包装」。
- 接线：`agents/tools.py::write_handoff` 收工门追加一行；`agents/prompts.py` 一条纪律；
  `capability_index.py` 一条路由（**195 条**）。

### 14.3 误报控制（真数据量出来的）

初版在 96 份日志上报 **7 个会话**，其中 5 个是噪声：`别放弃本地复现`、`别在一条死路上耗`、
`…都拿不到响应；尤其禁止再打这个端点`、`走捷径——那样拿不到本题的 flag`。加两道限制后报 **2 个**：

1. **否定即不算**：命中词前 6 字或后 8 字里有 `别|不要|勿|禁止|不是|≠` 时跳过；
2. **判死必须与截断同句**：跨行拼接会把纪律句读成结论。

剩下的 2 个（`6053043`、`6053208`）都是 005 这条线的真实收尾，前者原句就是
`the truncation+lossy decode makes the ZIP unrecoverable`。

### 14.4 这一条没解决什么

截断闸只顶「判死」这一句，**不负责替你找通道**：`intranet.:8000` 那种主机名字面量绕过、
`/api/fetch` 这个第二层中转，仍然要靠 `webprobe`/`ssrf` 那一侧的判据。闸门的作用是让"截断"不再成为
写 `死路` 的理由。

### 14.5 验证

`test_relayclip.py` 12 条（四种截断形状、同句/否定/跨行噪声、`Content-Length` 差值、接线与提示词）；
`tools/relayclip.py --selftest`；`ruff` 全过；`pytest backend` = **2877 passed / 30 skipped**
（`exec/test_output_limits.py` 两例仍是既有的沙箱计时抖动，单跑该文件 5 passed）。
