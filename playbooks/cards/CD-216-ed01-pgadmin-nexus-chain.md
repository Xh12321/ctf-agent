# CD-216 ED01 / PgAdmin / Nexus：认证后台 RCE 与原始路径横向

- **触发指纹**：ED01-CMS SQLi（CVE-2022-28524，必要时结合上传 CVE-2022-28525）→ 凭据登录 PgAdmin ≤7.6 后台 RCE（CVE-2023-5002）→ Nexus Repository 3 目录穿越（CVE-2024-4956）；涉及 storage marker、CSRF 或 preserve-path。

## applies

- ED01 注入点已经确认，并从实际 schema 中读到标明 PgAdmin 用途的认证材料；登录必须单独验证。
- PgAdmin 是受影响版本，且当前账号可使用 Storage Manager 与 Binary paths 设置。CVE-2023-5002 是 **认证后** 路径校验绕过，未认证直接调用不是默认路线。
- PgAdmin 执行位置可达内网 Nexus；Nexus 版本与 Jetty 路径处理符合 CVE-2024-4956。
- 中继、shell 和 HTTP 客户端都能保留编码斜杠/点段；任何一层归一化都可能使 Nexus 验证失真。

## steps

1. **从 ED01 获取有用途标记的凭据**：先确认注入类型和 schema，再读取实际存在的系统凭据记录。若另用上传能力，只以随机 marker 证明，不把上传当成 PgAdmin 登录的替代品。
2. **保持 PgAdmin 登录会话**：保存 Cookie，从当前页面获取新鲜 CSRF token，并让创建目录、读取设置和验证路径都在同一会话中完成。跨会话复制 token 或只带 Basic Auth 不足以证明请求有效。
3. **先创建真实存储路径**：在 Storage Manager 创建名称形如 `";<MARKER_COMMAND>;#` 的目录，使服务端确实产生该目录；从界面/响应解析当前账号对应的完整路径，不写死其它账号的目录。
4. **触发 Binary paths 校验并观察 marker**：把上一步真实路径填入 PostgreSQL Binary Path，携带当前 CSRF token 调用验证动作。命令用 `printf`/`id` 等随机无害标记；HTTP 200 或“路径有效”本身不等于命令执行。
5. **由 PgAdmin 访问固定 Nexus 目标**：先请求 Nexus 首页/已知资源证明网络方向，再构造编码斜杠与 `..` 的穿越路径。内层 curl 使用 `--path-as-is`，中继必须透传 raw path/query，先读取一个非敏感且已知的系统文件作基线。
6. **逐层留证据**：保存 ED01 的来源记录摘要、PgAdmin marker/CSRF 请求关联、Nexus 原始请求行与响应差异；敏感值只留在受控证据区，方法卡中写占位符。

## verification

- 凭据：PgAdmin 登录后能获得受保护页面和有效会话，匿名请求仍被拒绝。
- CSRF： token 与 Cookie 同属当前会话且未过期；缺失 token 的对照应返回可区分错误，而不是被误判为漏洞不存在。
- PgAdmin RCE：随机 marker 出现在验证输出、可核对的文件副作用或受控 OOB 回调中；仅目录创建成功不算。
- Nexus：原始请求行中的编码分隔符和点段未被客户端/代理改写，响应内容与已知文件基线一致且不是 Nexus 错误页。
- 链路：Nexus 请求确实从 PgAdmin 网络位置发出，不能误用攻击机本来就可达的另一服务作证据。

## blockers

- PgAdmin 未登录、CSRF 失效、目录未真实存在或账号存储路径推导错误，都会在到达命令解析前失败。
- Binary paths 的响应可能只给验证状态；没有 marker 时必须补独立副作用，不能编造 stdout。
- Nexus 前置代理解码一次、合并斜杠或规范化 `..` 时，调整的是 **传输保真**，不是无限增加编码层数。
- Nexus 已升级、路由不经过受影响处理器或返回统一错误页时，不把产品 banner 当作可利用证明。
- PgAdmin 到 Nexus 不通时先验证接口/路由和固定目标中继，不要从错误网络位置重复打同一 payload。

## 禁止无效路线

- 禁止对 CVE-2023-5002 反复尝试未认证 API；`login_required` 是该链的明确前提。
- 禁止只看路径校验 200 就报告 RCE，禁止忽略 CSRF/Cookie 后把 4xx 当成补丁。
- 禁止用会自动归一化路径的高级 URL 客户端直接否定 CVE-2024-4956，也禁止把错误页当文件内容。
- 禁止盲目爆破 PgAdmin 或扫描整个内网；优先消费 ED01 已泄露且用途明确的记录与已确认目标。
