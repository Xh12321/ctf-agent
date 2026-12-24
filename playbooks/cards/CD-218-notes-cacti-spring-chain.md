# CD-218 Notes / Cacti / Spring：DB 来源完整性与无 stdout 的 SpEL 验收

- **触发指纹**：Notes CMS SQLi（CVE-2023-7130）→ Cacti 认证 SQLi/RCE（CVE-2023-39361）→ Spring Cloud Function SpEL 命令执行（CVE-2022-22963）；出现 DB DNS/跨库来源、Cacti `rfilter`、无 stdout、touch 或 OOB。

## applies

- Notes 注入点已经确认，当前数据库连接实际能读到 Cacti 认证数据来源；不把“同库初始化副本”和“另一主机的实时数据库”混为一谈。
- 需要跨库或跨主机时，DB 用户权限、完整 schema 名、主机名解析和实际执行容器都经过验证；服务编排中的依赖声明不等于 DNS 别名。
- 获得的 Cacti 认证材料可独立登录；Cacti 版本、堆叠查询、插件 hook 与日志写入前提符合 CVE-2023-39361 路线。
- Cacti 立足点可达内网 Spring Cloud Function；目标是受影响的 `functionRouter` 路由表达式处理，而非任意 Spring 应用。

## steps

1. **Notes SQLi 先确认 DB 完整性**：记录 `DATABASE()`、数据库版本/实例标识和 `information_schema.schemata`；定位 Cacti 认证数据时保存完整 `schema.table` 来源与查询证据。
2. **核对 DB DNS 与边界**：若配置指向独立 DB 服务，从实际执行位置用 `getent hosts <db-name>` 和窄范围连接检查确认；若记录来自 Notes 当前库中的导入副本，就直接按该来源利用，不伪造跨主机查询成功。
3. **提取并验证 Cacti 身份**：读取必要认证字段后登录 Cacti，确认受保护页面和会话有效。优先走已认证路线，不为复现未授权 PoC 而额外开启访客权限。
4. **Cacti 认证 SQLi → RCE**：在 `graph_view.php` 的 `rfilter` 等实际参数上分别确认 SQL 上下文、堆叠写能力与 hook/log 触发条件；用随机无害 marker 写入并触发插件日志链。记录原配置，结束后恢复 hook/日志相关改动。
5. **从 Cacti 访问 Spring**：先验证内网 HTTP 基线，再向已确认的 `/functionRouter` 发送 `Content-Type: text/plain` 与 `spring.cloud.function.routing-expression` header。SpEL 中只放经过授权的无害命令，并正确处理多层引号。
6. **按无 stdout 模型验收**：命令的 HTTP 响应可能是 500 且没有命令输出。用 `touch <MARKER_FILE>` 产生唯一文件，再由独立文件读/容器证据核对；或让命令访问受控 OOB HTTP/DNS 监听器并携带随机、非敏感 token，以回调证明执行位置。

## verification

- DB：每条认证记录都能追溯到实际 schema、实例和查询；DNS 解析来自真正发起连接的容器，而不是攻击机。
- Cacti：登录状态与匿名基线不同；SQLi、hook 写入和 marker 执行分别留证据，避免一步失败被后续响应掩盖。
- Spring：路由和 header 确实到达 functionRouter；对照表达式不触发时没有相同 marker/callback。
- 无 stdout：`touch` 的成功以独立读回文件存在性为准；OOB 的成功以唯一 token、来源和时间关联为准。HTTP 500 既不是成功也不是失败的充分条件。
- 全链：marker/callback 能区分 Spring 与 Cacti 本机执行，不能只在 Cacti 上运行命令后宣称 Spring 已被利用。

## blockers

- 当前 DB 用户没有跨库权限、完整 schema 名错误或认证数据只是过期副本时，先修正来源，不无限枚举表名。
- DB 主机名不解析、服务未加入预期网络或执行容器选错时，`depends_on`/旧拓扑不能作为连通证据。
- Cacti 禁止堆叠查询、hook 未启用、日志不可写或 Web 用户权限不足时，链停在相应阶段；不要用登录成功替代 RCE 证明。
- Spring 无命令 stdout 是预期行为之一；若同时无独立文件读和 OOB 出站，只能标记“无法完整验收”，不能编造输出。
- OOB 回传被阻断时可换已控制的同网监听器或文件副作用，但必须先证明回传地址在 Spring 网络位置可达。

## 禁止无效路线

- 禁止仅凭表名猜跨库成功，禁止跳过 `DATABASE()`/实例/完整 schema/DNS 完整性核对。
- 禁止为了使用未授权 Cacti PoC 而改变访客配置；已有有效凭据时应保持最小改动。
- 禁止反复等待 SpEL 的 `id` stdout、把 500 正文当命令结果，或只用发起请求的时间戳证明执行。
- 禁止从攻击机直接打不可路由的 Spring，也禁止把 Cacti 本机 touch/OOB 结果冒充 Spring 侧证据。
