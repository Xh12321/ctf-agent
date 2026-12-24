# CD-224 MIP_N_5 Notes / Cacti / Spring：独立 SQLi 与 SpEL 带外证明

- **触发指纹**：MIP_N_5 / MIP-N-5；Notes CMS SQLi（CVE-2023-7130）、Cacti 认证 SQLi/RCE（CVE-2023-39361）、Spring Cloud Function SpEL（CVE-2022-22963）分别直接暴露；SpEL 无 stdout，需文件或 OOB 证明。

## applies

- Notes、Cacti、Spring 的平台直接地址分别可测时，不默认 Notes 数据库提供 Cacti 实时凭据，也不默认必须通过 Cacti 访问 Spring。
- Notes 注入、Cacti 当前会话/`rfilter` 等参数和 Spring `functionRouter` 路由均有当前实例证据。
- Cacti 所需的认证、堆叠查询、hook/log 条件与 Spring 受影响版本分别核对；已有合法会话时优先使用，不为 PoC 改配置。

## steps

1. **Notes 独立 SQLi**：直接入口做参数对照，记录 `DATABASE()`、实例和 `information_schema` 证据，再有界读取当前目标相关数据；不要预设跨库或跨主机来源。
2. **Cacti 独立会话**：使用已验证属于当前 Cacti 的认证材料登录，确认受保护页面；若来源只是导入副本或过期记录，分类为无效而不是反复复用。
3. **Cacti 独立 SQLi/RCE**：在真实 `rfilter` 等参数上分别确认 SQL 上下文、堆叠写能力与 hook/log 触发条件，用随机 marker 验证最小执行；保存并恢复临时配置。
4. **Spring 直接 SpEL**：直接请求已确认的 `/functionRouter`，使用 `Content-Type: text/plain` 和实际路由表达式 header，放入经授权的无害命令并正确处理多层引号。
5. **无 stdout 带外验收**：首选让命令访问受控 OOB HTTP/DNS 监听器并携带随机非敏感 token；也可创建唯一 marker 文件并用独立文件读核对。对照表达式不得产生相同回调/文件。
6. **分别记录执行位置**：Notes 数据证据、Cacti marker、Spring OOB/文件证据各自标明来源；只有直接 Spring 不可达且有授权通道时才另议中继。

## verification

- Notes：查询差异可重复，当前 DB 实例和完整 schema 来源明确，不用表名猜跨库成功。
- Cacti：登录、SQLi、配置写入和 marker 执行分别留证；登录成功不等于 RCE。
- Spring OOB：回调包含本次唯一 token，时间与请求关联且来源位置符合 Spring；DNS/HTTP 监听器日志是原始证据。
- 文件副作用：唯一文件由独立读回确认，对照请求无相同文件；HTTP 500 与无 stdout 都不是充分成功/失败条件。
- 不得把 Cacti 本机 marker 或 OOB 结果冒充 Spring 侧执行。

## blockers

- Notes 当前 DB 权限不足、数据为空或初始化不完整时，先修来源判断，不跨端点盲目枚举。
- Cacti 禁止堆叠、hook 未启用、日志不可写或权限不足时，仅阻断 Cacti RCE。
- Spring 无独立文件读且 OOB 出站被阻断时，只能标记无法完整验收；可换已控制的可达监听器，但不能编造输出。

## 禁止无效路线

- 禁止默认沿 Notes → Cacti → Spring 横向，禁止跳过直接地址而先建中继。
- 禁止把 DB 依赖声明、旧拓扑或同名表当作实时凭据来源与网络连通证据。
- 禁止为了未授权 Cacti PoC 改变访客配置，或只用登录成功替代执行证明。
- 禁止反复等待 SpEL 的 `id` stdout、把 500 正文当结果，或只用请求时间戳冒充 OOB 证据。
