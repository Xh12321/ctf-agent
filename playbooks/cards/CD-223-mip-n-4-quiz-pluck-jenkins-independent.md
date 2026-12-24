# CD-223 MIP_N_4 Quiz / Pluck / Jenkins：独立 SQLi、上传依赖检查与直接 CLI

- **触发指纹**：MIP_N_4 / MIP-N-4；Web Based Quiz System SQLi（CVE-2022-32991）、Pluck CMS 认证模块上传（CVE-2023-50564）、Jenkins CLI 文件读取（CVE-2024-23897）分别直接暴露。

## applies

- Quiz、Pluck、Jenkins 的直接 HTTP 地址分别存在时，各自独立验证；不默认 Quiz 提供 Pluck 凭据，也不默认 Pluck 是访问 Jenkins 的跳板。
- Quiz 注入在自己的有效会话和实际参数上确认；Pluck 上传功能及版本吻合；Jenkins 版本、CLI 传输和匿名/账号权限满足对应读取前提。
- Pluck 的解包依赖必须先查，Jenkins CLI 优先在攻击侧连接直接暴露 URL。

## steps

1. **Quiz 独立 SQLi**：携带当前有效 Cookie 做合法/注入对照，确认 `welcome.php`/`eid` 等实际参数与列数，再从真实 schema 有界读取目标相关记录。
2. **Pluck 先查依赖**：登录当前 Pluck 后确认支持的模块格式、解包类/扩展及 `unzip`/`tar` 或等价 PHP ZIP/TAR 支持；区分缺依赖、目录不可写、后缀拒绝和鉴权失效。
3. **Pluck 独立上传**：选择与已确认依赖匹配的最小模块，只含随机无害 marker；从真实响应确定安装位置，再调用受支持入口验证脚本执行。
4. **Jenkins 直接基线**：直接访问平台给出的 Jenkins URL，确认实例指纹、CLI 模式和权限；从同一实例取得 `/jnlpJars/jenkins-cli.jar`，不要先假设需要转发。
5. **攻击侧 Java CLI**：以 `java -jar jenkins-cli.jar -s <DIRECT_JENKINS_URL> -http ...` 调用，用已知非敏感文件验证 args4j `@` 读取；匿名首行错误 oracle 与授权多行读取分开判定。
6. **分线留证**：Quiz 数据来源、Pluck 依赖与 marker、Jenkins 已知文件内容分别归档；只有直接 Jenkins 不可达时才评估已验证 HTTP 通道。

## verification

- Quiz：合法/注入差异可重复，记录可追溯到真实当前 schema，而非默认工具字典。
- Pluck：依赖结论与响应错误一致；marker 通过模块入口执行，不是仅显示压缩包内容或安装成功。
- Jenkins：下载的 jar 与 `-s` URL 属于同一直接实例；错误正文含已知文件首行或授权命令返回预期内容。
- 三条路线互不以前置成功为验收条件，Java 异常或 HTTP 200 本身不是文件读取证据。

## blockers

- 缺少解包类、ZIP 扩展或系统解包工具时，重复改 PHP payload 无效；没有受支持格式就记录硬阻断。
- 模块落在非 Web 根目录、路由未注册或脚本不执行时，Pluck RCE 未成立。
- Jenkins 已修复、CLI 传输禁用或权限不足时，区分首行 oracle 与完整读取能力；直接网络失败与鉴权失败不得混淆。

## 禁止无效路线

- 禁止默认横向或把 Quiz → Pluck → Jenkins 当作必经链，禁止未检查 unzip/tar/PHP 解包依赖就反复上传同一模块，禁止把缺失类的 500 当过滤器绕过。
- 禁止默认先在 Pluck 安装 Java、启动监听或搭建端口转发；直接 Jenkins 必须先试攻击侧 CLI。
- 禁止把 Quiz 的任何账号记录当作 Pluck/Jenkins 通用凭据，禁止跨端点无证据复用。
- 禁止把任何 Jenkins 报错、`@` 参数回显或 HTTP 200 写成任意文件读取，必须见到已知文件内容。
