# CD-217 Quiz / Pluck / Jenkins：模块依赖先行，Java CLI 在攻击侧执行

- **触发指纹**：Web Based Quiz System SQLi（CVE-2022-32991）→ Pluck CMS 认证模块上传（CVE-2023-50564）→ 内网 Jenkins CLI 文件读取（CVE-2024-23897）；出现 unzip/tar 依赖、端口转发或 `jenkins-cli.jar`。

## applies

- Quiz 的 `welcome.php`/`eid` 等参数已在 **自己的有效会话** 下确认可注入，且能从真实 schema 找到 Pluck 认证记录。
- Pluck 账号已登录，模块上传功能与版本前提吻合；上传点的解包实现及依赖可通过源码、页面错误或无害包确认。
- Pluck 立足点能到内网 Jenkins；已有可验证的 HTTP 转发通道把 Jenkins 暴露给攻击侧，而不是仅在容器内监听一个攻击机无法访问的端口。
- Jenkins 版本与 CLI/匿名权限满足 CVE-2024-23897 前提。普通 Jenkins Web 指纹或 CI 仓库题不应自动套用本卡。

## steps

1. **Quiz 凭据提取**：带登录 Cookie 做参数基线与列数确认，枚举当前 schema 后读取标作下一系统用途的记录。无需假设堆叠写或向数据库插入新账号。
2. **Pluck 上传前先查依赖**：确认应用支持的模块格式、实际解包类/扩展，以及目标是否存在 `unzip`/`tar` 等外部工具或等价 PHP ZIP/TAR 支持。先分辨“缺少解包器”“上传目录不可写”“后缀拒绝”和“鉴权失效”。
3. **用最小模块证明 RCE**：按已确认格式上传仅含随机 marker 的模块，从真实响应找安装位置，再调用其受支持的入口。不要在上传按钮返回成功时停止验收。
4. **核对下一跳和通道方向**：在 Pluck 上解析并访问已确认 Jenkins HTTP 服务。若 Pluck 没有 Java，不强行安装；用已有 Web 中继或受控反向转发把该 Jenkins 的 HTTP 端口交给攻击机。
5. **在攻击机运行匹配 Java CLI**：经通道取得该 Jenkins 自带的 `/jnlpJars/jenkins-cli.jar`，核对通道 URL 指向同一实例，然后在本机以 `java -jar jenkins-cli.jar -s <CHANNEL_URL> -http ...` 调用。
6. **用非敏感文件验证 args4j `@` 读取**：先选一个已知、非答案文件。匿名场景可能只在错误信息中回显首行；有明确可读权限的命令才可验证多行。把错误中的文件行与“命令不存在/鉴权拒绝”分开。

## verification

- Quiz：同一参数的合法/注入对照可重复，来源 schema 与凭据用途均有返回证据。
- Pluck：依赖探测结论与上传错误一致；随机 marker 通过模块入口执行，而不是仅显示压缩包内容。
- 转发：攻击机访问的是通道地址，返回的 Jenkins 指纹与 Pluck 侧基线一致；通道断开后不能继续伪造成功。
- Java CLI：CLI 在攻击机运行，`-s` 指向转发入口，下载的 jar 来自目标 Jenkins；不能把 Pluck 本机文件当成 Jenkins 文件。
- 文件读取：错误正文含已知文件的首行，或授权命令返回预期内容；单独一个 Java 异常不是读取证据。

## blockers

- 缺少 `unzip.class.php`、ZIP 扩展或系统解包工具时，重复改 PHP payload 无效；先选择与现有依赖匹配的受支持格式，不存在格式则记录阻断。
- 模块安装成功但文件落在非 Web 根目录、路由未注册或脚本不执行时，RCE 尚未成立。
- 只在 Pluck 容器内启动监听不会自动把端口发布给攻击机；必须验证宿主/通道映射和实际连接方向。
- 跳板没有 Java 或外网下载受限不是终点：jar 可从目标 Jenkins 获取，CLI 可移到攻击机；但没有可用 HTTP 通道才是硬阻断。
- Jenkins 已修复、CLI 传输禁用或匿名权限不足时，区分首行错误 oracle 与完整读取能力，不夸大结果。

## 禁止无效路线

- 禁止未检查 unzip/tar/PHP 解包依赖就反复上传同一模块，也禁止把缺失类的 500 当作过滤器绕过挑战。
- 禁止为了复用官方步骤而在跳板安装大型工具；优先转发到攻击机 Java CLI。
- 禁止把容器内 `socat TCP-LISTEN` 的监听成功当作攻击机可达，禁止未经基线核对就切换到另一个 Jenkins 实例。
- 禁止把任何 Jenkins 报错、HTTP 200 或 `@` 参数回显都写成任意文件读取；必须见到已知文件内容。
