# CD-215 Apache / Spring / Node-Redis wrapper：先辨传输协议再串联 RCE

- **触发指纹**：Apache 2.4.49 路径穿越/CGI RCE（CVE-2021-41773）→ Spring4Shell（CVE-2022-22965）→ Node-Redis HTTP wrapper / Redis Lua 沙箱逃逸（CVE-2022-0543）；端口虽像 Redis，实际响应却是 HTTP。

## applies

- Apache 的版本、别名和 CGI/CGID 配置均经真实请求确认；只有路径读取而没有 CGI 执行条件时，不得宣称 Apache RCE。
- Apache 立足点能到 Spring；Spring 是受影响的数据绑定部署，并满足 Spring4Shell 所需的 Tomcat/WAR、JDK 与可写访问日志等前提。
- Spring 立足点能到下一跳；下一跳若是 Express/ioredis 一类包装器，攻击面是 **HTTP 查询参数**，不是直接暴露的 RESP 协议。
- 只有确认 wrapper 后端确为受影响 Redis/Lua 环境，才使用 CVE-2022-0543；Node 版本或端口数字本身不是该 CVE 的证据。

## steps

1. **分开验证 Apache 两种能力**：以保留原始路径的客户端验证编码点段读取；再单独验证 CGI 路径能否执行随机 marker。客户端不得预先归一化 `..` 或编码斜杠。
2. **从 Apache 侧做窄范围发现**：只探测已解析/已确认的 Spring 地址，记录 HTTP banner 和路由。通过 Apache 执行内层 `curl` 时，把 URL、header 和 body 分层编码，避免外层 shell 吃掉内层 payload。
3. **验证 Spring4Shell 前置与写入结果**：按实际部署使用数据绑定修改访问日志配置的路线，先写最小 JSP marker，再通过 Spring HTTP 服务请求它。完成后恢复被修改的日志 pattern，避免持续污染和日志膨胀。
4. **识别 Node-Redis wrapper**：检查 `Content-Type`、HTTP 状态行、Express 错误和源码/路由。典型形状是 `GET /?url=<COMMAND>` 或 `GET /eval?url=<COMMAND>`；这里的 `url` 参数承载命令字符串，并不是让 wrapper 请求的 URL。
5. **沿 Apache → Spring → wrapper 发无害证明**：将命令作为 query 值按 URL 编码一次，保留内层 HTTP 语义，由 wrapper 返回随机 marker。只有绕过 wrapper、直连后端 Redis 的通道也得到确认时，才另评估原生 EVAL/RESP。

## verification

- Apache：编码路径读取与 CGI marker 分别验收；其中任一失败都不能替代另一项。
- Spring：JSP marker 的内容是本次写入且可重复执行，不能只凭设置参数请求返回 200。
- 协议：用 HTTP/1.1 状态行和文本/JSON 响应证明 wrapper；向它发送 RESP 后超时不是 Redis 漏洞验证。
- wrapper：随机命令 marker 出现在 HTTP 正文，或经独立副作用确认；静态页面、Express 404 和后端连接错误均不算 RCE。
- 全链：记录每跳的执行位置和下一跳来源，证明 marker 来自 wrapper 后端而非 Apache/Spring 本机。

## blockers

- Apache 只读不能执行、CGI 未启用或方法被拦截时，停止照搬 CGI RCE；可另找已证实的转发能力，但不能伪造立足点。
- Spring 非受影响部署、JSP 不解析、日志目录不可写或参数被外层提前解码时，先修前提与编码，不换 CVE 名硬打。
- wrapper 的 500 可能只是 Redis 主机名不可解析、认证失败或库路径不符；读取错误类型后再判断，不能当作命令成功。
- `url` 参数中的引号会被应用转义，外层 shell 又会做一层展开；必须分别处理应用转义与传输编码。
- 后端 Redis 不可达或发行版不具备受影响 Lua 库时，HTTP 包装器存在不等于 CVE-2022-0543 成立。

## 禁止无效路线

- 禁止把 Node-Redis HTTP wrapper 当成原生 Redis，禁止对它直接套 `redis-cli`、RESP 或 Lua 网络报文。
- 禁止仅凭开放端口、Node 指纹或官方链名称跳过 HTTP 路由识别。
- 禁止让 curl/代理归一化 Apache 原始路径；本卡的 Apache 阶段必须保留编码点段。
- 禁止在未恢复 Spring 日志配置时反复写大 payload，也禁止把多层请求合并成一次无法定位错误的操作。
