# CD-221 MIP_N_2 Apache / Spring / Redis wrapper：独立利用与文件系统错位

- **触发指纹**：MIP_N_2 / MIP-N-2；Apache CVE-2021-41773、Spring4Shell CVE-2022-22965、Node-Redis HTTP wrapper / CVE-2022-0543 分别直接暴露；命令落点与文件读取容器不一致。

## applies

- 平台给出的 Apache、Spring 和 wrapper 地址均可分别直接测试，不预设 Apache → Spring → Redis 的链式依赖。
- Apache 的版本、CGI 配置，Spring 的数据绑定/Tomcat/WAR/JDK/日志可写前提，以及 wrapper 的真实 HTTP 路由均分别确认。
- 只有后端 Redis/Lua 环境确属受影响版本时才使用 CVE-2022-0543；HTTP 包装器、Node 指纹或开放端口本身不是证据。

## steps

1. **Apache 独立验证**：用保留原始路径的客户端分别验证编码点段读取与 CGI 随机 marker 执行；读取和 RCE 是两项能力，不能互相替代。
2. **Spring 独立验证**：核对部署前提后按实际环境做最小数据绑定证明，写入唯一 JSP marker 并从同一 Spring HTTP 服务请求；记录并恢复临时日志配置。
3. **wrapper 协议识别**：检查状态行、Content-Type、Express/应用错误和源码，确认它是 HTTP query 包装器还是原生 RESP；对 HTTP 包装器按实际参数传递无害命令字符串。
4. **定位真实执行位置**：分别采集 wrapper 与后端可观察的 hostname、进程/容器和挂载信息；Lua/Redis 命令可能在 Redis 容器执行，而不是 Node wrapper 容器。
5. **处理文件系统错位**：每次写入使用唯一非敏感 marker，并从**同一执行上下文**读回或观察受控副作用；若另一容器看不到文件，记录文件系统边界，不把它误判为命令未执行。
6. **按端点收尾**：分别保存 Apache marker、Spring marker、wrapper/Redis 执行位置与副作用；直接地址不可达时才基于已验证通道另议中继。

## verification

- Apache：原始请求未被客户端归一化，路径读取与 CGI marker 分别得到真实响应证据。
- Spring：marker 是本次写入且可重复执行；设置参数返回 200 不是 RCE。
- wrapper：HTTP 正文或独立副作用能证明命令结果，且能区分 wrapper 进程与 Redis 后端。
- 文件系统：marker 的创建位置、读取位置和挂载命名空间均有记录；跨容器读不到不等于原位置不存在。
- 三端点任一项失败不否定其它端点已独立确认的结果。

## blockers

- Apache 无 CGI、Spring 部署前提不满足或 wrapper 后端不可达时，仅阻断对应路线。
- wrapper 返回 500 可能来自 DNS、认证、参数转义或后端连接；先读错误类型，不当作执行输出。
- 无独立文件读且跨容器副作用不可见时，只能标记未完整验收；可换同上下文读回或受控 OOB，但不能编造 stdout。

## 禁止无效路线

- 禁止把 Node-Redis HTTP wrapper 当原生 Redis 直接发送 RESP，也禁止因端口数字跳过协议识别。
- 禁止在 wrapper 容器找不到 marker 就否定 Redis 端执行，或把 wrapper 本机文件冒充后端文件。
- 禁止默认 Apache/Spring 是中继前置，禁止未验证直接地址就先横向或搭隧道。
- 禁止让客户端归一化 Apache 路径、持续污染 Spring 日志或用统一 200/500 判定所有端点。
