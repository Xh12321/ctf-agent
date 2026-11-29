# CD-200 嵌套 / 链式 SSRF：用通道当腿，别用本机直连

- **触发条件（只看行为）**
  - 入口只有一层 Web，题目名/题面暗示"内网/三层/多跳"；
  - 找到一个 SSRF（`url=`/`target=`/`fetch`/`proxy`/`image`/`webhook` 这类参数），
    它能读回本机 `127.0.0.1` 或内网某个服务的响应；
  - 内层再出现一个"要访问 URL"的功能（第二跳 SSRF），或者内层是 Redis/MySQL/FastCGI
    这类**只认协议**的服务。
- **判据**
  - 本机 `http_request` 打内层地址返回 `Connection refused` / 超时，**而经 SSRF 参数打同一个地址有响应**
    → 这就是"通道"，不是"目标不通"；
  - 通道有回显（能看到内层响应）优先走 HTTP；无回显就转盲打（DNS/HTTP 打自己的监听器）；
  - 内层服务只认协议（Redis/FastCGI/MySQL）→ 用 `gopher://`，注意必须**整段 URL 编码**。
- **三步流程（照抄，别自由发挥）**
  1. **登记通道**：`report_pivot_capability(from_host=入口IP, to_host_or_ip=内层IP,
     mechanism=ssrf_direct, evidence=回显片段, template='http://入口/fetch?url={P}')`
     —— `template` 里的 `{P}` 就是"目标 URL 插进去的位置"，填了以后能反复复用；
  2. **摸内层**：`fscan_run(targets=内层网段, ports='22,80,443,3306,6379,8080')`
     （或 `lan_sweep`）。**不要**用 `http_request` 直连内层；
  3. **打第二跳**：`channel_request(channel=<通道id>, target='http://内层:8080/admin')`；
     若内层还有第二个 SSRF，再用它的参数做**第二条通道**，返回的 URL 继续
     `report_pivot_capability(..., template=...)` 登记 → `channel_request` 打第三层。
- **常见坑**
  - 内层地址要写**内网视角**的地址（`10.x`/`172.16-31.x`/`192.168.x`），写 `127.0.0.1` 打的是入口容器自己；
  - 只允许白名单域名 → 先打重定向/DNS rebinding，或看是否能 `@`/十进制 IP/`0.0.0.0` 绕过；
  - 云元数据 `169.254.169.254` 属于"链路本地"，**只能当证据，不能扩 Scope**，拿到凭据要直接用；
  - gopher 打 Redis 要一次成型（`CONFIG SET dir` + `SET` + `SAVE`），失败就换主从复制。
- **预算**：通道登记 ≤2 次；每个内层端口 ≤3 发；gopher 载荷 ≤5 种。打不动就回图看是不是漏了内层网段。
