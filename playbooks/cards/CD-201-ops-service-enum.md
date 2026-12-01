# CD-201 运维网络：先枚举服务，再按服务挑打法

- **触发条件（只看行为）**
  - 题面/标题出现"运维 / 监控 / 运维网 / IPTV / 内网 / 资产 / 管理网"；
  - 入口 Web 拿到一个"内网资产列表 / 主机名 / 监控面板 / 跳板机"这类信息；
  - 入口本身能出网或被 SSRF 打通内网段。
- **判据**
  - **不要**对着 80 端口反复猜目录：运维网的价值在 **SNMP / SSH / Telnet / SMB / Redis / 数据库 / 监控端口**；
  - 只要能到内网段，第一动作永远是批量测绘，不是手工 curl；
  - 扫出服务后按端口挑打法（见下表），**不要对所有端口用同一套 payload**。
- **命令（按顺序，一次一条）**
  - 测绘：`fscan_run(targets='10.0.177.0/24', ports='21,22,23,80,111,161,389,443,445,1433,3306,3389,5432,6379,8080,8443,9200,10250,11211,2375,27017')`
  - 兜底：`lan_sweep(targets='10.0.177.0/24', ports='22,80,445,3306,6379,8080')`
  - 弱口令（确认是内网且题面允许）：`fscan_run(targets='10.0.177.5', modules='ssh,smb,redis,mysql')`
  - 单点深挖用现成客户端：`ssh`/`sshpass`、`snmpwalk -v2c -c public`、`nbtscan`、
    `redis-cli -h`、`mysql -h`、`smbclient -L`、`ldapsearch`
- **按端口挑打法**
  | 端口 | 先试什么 |
  |---|---|
  | 161/udp | `snmpwalk -v2c -c public` → 拿接口/进程/安装包/自定义 OID（IPTV/监控常把配置塞进 OID） |
  | 22 | 已知凭据复用 / 私钥（图上 loot 里的 id_rsa）/ 弱口令；登进去先 `ip a` 扩网 |
  | 23 | telnet 弱口令（admin/admin、root/root） |
  | 6379 | 未授权 `INFO`、写 crontab/authorized_keys |
  | 3306 | root 空口令 / 弱口令 → `--os-shell` |
  | 445/139 | `smbclient -L`、`rpcclient`、impacket `smbclient.py` |
  | 2375 | Docker API 未授权 → 起特权容器挂宿主 `/` |
  | 10250 | kubelet 未授权 → `pods` 执行 |
  | 8080/8443/9000 | 管理后台弱口令、Actuator、Nexus/Jenkins 未授权 |
- **坑**
  - fscan 扫出的"内网主机"必须 `report_pivot_capability` 扩 Scope，否则后续请求会被越界守卫拦；
  - SNMP 社区名先试 `public`/`private`/设备名，别再猜 10 个；
  - 每台主机**只打一个最可能的入口**，通了再横向，不要 20 个服务同时炸。
- **预算**：一轮 fscan ≤3 次（换网段/端口）；单主机深挖 ≤20 发；弱口令尝试 ≤30 组。

- **JS 渲染/表单交互**：页面是 SPA 或前端算签名时，先
  `python tools/render.py <url> --json` 看渲染结果；
  需要读 token/cookie 用 `--eval "document.cookie"`；
  需要登录/点按钮用 `--form "#user,admin" --click "text=登录"`。
