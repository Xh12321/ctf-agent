# CD-212 多阶段全链路：每一面旗都在上一段的输出里

- **触发指纹**：`flag_count >= 2`，或题面出现「企业内网 / 多主机 / 全链路 / APT / 跳板 / DMZ」；
  平台题单里 `b-xx`、`MIP_*`、`Attack-Full-Chain-*` 基本都是这一类。

- **30 秒判决**：先回答三个问题——**我现在能读什么？能写什么？能连什么？**
  答不出来就说明还停在第一段，别急着找旗。

- **破局动作（六段）**：
  1. **入口**：根路径 / robots / backup / admin / uploads / API；找"能读、能写、能转发"的点
     （LFI、SSRF、任意文件读、上传、命令注入、备份目录里的代理脚本）。
     第一段通常是**信息泄露**，不是漏洞利用：备份目录、源码、公告直接给下一跳。
  2. **立足点**：LFI（先用 `....//` 双写绕过单次 `str_replace`）、上传（先看能不能直接 `.php`）、
     命令注入（先判 shell 语义：黑名单拦什么、`&&` 会不会被非 0 返回码短路、`%0A` 是否二次编码）。
  3. **主机内收集**（拿到读/执行立刻做）：
     `id; cat /entrypoint.sh; ls -la /challenge; cat /root/.bash_history; cat /etc/hosts; ip a; ip route; ip neigh; env; find / -perm -4000 -type f`
  4. **内网发现**：优先用题内现成的扫描器（`/backup/tunnel.php?action=scan`）；
     没有就用命令执行做轻量探活；结果落图 `host:port + 服务 + banner`；并发 ≤32，nmap 必 `-sT`。
  5. **横向**：按服务选字典（`tools/wordlists/service_creds.json`）：
     SSH `hydra -t 2~4`（密集 7 次封 14 分钟，先试题内泄露账号表）；Redis 先试无密码 `PING`；
     MySQL 优先源码里的 db 配置；面板**先枚举免认证 API**（`/api/config`、`/api/status` 常直接给 flag）。
     **优先复用现有 Web 入口做隧道**（上传的 PHP 中继、`proxy.php`、`tunnel.php`），不要等出网。
     跨网段优先级：① PHP HTTP 中继 → ② `chisel server --reverse` + `R:1080:socks` → ③ `ssh -N -R`。
     **容器内单独 `socat TCP-LISTEN` 不会发布到宿主机**，别当隧道。
  6. **提权/取旗**：先看 `entrypoint.sh` 与 SUID（很多题把 SUID 或凭据写在那）；
     旗位置优先级：`/challenge/flag*.txt` → `/tmp/flag.txt` → `/flag.txt` → 数据库 `flags` 表
     → 面板/API 的 `corporate_secret` → 备份 zip。

- **拿旗之后必做（30 秒）**：① 这面是在哪个身份/网络位置拿的？② 输出里有没有新 IP/账号/key/服务？
  ③ 新地址能不能连（不能就先修隧道）？④ 下一段按优先级：面板泄露 > 文件服务器/跳板机 SSH >
  数据库/缓存 > 核心业务系统。

- **凭据来源优先级（比上字典更高）**：
  ① 题内泄露（源码 config/db、`.env`、entrypoint、`.bash_history`、注入出的凭据表、公告/备注）
  → ② 产品默认值（vulhub 系列：`vulhub@example.com:vulhub`、`admin:vulhub`、Cacti `admin:admin`）
  → ③ 主题字典（泛微 `Weaver@2023` 只在泛微表里；`P@ssword` 只在系统通用表里）
  → ④ 最后才是通用弱口令表。

- **坑**：
  - 旗索引 ≠ 发现顺序（先交，平台会告诉第几面）；
  - 拿到命令执行不去看 `/etc/hosts` / `entrypoint.sh`，等于把下一跳的钥匙丢了；
  - 用 `&&` 拼注入命令会被 ping 的非 0 返回码短路；把 `%0A` 二次编码会失效；
  - 目录爆破在 `try_files` 回落的站上全是假 200（用 404/16 字节做基准）；
  - 容器"是不是真跳板"看实际网卡：`hostname -I` + `getent hosts`，别按 hint 里写的旧 IP 打；
    `depends_on` 不接网络、不产生 DNS 别名。
