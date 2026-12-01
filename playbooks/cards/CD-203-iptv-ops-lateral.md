# CD-203 运营商/IPTV 运维网：面板入口 → 内网横向 → 多段找旗

- **触发条件（只看行为）**
  - 题面/标题出现「IPTV / 广电 / 运维 / 网管 / STB / 机顶盒 / 管理网 / 资产」；
  - 入口是 Web 管理控制台（登录页 / 设备列表 / 诊断工具 / 配置导出）；
  - 已拿到一台机器的 shell，且 `ip a` / `route -n` 显示多个网段。

- **判据（长链题，不是单点 web）**
  1. **入口面板先找高危功能**，不要先猜目录：
     - 诊断类接口（ping / traceroute / 端口检测 / DNS 测试）→ **命令注入**第一优先；
     - 配置导出 / 备份下载 / 日志下载 → **凭证泄露**（ini/db/conf 里常有 DB/SSH/Redis 口令）；
     - 登录页 → 初始口令、厂商默认口令、验证码/越权。
  2. 拿到 shell 第一件事是**出图**，不是继续在这台机器上找 flag：
     `ip a`、`route -n`、`arp -n`、`/etc/hosts`、`ss -lntup`、`mount`、`env`、`cat /etc/resolv.conf`。
  3. 逐网段测活 + 扫服务（`fscan_run` 或 `lan_sweep`），按端口挑打法：
     - 6379 Redis → 未授权/弱口令 → `info`、`keys *`、配置里翻业务口令；
     - 3306 MySQL → 弱口令 → 库里的其他业务账号、后台口令；
     - 22 SSH → 复用前面拿到的明文口令 / 密钥；
     - 2375/2376 Docker API、2049 NFS、873 rsync、11211 memcached。
  4. **凭证收割清单**（横向的燃料）：`*.ini`、`*.conf`、`*.env`、`config.*`、`docker-compose.yml`、
     运维脚本（`*.sh`）、`crontab -l`、`~/.bash_history`、机顶盒/网管配置文件里的硬编码密钥。
  5. 每台主机都当成「可能有 flag」：`/flag*`、`/root/.flag*`、`env`、`secrets`、数据库表、
     部署目录、以及**堡垒机/跳板机上的高权账号**（长链题的最后一面旗常在这里）。

- **通道（镜像里已装，别找 chisel/frp）**
  - SOCKS：`ssh -D 1080 -N -f user@host` + `proxychains4 <cmd>`；
  - 单端口转发：`ssh -L 8080:target:80 user@host`、`socat TCP-LISTEN:8080,fork TCP:target:80`；
  - 口令复用：`sshpass -p '<pass>' ssh user@host`。

- **坑**
  - 拿到入口机 flag 就停 → 长链题会丢后面全部旗；
  - 只在入口机反复扫目录 → 内网段才是主战场；
  - 扫到一堆端口就用同一套 payload → 按服务挑打法；
  - 忘记看 `arp -n` / `route -n` → 漏掉多网段和下一跳；
  - 用 chisel/frp（镜像里没有）→ 用 ssh -D / socat 代替。
