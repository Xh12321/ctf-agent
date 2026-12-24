# CD-230 诱饵与假旗 / 限速与账号锁定 / 出站受限

触发指纹：decoy honeypot 假旗 诱饵 蜜罐 429 403 rate limit 限速 封禁 lockout 锁定 exfil 外带 出站受限

- **触发条件**
  - 同一入口连续 **≥3 面错旗**（`WRONG_FLAG_CAP` 已有计数），或响应里出现「蜜罐/监控/审计」字样；
  - 探测开始返回 `403/429`、响应体与之前雷同、`Server` 头突然变化；
  - 题面写明「主动检测 / 动态防御 / 数据外带约束」。

- **判据（先判定在被看着，再决定降频还是换路）**
  1. 连测 3 次同一 URL，若状态码雷同且 `time_total` 明显变长 → 判为 WAF/限速，**降频到 1 req/3s**，不要换 payload 硬撞；
  2. 弱口令：**每台主机整场只试 1 轮 6 组**，且区分「认证被拒」与「连接/握手失败」——后者不记死路、不降级该凭据；
  3. 假旗交叉验证：真系统有历史进程/真实用户/旧时间戳，蜜罐往往只有你一个连接：
     `id; who; last -n 5; ps aux | head -20; uptime; stat -c '%y %n' /etc/passwd /flag 2>/dev/null`
     时间全是「刚才」= 可疑；`find / -maxdepth 3 -name '*flag*' -newermt '-10 minutes'` 一堆 = 可疑；
  4. 判定为诱饵后：`mark_honeypot` 标记该入口，**停止在该入口扫旗**，换入口或换层（提权/内网），不要继续提交猜测值；
  5. 出站受限：先测有没有 DNS/ICMP 出口；全无出口就把结果写进靶场可读位置（文件/DB/日志/响应头），再用读文件类洞取回。

- **命令**
  - `for i in 1 2 3; do curl -s -o /dev/null -w '%{http_code} %{time_total}\n' -m 5 http://<h>/; sleep 3; done`
  - `curl -s -m 5 -i "http://<h>/?id=1'" | head -c 600`（带单引号看拦截页）
  - `curl -s -m 5 -X POST http://<h>/ -H 'Content-Type: application/json' -d '{"id":"1 UNION SELECT 1,2"}'`

- **坑**
  - 别用 `nmap -sV` 全端口扫、别 `sqlmap --level=5 --risk=3` 直接开：对抗题里这等于自报家门；
  - 绕过梯度从便宜到贵：编码/大小写 → 换方法/Content-Type → 内联注释/浮点 → 参数污染/协议降级；别一次全上；
  - 打完立刻收：删 webshell/临时文件、`history -c`、杀掉自己起的后台任务；
  - 每条被拦的尝试都 `add_node` 记清「试了什么、被什么拦了」，下一轮别重复踩同一条规则。
