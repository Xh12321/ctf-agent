# CD-145 先判定 "sink 是否可达"，再决定要不要继续

- **触发条件（三种"越试越像没洞"的形态）**
  - 时间盲注：所有 payload 都在几十毫秒返回，换函数/换大小写/上 sqlmap 全无差别；
  - 反序列化：任意 cookie 都放行且响应一字不差，开始爆类名；
  - 动作/竞态：手动多线程跑了几百次，target 始终是同一句 denial。
- **判据（先判死，再决定投入）**
  | 形态 | 判据 | 结论 |
  |---|---|---|
  | 时间盲注 | 基线中位数 vs 延时 payload 中位数，差 < 0.5×预期 | **该点不执行 SQL**（DB 未部署/连接挂死/参数未进查询）→ 换题 |
  | 反序列化 | 正常串 / 畸形串 / 非 base64 三态响应完全一致 | **没到 sink**（cookie 没被 unserialize）→ 别爆类名 |
  | 竞态 | target 与基线连续 N 轮零差异 | 窗口没打开：trigger 不够慢 / 非全局状态 / 需求同 session |
  | 走私 | CL.TE、TE.CL、TE 混淆(tab/引号/大小写)、obs-fold、下划线头全被规范化或拒绝 | 该链路不解析矛盾 → 换链路（换前端/换协议） |
- **命令**
  - `tools/webprobe/sinkpreflight.py timing --url <U> --data-tpl 'f={V}' --payload "zq' OR SLEEP(3)-- -" --sleep 3 --repeats 3`
  - `tools/webprobe/sinkpreflight.py deser --url <U> --cookie-name data --malformed 'O:4:"ZZ":0:{}'`
  - `tools/webprobe/race.py run --trigger <慢请求> --target <权限检查> --rounds 200 --threads 16 --expect 'flag\{'`
- **反例/坑**
  - 把"依赖没起来"当成"再试一次"：这是整轮里最贵的浪费（单题可吞 30-60 min）；
  - 竞态测试里线程没有屏障对齐，实际被 GIL/连接串行化，等于没并发；
  - 命中一次不保存证据，被后续请求覆盖后又归零。
- **预算**：每个判据 3-6 发；判定 "不可达" 后**立即换题**，同族最多再试一次建模。
