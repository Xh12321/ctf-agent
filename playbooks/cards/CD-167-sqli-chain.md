# CD-167 SQL 注入一条龙：引擎化载荷 + 编码通道 + 盲注抽取
- **触发条件**
  - 参数进查询（数字型/字符串型/表达式位置）；报错被吃掉时用布尔差分；
  - 有 WAF：`UNION SELECT` 被 403/406；或参数值里的引号/空格被过滤。
- **判据（按这个顺序，别跳）**
  1. **先判注入位置**：数字型不需要引号；字符串型要闭合；表达式位置（函数参数/ORDER BY）
     连空格引号都可能被过滤 → 用 `(`/`||`/`char()` 语法。
  2. **盲注先 true/false 校准**：`AND 1=1` vs `AND 1=2` 必须可区分；两条指纹相同 =
     没到 sink/被 WAF 全拦，不是"注入失败"。
  3. **WAF 通道按代价排序**：单次 URL 编码 → 双次 → `%uXXXX` → 非法 UTF-8 前缀
     （部分代理 fail-open）→ JSON `\uXXXX`；每种带 control，control 也被拦=通道无效。
  4. **能力按引擎选**：Postgres `pg_read_file/pg_ls_dir/dblink/COPY TO PROGRAM`；
     MySQL `LOAD_FILE/INTO OUTFILE`；SQLite `readfile()`；MSSQL `OPENROWSET/xp_cmdshell`。
- **命令**
  - `tools/webprobe/sqlchain.py payloads --db postgres --ctx string [--space-blocked --quote-blocked]`
  - `tools/webprobe/sqlchain.py waf --url 'http://h/s?q={P}'`
  - `tools/webprobe/sqlchain.py extract --url 'http://h/s?q={P}' --db sqlite --expr '(SELECT flag FROM secrets)' --encode dbl`
- **坑**
  - 双编码是"WAF 解一次、后端解两次"的前提，先确认后端确实二次解码；
  - 盲注字符集上限默认 127，中文/二进制要调 `--charset`（工具内 16 bit 分支）；
  - 数字型里用 `--ctx numeric`，字符串型别忘了注释符收尾。
- **预算**：校准 4 发内出结论；盲注 ≈ 7 发/字符，长度先抽；≥ 40 字符先想"有没有直读/报错回显"。
