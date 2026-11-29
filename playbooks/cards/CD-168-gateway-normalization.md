# CD-168 网关与后端解析不一致：路径/vhost/参数名
- **触发条件**
  - 直连受保护路径 403，但"换个分隔符"就 200；
  - 只有默认站点，但侧车/指标页出现别的 vhost 名；
  - WAF 按字面参数名拦（`q=` 被拦），后端按解码后的名字取参数。
- **判据**
  - 403/404 不是结论，是**两套解析器**：网关按 `/` 分段、后端把 `%5c`/`%2f`/`..;/`/`//`
    归一化成 `/`；网关不认的写法后端认，就是绕过。
  - 绕过必须以**内容差异**为证（新正文/长度/title）；200 空壳和 403 一样是失败。
  - vhost 名从旁路来：指标 labels（vhost/service/upstream/instance）、错误页、证书 SAN、
    源码默认值。先抓指标再猜域名。
  - 参数名编码只在**双值差分**成立时算通：同名字段两值响应不同=被读取。
- **命令**
  - `tools/webprobe/routebypass.py path --url 'http://h/admin/x' --public /login --needle 'employee'`
  - `routebypass.py host --url http://h/ --metrics http://h:9100/metrics --needle 'admin'`
  - `routebypass.py param --url 'http://h/search?q=hello' --field q --value hello`
  - `routebypass.py url --target 127.0.0.1:8080 --check 'http://h/fetch?url={P}'`（SSRF 允许列表）
- **坑**
  - 变体表里"状态码变了但正文一样"要按失败处理；
  - 双斜杠/点段有的容器会 301，先跟随再判；
  - WAF 只拦参数名时，值本身不用编码。
- **预算**：每类变体 ≤ 30 发；全灭先怀疑 needle 选错/鉴权在业务层。
