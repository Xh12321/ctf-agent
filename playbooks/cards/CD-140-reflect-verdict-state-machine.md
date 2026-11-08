# CD-140 反射型：判据状态机 + 按上下文合成（回显≠无漏洞）

- **触发条件（只看响应，不看题名）**
  - 用户输入出现在响应里，但"提交 `alert` 类载荷后什么都没发生"；
  - 响应里出现判定文案：`can't use: 'x'` / `alert with X instead of "XSS"` / `Good Luck` / `Congratulations`；
  - 服务端只做回显+校验，真正的执行发生在无头浏览器里。
- **判据状态机（缺一不可，先定类别再动手）**
  | 文案 | 含义 | 处置 |
  |---|---|---|
  | `can't use: '<tok>'` | 该 token 被点名拦 | 换 token，不要改大小写硬试 |
  | `alert with X instead of "XSS"` | **载荷已执行**，只是参数不是字面量 | 用 `"XS"+"S"` / `String.fromCharCode`；多半是服务端把字面量 `XSS` 删了 |
  | 载荷整体消失 | 净化器删 | 换上下文（属性注入**不需要 `<`**） |
  | `Good Luck/Start` | 没进 sink | 先确认参数通道（GET/POST/参数名/必填字段） |
  | `Congratulations/flag{` | 通过 | 收工 |
- **反射上下文决定打法（先定位再选载荷）**
  - `value="...` → 属性注入：`" autofocus onfocus=alert(...) x="`，全程不出现 `<`；
  - 标签体 → 未闭合标签 ` <img/src="x"/onerror=alert(...)`（不带 `>` 可躲"剥 `<+字母`"）；
  - script 内 → 直接表达式，注意引号被剥时用 `String.fromCharCode`。
- **净化器画像要用"矩阵探针"量化，不要猜**
  空格 / `<+名字`（单趟还是多趟）/ 双引号 / 字面量 `XSS` / 花括号 / 点名黑名单，各一发即可判定；
  空格被剥就把属性分隔符换 `/`。
- **命令**：`python3 tools/webprobe/reflect_sink.py probe --url <U> --param <P> [--method post] [--cookie ..]`
- **预算**：画像 10 发内；候选合成后通常前 3 条命中。若连续多次返回 `ARG_MISMATCH` 且参数已是拼接写法，
  怀疑服务端把整个事件属性也滤了 → 回 `matrix` 重看画像，别重复试同一族。
