# CD-143 数值型盲 oracle：布尔化 + ord 二分（别逐字符线性爆）

- **触发条件（只看响应）**
  - 提交的表达式被服务端求值，但**不回显结果**；
  - 只有某个数字随结果变化：表格行数、响应长度、JSON 字段、状态码；
  - 输入黑名单常见：`{` `}`（模板注入被禁），空格/引号/括号一般仍可用。
- **第一步永远是校准，不是爆破**
  - 用 `0 / 1 / 2 / 10` 四发判断 metric 与返回值的映射（线性？斜率几？只要 0 与 1 可区分就能用）；
  - 之后一切判断都走 `1 if <cond> else 0`，只依赖"两个 metric 值不同"。
- **找类链不要猜下标**
  - `().__class__.__bases__[0].__subclasses__()` 有几百项；
  - 正确做法：按 `.__init__.__globals__` 里是否含 `popen`/`os` 逐项**布尔探测**，
    或按 `__name__` 含 `wrap` 先定位；
  - 表达式里**不要写字面量花括号**（`{}` 常被黑名单拦），用 `dict()` 代替。
- **逐字符读回用 ord 二分，不是字表线性**
  - 字表 90 字符 × 42 位 ≈ 3780 发；ord 二分 ≈ 7 发/位 ≈ 300 发，差一个数量级；
  - 长度也用二分（`len(x) <= mid` 单调），先长度后内容。
- **自证**：读完拿结果去业务校验（`pow(m,e,n)==ct` 类）或看格式（长度/前缀），别直接提交。
- **命令**：
  - `python3 tools/oracle_num.py calibrate --url-tmpl 'http://h/a?term={x}' --metric int --json-key n`
  - `python3 tools/oracle_num.py filter    --url-tmpl ...`
  - `python3 tools/oracle_num.py findglobals --url-tmpl ... --key popen`
  - `python3 tools/oracle_num.py extract   --url-tmpl ... --str-expr 'open("/flag").read()' --max-len 128`
- **预算**：校准 4 发 + 过滤 40 发 + 类链 ≤ 900 发（通常前 200 命中）+ 提取 7×长度发。
