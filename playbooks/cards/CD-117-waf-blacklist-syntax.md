# CD-117 WAF 黑名单禁的是"拼写"，不是"调用"

- **触发指纹**：`frog-waf` 类过滤器拦 `Constructor`、`Runtime`、`exec` 等**字面词**，
  但 sink 仍是 `buildConstraintViolationWithTemplate(userInput)`。
- **30 秒判决**：直接测上下文能力（`${7*7}`、`${"a".getClass()}`），
  **先确认表达式被执行**，再考虑 WAF。
- **破局动作**：
  1. 用反射把"被禁的类名"变成"运行时查表"：`${''.getClass().forName(...)}` /
     `Class.forName` 的字符串拼接/编码变体；
  2. `Runtime` 不可写就绕过它：`ProcessBuilder`、`ScriptEngineManager`、
     `java.lang.reflect` + `Method.invoke`；
  3. 回显别用 `toString`（数组会变 `[Ljava.lang.String;@...`）→
     用 `Arrays.toString(new String[]{...})` 或 `new String(...)`。
- **反例/坑**：`Constructor.newInstance` 经 EL 上下文会**静默退化成字面量**（g-28 实测），
  必须用 `Method.invoke(ctor, args...)` 显式调用。
- **出处**：g-28（700，22.9 min）。
