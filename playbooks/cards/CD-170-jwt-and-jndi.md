# CD-170 JWT 空算法/弱密钥 + JNDI 白名单绕过
- **触发条件**
  - 会话/身份是 JWT；或后端有 `ldap://`/`ldaps://` 连接、URL 允许列表；
  - 登录后 role 由 token 决定；错误页暴露库版本（Tomcat/Spring）。
- **判据**
  - 先试 `alg=none`（服务端只验结构或信任 header alg），再试 HS256 弱密钥爆破，
    最后才是算法混淆（RS256→HS256 需要真实公钥 PEM）。
  - 允许列表若只做字符串比较：小写 scheme、`ldaps://`、十进制/十六进制 IP、
    userinfo、尾点都能过；先 `routebypass.py url` 生成变体，再打。
  - JNDI 版本决定 payload 形态：Tomcat 老版本 `BeanFactory` + EL 可用；
    新版本要本地反编译依赖确认（`java_dep_decompile.sh`），**不要靠版本记忆**。
- **命令**
  - `tools/cloudprobe/jwtkit.py forge --claims 'sub=admin,role=operator' --alg none`
  - `tools/cloudprobe/jwtkit.py crack <token> --wordlist <词表>`
  - `tools/cloudprobe/jwtkit.py algprobe --url <交换端点> --field <字段>`
  - `tools/webprobe/routebypass.py url --target 10.0.0.5:1389 --scheme ldap`
- **坑**
  - `alg=none` 大小写（None/NONE）与末尾点号变体；有的实现要求三段、有的接受两段；
  - JNDI 出网被禁时改用本地 gadget（先确认回连可达，`tools/conncheck.py`）。
- **预算**：none/弱密钥 ≤ 5 分钟；JNDI 不通先判出网，别连 payload。
