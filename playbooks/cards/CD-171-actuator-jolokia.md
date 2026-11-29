# CD-171 Spring Actuator/Jolokia：Tomcat MBean 写 JSP
- **触发条件**
  - 根路径 404/空白，但 `/actuator`、`/actuator/health`、`/manage` 有响应；
  - index `_links` 含 `env`/`heapdump`/`jolokia`/`configprops`；
  - `/actuator/jolokia/list` 有 `Tomcat` 域（MBeanFactory/Valve/WebModule）。
- **判据**
  - `DiagnosticCommand` **不是**命令执行（只到 jcmd 级别）；写能力在 Tomcat MBean。
  - 三步缺一不可：① `createStandardContext(parent,path,docBase)` 把任意目录挂成 context；
    ② `AccessLogValve` 的 `directory/prefix/suffix/fileDateFormat` 改到目标目录；
    ③ 请求 URI 里带 JSP 代码让访问日志落盘成 `shell.jsp`，再经 ① 的 context 访问。
  - JSP 依赖 Jasper：Spring Boot 默认无 Jasper；没有就改 Valve 写 `WEB-INF/web.xml`。
- **命令**
  - `tools/webprobe/actuator.py scan --url http://h:8080`
  - `tools/webprobe/actuator.py jolokia --url http://h:8080/actuator/jolokia`
  - `tools/webprobe/actuator.py exploit --url http://h:8080 --cmd 'cat /flag*'`
- **坑**
  - heapdump 不是万能（堆里常无明文 flag），别把时间全花在 strings；
  - Valve `fileDateFormat` 必须设空，否则文件名带日期；
  - 全站 403 可能是 Tomcat `RemoteAddrValve` 白名单，换出口。
- **预算**：scan 1 分钟；exploit 一次 ≤ 10 分钟，卡住按四步逐一核对。
