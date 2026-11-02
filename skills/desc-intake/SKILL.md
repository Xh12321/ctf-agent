---
name: desc-intake
description: >
  First-intake discipline for CTF briefs: extract credentials from the
  challenge description, map description keywords to vulnerability classes,
  interpret error signals (500-on-any-input is a SQL oracle, not a broken
  challenge), pick auth-bypass payloads in order, and rescan all routes
  after gaining any session. Call BEFORE recon-fanout when a challenge
  brief arrives. CTF only.
---

# 题面情报提取(读题第一动作)

读题顺序:**提取凭据 → 关键词映射 → 负面规则核对 → 打活体 → 立足后重扫**。
本 skill 在 `recon-fanout` 之前:题面是权威情报,多数题的"钥匙"就在描述文本里。

## 1. 凭据/密钥提取(最高优先级,近白送)

- 题面出现 账号/用户名/密码/口令/密钥/token/访问码/API Key/连接串 → **立即排期,第一时间尝试登录**,禁止留到未排期(题面直给凭据却漏排期导致丢分的案例真实存在——凭据到手即排期。)
- 提取到的凭据先交叉试:同凭据试全部入口、全部登录面一次。
- 失败≠丢弃:进入第 2 节关键词映射,凭据留作后续层的候选。
- 凭据同时登记台账:`python3 <REPO>/tools/loot/loot.py add --context <题面指纹> --kind <web|ssh|api|binary|cloud> --user <u> --secret <s>`。
- 开新题先查台账:`python3 <REPO>/tools/loot/loot.py list`,同类题(同组件/同风格)先试历史战利品。

## 2. 描述→漏洞类映射表

| 题面关键词 | 首选漏洞类 | 第二候选 |
|---|---|---|
| XML / 批量导入 / 解析 XML / SOAP | XXE(OOB + 本地实体) | 反序列化 |
| 外部导入 / URL 获取 / 内网工具 / 图片代理 / webhook | SSRF | 文件读取 / Redis 未授权 |
| 模板 / .tpl / 自定义渲染 / 邮件模板 / 用户自定义页面 | SSTI(Jinja2/Smarty/FreeMarker) | LFI |
| 组件名+版本(pydash/jQuery 插件/ThinkPHP/泛微/若依…) | 组件 CVE / 原型链污染 | 默认口令 |
| 旧版 OA / 办公系统 / 远程登录 / 运维面板 / 网管 | 已知产品 N-day | 产品默认口令(`lookup_device_defaults.py`) |
| Cookie/请求头带编码(八进制/base64/双编码) | 先解码再用 | 会话伪造检查 |
| 上传 / 附件 / 头像 / 导入文件 | 上传绕过→webshell | 解析漏洞 / .htaccess |
| 登录 / 认证 / 权限 / 越权提示 | SQLi 认证绕过(第 4 节) | 逻辑越权(IDOR) |
| 备份 / 导出 / 恢复 / 压缩包 | 敏感文件泄露 / 反序列化 | 路径穿越 |
| 对象存储 / K8s / 容器 / AK-SK 提示 | 云凭证泄露 | 配置错误/元数据服务 |
| 固件 / ELF / 字节码 / 序列号校验 | 二进制逆向(xor/fp 先扫) | 算法还原后解密数据 |

(通用渗透经验映射;命中即按对应漏洞类排期验证。)

## 3. 错误信号解读矩阵(不要把信号当坏题)

| 信号 | 解读 | 动作 |
|---|---|---|
| 登录/查询对**任意**输入均 500 | SQL 报错 oracle(形如 `WHERE username=<input> AND password=`,空结果取列抛异常) | 当注入点打,UNION 按列数补齐 |
| 302 + Set-Cookie(离开登录页) | 认证成功 | 立刻带会话重扫全部路由(第 5 节) |
| 401/403 | 路径存在 | `bypass-403`;看响应体细节 |
| 拦截页 / 406 / 特征头 | WAF | 读 skill `waf-bypass-methodology` |
| 精确文案"用户名或密码错误" | 输入已到达后端 | 用户名已知→注入/爆破;未知→先枚举 |
| 响应长度/耗时稳定差分 | 布尔 oracle | 逐位提取(回显/联合优先,时间通道最后) |
| 500 但页面其它功能正常 | 该路由独立报错 | 单点深挖,不是坏题 |

## 4. 认证绕过载荷矩阵(登录表单,按序尝试)

1. `' OR 1=1 LIMIT 1-- -`(经典首选;LIMIT 1 稳定取第一行,常直接拿到管理员会话)
2. `' OR 1=1-- -` / `admin'-- -` / `' OR '1'='1`
3. JSON/数组/多参数污染形态变体
4. 上述全败→用户名注入(`' UNION SELECT ...-- -` 借回显/cookie 外带)

**负面规则**:`#` 注释常无效(`-- -` 更稳);不要爆用户名;注入已可用回显/联合/报错时禁再用时间盲注。

外带通道(无直接回显时):UNION 结果放进 username 列 → Flask session cookie 外带(`rsplit(".",2)[0]` 再 zlib 解压);报错回显;OOB 先验证可达再依赖。

## 5. 立足后强制重扫(必做动作)

拿到**任何**会话/权限提升后,对全部已知路由做一次**认证态重扫**(含 `/admin`、`/debug`、`/export`、`/api`、`/backup`、robots、页面新菜单项):
- 认证后常出现未认证时不可见(302/404)的直通旗路由——重扫清单里的管理/导出类路径优先。
- 认证态下再看一遍:响应差异、隐藏按钮、注释、JS 里的新路由。
- DB 里没有旗时**不要**继续拖库——旗常在应用层路由里。

## 6. 二进制题补充(与 pentest-kit 二进制段配合)

- 口令/访问码优先从二进制本体找,顺序:`strings` → 全 256 键单字节 XOR(`binsecrets.py xor`)→ 常量指纹(`binsecrets.py fp`,识别 XTEA/RC4 结构/djb2/FNV)→ 关键词邻近(`near`)。
- 口令/访问码常以**单字节 XOR** 等轻混淆藏在二进制内;先扫混淆,再谈字典。
- 候选生成:`python3 <REPO>/tools/loot/loot.py gen --theme <题面关键词>`(≤64 条,用于访问码/门闩单点校验;身份面网络喷洒仍走 pentest-kit 阶梯)。

## 7. 云题面→攻击面映射(2026-10 追加,凭关键词对号入座)

| 题面关键词 | 优先攻击面 |
|---|---|
| 对象存储/S3/桶/path-style/静态资产 | 桶列举(`?list-type=2`/尾斜杠)→ 桶内 README/清单自曝私有桶 → 跨桶读(cloudprobe) |
| 无服务器/云函数/Lambda/管理门户 | 函数列表 + config/env 接口直读环境变量(凭据常明文) |
| 远程内容获取/代理/fetch/URL 获取 | SSRF → 先读 status/config 找 IMDS 真实端点(自定义主机名) → 角色临时凭据 |
| 临时凭证/SAS/STS/签名门户 | SAS 过权(sp=rwdlac)跨容器;列举被卡时做 query-smuggle(fuzz.py --encode-paths) |
| 身份平台/AAD/设备码/授权服务 | devicecode→token 直通;JWT decode 看载荷;弱 HMAC crack |
| 网关/联邦/身份联邦/架构迁移/兼容 | 迁移=legacy 兼容层:报错驱动找算法/路径约束;JWKS 上传点+jku 注入;tfstate 泄 root |
| 云主机/存储网关/多级访问控制 | 注册探索 → 通告/audit 泄信息 → 联邦换凭据 → 配置态文件(tfstate)找高权凭据 |

通用:云题先打**状态/配置/审计**三类接口再谈漏洞;拿到任何凭据先找配置态文件(tfstate/compose/runbook),配置态文件的凭据密度远高于权限面。
