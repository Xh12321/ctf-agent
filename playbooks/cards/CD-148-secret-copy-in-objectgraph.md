# CD-148 上下文为空 ≠ 拿不到密钥：框架对象图里的"配置副本"

- **触发指纹**
  - 模板注入成立（求值探针有结果），但**上下文是空的**：`render({})`、或 `{{ flag }}`/`{{ config }}` 都返回空；
  - 框架是 Django / Flask / Jinja2 / Twig / Spring 之一，且 **DEBUG 开着**；
  - 敏感配置在"配置表"里被**打码**（`SECRET_KEY: '****'`），看起来无路可走。

- **30 秒判决**
  ```bash
  tools/objgraph.py scan --engine django --url 'http://h/endpoint?n={P}'
  ```
  它按引擎列**高价值对象路径**并逐条打：命中就打 `HIT` 并抽值，全空则 `rc=3`
  （说明该点没真正进模板，别继续换载荷）。

- **破局动作（核心认知）**
  1. **配置表里的密钥被打码，但"运行时对象"里还留着明文副本。** 凡是需要做 HMAC/签名的
     子系统（会话、消息、CSRF、密码重置、cookie 签发）都必然持有 secret；
  2. Django 的一条实测通路：
     ```
     {{ messages.storages.0.signer.key }}   →  b'django.http.cookies'+SECRET_KEY
     ```
     消息存储的 cookie 签名器把 SECRET_KEY 前面**加了一个固定前缀**就存在实例属性上，
     去掉前缀即明文（`tools/objgraph.py extract` 会连前缀一起认出来）；
  3. 同一族还有：`request.session.items`（会话内容/散列）、`request.user.password`、
     `request.user.get_session_auth_hash`、`csrf_token`（由 secret 派生）、`debug.sql_queries`；
  4. Flask 系：`config` / `config['SECRET_KEY']` / `request.environ` / `session`；
     更深的逃逸走 `函数.__globals__` → `os`（注意 Django 模板会拦 `_` 开头的属性名）。

- **反例/坑**
  - **`{{ settings.SECRET_KEY }}` 通常就是空**（settings 默认不在模板上下文）——这**不代表**拿不到，
    只说明要用对象图而不是配置表；
  - Django 模板禁止属性名以 `_` 开头，所以 `__globals__`��类 dunder 逃逸在这条路上不通，
    **优先找"不给下划线"的实例属性**（`signer.key`、`session.items`）；
  - 列表要用**下标**而不是方法：`messages.storages.0` 可以，`messages.storages[0]` 不行；
  - 上下文处理器是否生效要单独验：`debug` 在 `INTERNAL_IPS` 未命中时就是空，
    别把"debug 为空"当成"注入失败"。

- **出处**：通用技术沉淀（框架签名子系统持有 secret 副本；已脱敏，路径形状与判据可复现）
