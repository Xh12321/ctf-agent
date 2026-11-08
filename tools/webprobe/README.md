# webprobe —— 活体快打 HTTP 工具套(单文件×4,仅依赖 requests)

来源:env-3 复盘(2026-10-31,8/8 题)+ 2026-11 跑分复盘的轮次损耗分析。工具对应各类
重复损耗:引号地狱、无标准枚举器、黑名单逐个手试、"token 用在哪"发散试。

| 工具 | 干什么 | 对应的典型损耗场景 |
|---|---|---|
| `probe.py` | 参数化单发探针:GET/POST/JSON/multipart/cookie-jar/正则提取/SSRF 外壳模式,输出状态桶摘要(status/len/sha1)可直 diff | bash 内嵌 curl+python 内联解析的引号灾难 |
| `fuzz.py` | 响应分桶枚举器:路径/参数名,直接或 SSRF 外壳隧道;**404 桶内异常也拎出来** | 无标准枚举器时每次临场手写扫描脚本 |
| `blacklist.py` | 错误回显黑名单画像:标准 payload 集(phptag/phpfunc/ssti/sqli/path)并发探测,BLOCKED/PASSED/CHANGED 三分类 | 上传/模板点黑名单逐个手试 |
| `polyglot.py` | 多重格式构造器:gif/png/jpg × zip/pdf(尾随追加或 PNG tEXt 结构内嵌),内置最小合法主格式字节 | 上传校验+次级格式题临场手拼二进制 |
| `oracleprobe.py` | 打分型检测 oracle 差分画像器:sweep 单词扫地板词,combos 地板词×全字典自动找压制组合(含不评分词) | 曾手动 40 轮猜词、组合空间漏掉非指示词 |
| `leakscan.py` | 响应侧凭据/旗扫描器:响应头+体的 flag/AKIA/JWT/密码 KV/敏感 cookie(含 URL 编码形态),--stdin 管道接 curl -i | 靠人工读 curl -i 裸输出碰运气 |
| `waffp.py` | WAF 规则画像器:单 token 探测矩阵(sqli/cmd 两语境),聚类封/放面,输出差集载荷建议 | payload 被拦后手写 30 发探测 |
| `credmatrix.py` | 凭据应用矩阵:已知路径 × {query 参数/路径段/header/Basic/Cookie} 全组合带凭据重扫,与基线 diff | 拿到 token 后"用在哪"发散手试 |
| `reflect_sink.py` | 反射点上下文/净化器画像(矩阵探针量化剥标签名/剥空格/剥引号/剥字面量/黑名单)+ 按上下文合成候选 + **判定状态机**(PASS/ARG_MISMATCH/BLACKLIST/DROPPED/REFLECTED) | 反射型题手推净化器、把"执行了但参数不对"误判成"没漏洞" |
| `objid_fuzz.py` | 对象 ID 越权分诊:先学"我的/不存在/存在非我"三种语义再 ±span 扫 + grid 粗扫;`--probe-url` 分离只读分类与动作端点,`--action --observe` 处理"后果在别处" | ID 类题盲扫、把 401 当成"不存在"、动作型接口看不到副作用 |
| `header_identity.py` | 身份头全拼写变体 × 值重放 diff;`sweep` 用**数字归一化签名**聚类找特权身份 | 头名拼写差一个连字符就误判"不认头";错误回显带 id 导致 sweep 噪声爆炸 |
| `include_probe.py` | include/require 四通道排名:直接读(编码×深度)→远程包含(内置任意路径载荷服务器)→data://→php://input | 只会 filter chain;不知道 sink 会拼固定后缀、服务器必须任意路径同载荷 |
| `method_matrix.py` | 鉴权方法矩阵(9 方法×大小写×覆盖头×`_method`),仅 2xx 内容算 BYPASS | 鉴权只挂在 GET/POST,试两个方法就判"要密码" |
| `param_names.py` | 参数命名变体 + **双值差分判活**(驼峰/下划线/别名) | 名字猜错被静默忽略,误读成"接口没这个参数" |
| `wizard.py` | 多步表单自动走流程(csrf/redirect/Host) + 逐字段注入探针 | 注入点在第 1 步,却一直在试最后一步 |
| `secondorder.py` | 二阶渲染点:写标记→扫全站→判 EVALUATED/RAW/ESCAPED | 只看写入响应,错过列表/详情/导出页的渲染 |
| `race.py` | 竞态:Barrier 对齐 + 逐轮与基线差分 + 命中即停 | 手写线程被串行化、命中页被后续请求覆盖 |
| `sinkpreflight.py` | sink 前置可行性:`timing`(判 SQL 是否真执行)/`deser`(判 cookie 是否真被反序列化) | 依赖没起来时反复换 payload 空转 |

## 快速上手

```bash
# 1. 单发探针(引号随便写)
python3 tools/webprobe/probe.py http://10.0.0.1/login -X POST -d user=admin -d 'pass=P@ss!123' \
    --extract 'token=[\w-]+' --save-cookies jar.txt

# 2. 带 jar 的页面提取
python3 tools/webprobe/probe.py http://10.0.0.1/dashboard --load-cookies jar.txt \
    --extract 'flag\{[^}]+\}'

# 3. SSRF 外壳:经 /probe 隧道打内层
python3 tools/webprobe/probe.py http://10.0.0.1/probe --ssrf-param target_url \
    --ssrf-target http://0xac120002:5000/debug/config --load-cookies jar.txt

# 4. 词表扫路径(SSRF 隧道 + 分桶)
python3 tools/webprobe/fuzz.py --proxy http://10.0.0.1/probe --proxy-param target_url \
    --base http://0xac120002:5000 --path-file /tmp/words.txt --cookie session=xxx \
    --proxy-status '状态码:</span> <span class="header-item">(\d+)'

# 5. 黑名单画像(上传点报违规详情时)
python3 tools/webprobe/blacklist.py --url http://10.0.0.1/upload.php \
    --field-name template --form --set phptag,phpfunc --block-regex '违规'

# 6. 拿到 token 后的凭据应用矩阵
python3 tools/webprobe/credmatrix.py --base http://<内网服务> \
    --token <泄露的token> --paths <已知路径逗号表>
```

## 纪律

- probe.py 是 Web 交互默认入口;bash 内联 curl+python 解析只允许单条管道。
- fuzz.py 与 dirsearch 互补:dirsearch 管公开 Web 目录;fuzz.py 管登录态
  API/SSRF 隧道/自定义词表(判据是分桶 diff,不只是非 404)。
- credmatrix.py 对应铁律:新凭据/token 到手,**必须**对全部已知端点带凭据
  重扫一遍,不许发散手试。
- OOB 外联回调用 `tools/oob/listen.py`(自检模式 `--self-test`)。
