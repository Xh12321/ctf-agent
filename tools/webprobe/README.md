# webprobe —— 活体快打 HTTP 工具套(单文件×4,仅依赖 requests)

来源:env-3 复盘(2026-10-31,8/8 题)的轮次损耗分析。四个工具对应四类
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
