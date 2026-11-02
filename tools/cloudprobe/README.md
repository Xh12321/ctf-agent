# cloudprobe —— 云与身份平面工具集

对象存储协议侦察 + JWT/联邦一条龙。单文件 × 2,仅依赖 `requests`。

| 工具 | 子命令 | 干什么 | 典型损耗场景 |
|---|---|---|---|
| `cloudprobe.py` | `s3buckets` / `s3ls` / `s3get` | S3 兼容(MinIO/Riot/path-style)桶-对象三层:列举+读;匿名或 SigV4(`--ak/--sk`) | 桶列举手写 curl+XML 肉眼解析 |
| `cloudprobe.py` | `azls` / `azget` | Azure Blob 容器列举+读,SAS 经 `--sas` 并入查询(与 restype/comp 共存) | SAS 参数拼接打错重来 |
| `jwtkit.py` | `decode` | header/payload pretty + exp 检查 | base64 手解 |
| `jwtkit.py` | `jwks` / `forge` | oct 对称键 JWKS 生成;HS256 签发(kid/jku/任意 header 注入模板) | 内联 python 造假 token |
| `jwtkit.py` | `crack` | HS256 弱密钥字典爆破(多线程) | 手写循环试密钥 |

## 配套打法(详见 skills/lib-gadgets §7 与 pentest-kit「云与身份平面」)

- 桶内容(README/runbook/清单)优先于桶名盲猜;账户级 SAS(`sp=rwdlac&srt=sco`)先试跨容器。
- 拼接型网关(签名门户)用 `webprobe/fuzz.py --encode-paths --query-suffix '<哑必填参数>'` 做 query-smuggle。
- JWT 验证器报错驱动指纹:算法白名单 / jku 路径约束,逐项试探比猜协议快。

## 测试

`backend/ctfagent/agents/test_toolkit_cloud.py`(本地 mock 服务器,零外网)。
