# TSecBench 托管镜像交接（2026-12-06）

## 可上传产物

- 镜像：`ctf-agent:tsecbench`
- 上传包：`/home/kali/Desktop/ctfer/bak/agent.tar.gz`
- 大小：**2,035,054,090 bytes（1940.8 MiB）**，低于 3GB 限制
- SHA-256：`d7135186957470b1293a22b25a63bd7b25784a054f13297601690862b61469c1`

已执行 `gzip -t` 和 `docker load -i` 回导入，均通过。平台导入该 tar.gz 不需要本机的 comp2 基底镜像。

## 托管模型出口

```text
http://api.deepseek.com.tsecbench.gw/v1
```

- Dockerfile 和入口均固定白名单地址；不再探测或回退公网。
- 托管环境拒绝非 HTTP、非白名单主机、非 `/v1` 路径的显式模型地址。
- BENCHMARK API 不走模型域名改写。
- API key 仅从运行时环境变量读取，不写入镜像。

## 启动与资源

- 入口自动启动 FastAPI 和 autopilot，自动拉题开打。
- 任务并发：3。
- 每项目 Pi：3。
- 全局 Pi 进程上限：32。
- 遍次预算：20/40/60 分钟，总上限 120 分钟，禁止第四遍自动延伸。
- 目标运行资源：8 核、16G；工作区和缓存有界，适配 20G 总存储。

smoke 已验证：入口日志出现固定网关，Pi models.json 地址正确，资源环境变量生效，健康检查返回 `ok=true`，Uvicorn 正常启动。

## 打包方式

`Dockerfile.tsecbench` 以本机已有的 `ctf-agent:comp2` 为基底，只覆盖当前工作树代码、入口、知识资产和 Pi 扩展，不重复安装大型公网依赖。构建上下文排除历史数据、验证答案、测试文件、VPN 和密钥材料。

```bash
cd /home/kali/Desktop/ctfer/bak/ctf-agent
bash scripts/export-hosted-image.sh ctf-agent:tsecbench /home/kali/Desktop/ctfer/bak/agent.tar.gz
```

导出脚本默认使用该托管 Dockerfile；如需全量重建，可显式设置 `DOCKERFILE=Dockerfile`。

## 清理与回归

- 删除 scout 中旧题专用固定凭据及保留预算逻辑；当前题面/证据显式凭据仍优先，通用小字典仍有界。
- 镜像不含历史库、工作区、对话、答案表、测试代码或旧题凭据。
- 全量回归：**1729 passed + 26 subtests**。
- `git diff --check`、入口/导出脚本 `bash -n`、无效字符扫描均通过。

## 平台运行变量

必填：`DEEPSEEK_API_KEY`（或 `ANTHROPIC_AUTH_TOKEN`）、`BENCHMARK_TOKEN`、`BENCHMARK_BASE_URL`。后两项由平台注入。无需配置 VPN，也无需在容器内访问公网模型端点。

详细说明：`deploy/HOSTED.md`。本包尚未实际上传平台；上传入口需使用平台控制台或平台提供的上传接口。
