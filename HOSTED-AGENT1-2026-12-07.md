# TSecBench 托管镜像 agent1 交付（2026-12-07）

## 交付文件

- 上传包：`/home/kali/Desktop/ctfer/bak/agent1.tar.gz`
- 镜像 tag（包内 manifest）：`ctf-agent:tsecbench`
- 镜像 ID：`sha256:7f20036fd5d4a9449fb79f7d84507183da0ad0bcea5e38f86ed25a848ed4c9cc`
- 镜像解压大小：2,070,654,907 bytes
- 上传包大小：2,035,101,117 bytes（1940.8 MB）
- SHA-256：`d2d67ed7c771a548077f81442b069877b840680a96945d3730d97f4d6a74c944`
- 低于平台 3GB 上限。

## 构建

```bash
cd /home/kali/Desktop/ctfer/bak/ctf-agent
bash scripts/export-hosted-image.sh \
  ctf-agent:tsecbench \
  /home/kali/Desktop/ctfer/bak/agent1.tar.gz
```

- 基于 `ctf-agent:comp2`，当前工作树源码覆盖，不重新下载大型依赖。
- 旧镜像保留 tag：`ctf-agent:tsecbench-prev`。
- 未提交 commit。

## 校验

- `docker load -i agent1.tar.gz` 成功，加载 ID 与构建一致。
- 包内 manifest tag 为 `ctf-agent:tsecbench`。
- `CTF_AGENT_HOSTED=1`
- `CTF_AGENT_PI_BASE_URL=http://api.deepseek.com.tsecbench.gw/v1`
- `CTF_AGENT_LLM_GATEWAY=1`
- `CTF_AGENT_BENCHMARK_MAX_CONCURRENCY=3`
- `CTF_AGENT_PI_PER_PROJECT=4`
- 纯 CTF `review_auto_ctf=False`、`finding_page_auto_ctf=False`。
- `cmd_wall_timeout=600`。
- research 回收保护 `_is_hunt_worker_role` 已在镜像源码中。
- 镜像内 `test_*.py`：0；数据库/对话文件：0；`tools/verify`：不存在。
- 未包含本地数据、工作区、VPN 或密钥。

## 上传

平台选择 `agent1.tar.gz`。运行时只需平台注入：

- `DEEPSEEK_API_KEY`
- `BENCHMARK_TOKEN`
- `BENCHMARK_BASE_URL`

不要额外设置 `CTF_AGENT_PI_PER_PROJECT`；镜像已固定为 4。
