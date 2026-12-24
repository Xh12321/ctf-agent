# agent2 / Pi 1.6.0 生产镜像交付（2026-12-08）

## 镜像

- Tag：`ctf-agent:tsecbench`
- 镜像 ID：`sha256:759158a35b8475b845937957e27ba9545ffffecb842023b61e89fcb483bc6738`
- 解压大小：2,146,158,586 bytes
- Pi：`1.6.0`
- Node：`v22.23.5`
- 旧镜像保留：
  - `ctf-agent:tsecbench-pi074`（Pi0.74.2）
  - `/home/kali/Desktop/ctfer/bak/agent1.tar.gz`

## 交付包

- `/home/kali/Desktop/ctfer/bak/agent2.tar.gz`
- 大小：2,110,322,368 bytes（2012.6 MB）
- SHA-256：`6bbe3ec7931ca8b7347756d1e20c1a0f382e68c0d1fd329bbb9181539c3cf7f8`
- 包内 tag：`ctf-agent:tsecbench`
- `docker load -i agent2.tar.gz` 成功，加载 ID 与生产 tag 一致。

## 构建改动

1. `Dockerfile.tsecbench`
   - 新增 `node:22-bookworm-slim` 构建阶段；
   - 固定 `PI_VERSION=1.6.0`；
   - 覆盖 comp2 中的 Node22.18/Pi0.74.2；
   - Pi 入口为 `dist/bundle/cli.js`。
2. `Dockerfile`、`Dockerfile.console`
   - Node `22.18.0 → 22.23.5`；
   - `npm install -g @earendil-works/pi-coding-agent@1.6.0` 固定版本。
3. `agents/pi_runtime.py`
   - 按 Pi 版本决定 `--thinking`：
     - Pi0.74 → `xhigh`
     - Pi1.6+ → `max`
   - 版本缓存 + 8 秒检测超时（0.74 冷启动约3.7秒）。

## 验证

- 生产 tag 内：`node v22.23.5`、`pi 1.6.0`；
- `pi_cli_version() == (1,6,0)`；
- `reverse`/升级阶段内部 `max`，`--thinking max`；
- `pi --thinking max --mode rpc` 启动正常；
- 当前 `ctfagent-tools.ts` 扩展加载并响应 abort，无错误；
- 镜像内 `test_*.py`：0；
- 导出脚本检查数据目录、工作区、网关、知识种子、Pi 扩展均通过；
- 全量回归：**2030 passed + 26 subtests**（构建前）；
- 未 commit。

## 注意

- 尚未用 Pi1.6 跑完整真实题；目前已验证版本、RPC、扩展加载、max thinking 参数。
- 正式接 TSecBench 后，需重点看 `pi session` 兼容、工具事件、长任务、多轮 prompt/abort。
- `agent2.tar.gz` 低于 3GB 上限。
