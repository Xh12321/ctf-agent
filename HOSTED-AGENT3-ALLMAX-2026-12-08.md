# agent3 / 全角色 max + Pi1.6 托管镜像（2026-12-08）

## 镜像

- Tag：`ctf-agent:tsecbench`
- 镜像 ID：`sha256:6b382a439864b33a2f6a87002336c2a85e7773acb899c54ad07d2a5d8c33d86c`
- 解压大小：2,146,158,506 bytes
- Pi：`1.6.0`
- Node：`v22.23.5`
- 所有正式/内部角色 reasoning：**max**

## 交付包

- `/home/kali/Desktop/ctfer/bak/agent3.tar.gz`
- 大小：2,110,319,246 bytes（2012.6 MB）
- SHA-256：`0666f428d8b3d0116a6810801318fde4f020b2ca757f491b229df29947c7ff98`
- 包内 tag：`ctf-agent:tsecbench`
- `docker load` 成功，加载 ID 与构建一致
- 旧包保留：`agent1.tar.gz`、`agent2.tar.gz`

## 验证

镜像内实测：

- `node v22.23.5`
- `pi 1.6.0`
- `pi_cli_supports_max=True`
- 角色映射：
  - lead/recon/flag-hunt/web-exploit/reverse/protocol-model/supervisor/report/evolve/research 全部 `max`
- `pi_thinking_level("max") == "max"`
- `pi --thinking max --mode rpc` 正常
- `ctfagent-tools.ts` 扩展加载正常，abort 响应正常
- 镜像内 `test_*.py`：0
- 数据/对话 DB：0
- `tools/verify`：不存在
- 导出脚本网关、seed、Pi 扩展检查通过

源码全量回归：**2030 passed + 26 subtests**（构建前）。

## 状态

- 未 commit
- 旧生产 tag 保留为 `ctf-agent:tsecbench-agent2`
- 未用本镜像跑真实平台题；Pi1.6 + 当前源码此前已用 source-mount 方式跑过平台验证。

## 注意

- 全角色 max 会明显增加 token 消耗和模型思考时间。
- 建议 platform 测试时重点观察：首旗时间、每回合 token、Pi RPC/session、长任务和收尾。
