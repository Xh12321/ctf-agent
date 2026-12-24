# 6分08秒误杀修复（源码，2026-12-08）

## 证据

hideonbush 细管、T-vuls 媒体发布链路：

- 启动 → 关闭均为 **368 秒 = 6分08秒**
- 当时配置：
  - `turn_hang_sec=300`
  - `thinking_grace_sec=240`
  - `worker_after_lead_idle_sec=30`
  - 全角色 reasoning=max

启动到 agent 真正开跑约60～70秒，加上300秒静默思考窗口，正好接近368秒。判断是全 max 长思考被看门狗误杀，而不是20分钟首遍预算。

## 源码改动

- `config.py`
  - `turn_hang_sec: 300 → 900`
  - 新增 `thinking_grace_sec: 900.0`
  - `worker_after_lead_idle_sec: 30 → 120`
- `agents/session.py`
  - `_DEFAULT_THINKING_GRACE_SEC: 240 → 900`
  - 文档同步
- `Dockerfile.tsecbench-course`
  - 显式 `TURN_HANG_SEC=300` 改为900
  - 新增 `THINKING_GRACE_SEC=900`

真实卡死仍有最终收口：900秒无活动会打断；只是不再把正常的 max 静默思考当成卡死。

## 验证

- 超时专项：42 passed
- 新增默认值回归：turn_hang>=900、worker idle>=120、thinking grace>=900
- 全量：**2031 passed + 26 subtests**
- 未构建/更新任何镜像
- 未 commit

## 仍然需要

- 当前已交付的 agent3/agent4 镜像不包含这次源码改动。
- 若后续上传平台，需要按当前源码重新构建。
- 如果平台外层仍在6分钟结束，则说明不是容器内 watchdog，而是平台任务时限。
