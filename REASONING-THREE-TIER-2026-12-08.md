# Reasoning 官方三档口径修正（2026-12-08）

## 最终映射

官方外部档位收敛为 `low / high / max`：

| 内部档位 | provider 参数 |
|---|---|
| minimal / low | low |
| medium / high | high |
| xhigh / max / ultra | max |

## 角色/阶段

| 角色 | 内部档 | 外部 |
|---|---|---|
| recon / evolve / report | low | low |
| flag-hunt | **high** | high |
| lead / web / web-exploit / rce-hunt | medium | high |
| supervisor | high | high |
| reverse / protocol-model | **max** | max |
| escalation / stall / reasoner | **max** | max |

## Pi CLI 分层

Pi 0.74.2 的 `--thinking` 只接受：

```text
off / minimal / low / medium / high / xhigh
```

不接受 `max/ultra`。因此：

- `PiSession.reasoning_effort` 内部保留 `max` 语义；
- `_cmd()` 传给 Pi CLI 时，`max/ultra` 翻译为 `xhigh`；
- provider map 再把 `xhigh` 翻译为 `max`；
- 直连 OpenAI 请求直接发 `max`。

不会出现 `pi --thinking max` 启动失败。

## 迁移

`pi-models.json` 加载时自动迁移旧 map：

- 旧 `minimal→minimal` 收敛为 `low`；
- 旧 `medium→medium` 收敛为 `high`；
- `xhigh→max`；
- 新增 `max/ultra→max`；
- 保留用户自定义额外档位键，迁移幂等。

## 降级

直连 HTTP 400/422 且错误指向 reasoning_effort/thinking：

- `max/ultra/xhigh`：`max → high → 去掉字段`
- `low/medium/high`：原映射值 → 去掉字段，不静默升档。

## 验证

- 三档模型专项：63 passed
- 扩展模型回归：133 passed + 6 subtests
- 最终全量：**2025 passed + 26 subtests**
- `git diff --check` 通过
- 未 commit，未构建镜像

## 仍需注意

- `lead/web-exploit` 的 medium 现在外部实际是 `high`，推理延迟/token 会比之前“名义 medium”高；这是官方只有三档后的必然结果。
- 托管镜像需重建后才采用新映射。
