# 托管镜像 agent5 / agent4-course 交付（2026-12-09）

## 通用生产镜像 agent5

- 上传包：`/home/kali/Desktop/ctfer/bak/agent5.tar.gz`
- Tag：`ctf-agent:tsecbench`
- 镜像 ID：`sha256:d9a40a56f91abde716df6fde46c96a5b72cf6fbb6ded2c863c79d0788591ccb0`
- 大小：2,110,311,694 bytes（2012.6 MB）
- SHA-256：`450a25025b792f30d47488da8cbd2ae3861e39c454e0262793c771deb0eb5ab8`
- `docker load` 验证成功
- 旧包全部保留：agent.tar.gz、agent1、agent2、agent3、agent4-course

## CourseCrack 单题 2 小时专用镜像 agent4-course（已重建）

- 上传包：`/home/kali/Desktop/ctfer/bak/agent4-course.tar.gz`
- Tag：`ctf-agent:tsecbench-course`
- 镜像 ID：`sha256:4619c319397e486f1936717e4658d865fbf62a4892cae4c7ce473a54b4257f8b`
- 大小：2,110,308,278 bytes
- SHA-256：`639d06c242836967a440e62d1b33999c30df81257e131289853523bdbf17a757`
- 单题并发 1；首遍/二遍/三遍各 7200 秒；dwell 7200 秒；turn_hang/thinking_grace 900 秒

## 本次包含的修复（镜像内已实测确认）

| 修复 | 镜像内实测 |
|---|---|
| Pi 升级 | `pi 1.6.0` / `node v22.23.5` |
| 全角色 max | lead/recon/flag-hunt/web-exploit/reverse/protocol-model/supervisor 全部 `max`；`supports_max=True` |
| 看门狗误杀 | `turn_hang=900`、`thinking_grace=900` |
| T13/T13b 多旗 fail-closed | `flags_needed_known` 字段存在 |
| C-01 命令范围守卫 | `-L` 已在 `_NO_VALUE_FLAGS`（不再吞掉越界 URL） |
| C-02 重定向逐跳校验 | `_redirect_guard` 存在 |
| 源码包交付缺项 | `tools/recon/lanrecon.py`、`tools/bin/fscan` 都在镜像内 |
| C-10 静态能力表 | `CAPABILITIES.md` 绝对路径数 = 0（改用 `{T}` 占位） |
| 内网执行链 | `lan_sweep` 正常执行；`channel_request` 经 SSRF 通道成功到达内层（REACHED-INNER=True） |
| Pi RPC/扩展 | `pi --thinking max --mode rpc` + `ctfagent-tools.ts` 加载正常，abort 响应正常 |

## 验证

- 构建前全量：2053 passed + 26 subtests
- 导出脚本检查数据/测试/工作区/网关/seed/扩展通过
- 镜像内功能 smoke：扫描器、通道、RPC、扩展全部正常
- `docker load` 后 ID 一致
- 未 commit

## 上传建议

- 通用题集（v2 / bctf / hideonbush / T-vuls）：上传 **agent5.tar.gz**
- CourseCrack 单题多旗：上传 **agent4-course.tar.gz**
- 平台只需注入 `DEEPSEEK_API_KEY`；`BENCHMARK_TOKEN`/`BENCHMARK_BASE_URL` 由平台注入
