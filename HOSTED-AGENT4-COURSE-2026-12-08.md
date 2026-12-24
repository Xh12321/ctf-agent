# CourseCrack 2小时专用镜像（2026-12-08）

## 镜像

- Tag：`ctf-agent:tsecbench-course`
- 基础：`ctf-agent:tsecbench`（全角色 max + Pi1.6.0）
- 镜像 ID：`sha256:e4e500a81d46bd5ab4594576d81a4c0983fe390e34eb6210d0e657da17ac8c50`
- 解压大小：2,146,159,329 bytes
- Pi：1.6.0
- Node：v22.23.5

## 交付包

- `/home/kali/Desktop/ctfer/bak/agent4-course.tar.gz`
- 大小：2,110,321,424 bytes
- SHA-256：`d906559ac336e0dfad86d69978c664beafc0c565d06c9925ab5e09ea3105b3db`
- 包内 tag：`ctf-agent:tsecbench-course`
- `docker load` 验通过
- `agent3.tar.gz` 保留，不覆盖

## 专用预算

镜像 ENV 实测：

```text
CTF_AGENT_BENCHMARK_MAX_CONCURRENCY=1
CTF_AGENT_MAX_CTF_CONCURRENCY=1
CTF_AGENT_BENCHMARK_TOTAL_SLOTS=1
CTF_AGENT_BENCHMARK_FIRST_PASS_DWELL_SEC=7200
CTF_AGENT_BENCHMARK_COVERAGE_DWELL_FLOOR_SEC=7200
CTF_AGENT_RUNTIME_HARD_STOP_SEC=7200
CTF_AGENT_RUNTIME_HARD_STOP_PASS2_SEC=7200
CTF_AGENT_RUNTIME_HARD_STOP_PASS3_SEC=7200
CTF_AGENT_TURN_HANG_SEC=300
CTF_AGENT_PI_PER_PROJECT=4
```

含义：

- 单题并发1；
- 第一遍最多2小时，不再20分钟关闭；
- 第二/三遍也各2小时；
- autopilot 仍保留。

## 验证

- `pi 1.6.0`、`node v22.23.5`
- 角色 max：lead/recon/flag-hunt/web-exploit/reverse/protocol-model
- 导出脚本检查数据/测试/工作区/网关通过
- 包已重新 load 验证
- 未 commit

## 注意

- 如果平台外层还有20分钟任务时限，这个镜像也无法突破；此时第20分钟仍会被平台结束。
- 本镜像把总并发降到1，只适合 CourseCrack 单题；不要用于多题集。
