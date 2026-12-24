# TSecBench 接入现状（2026-12-24）

给的是「跑分任务下发文件」：`BENCHMARK_TOKEN` + `BENCHMARK_BASE_URL` + 靶场 VPN 配置。
问题分两半：**这个沙箱能不能连**，和**代码接得对不对**。两半答案不一样，分开说。

---

## 1. 从 Arena 沙箱里直接做题：不能

三条独立证据，都不是猜的：

| 检查 | 结果 | 含义 |
|---|---|---|
| `curl https://tsecbench.zc.tencent.com/openapi/v1/challenges` | `OpenSSL SSL_connect: SSL_ERROR_SYSCALL` | 域名能解析到 `106.53.137.227`，TLS 握不上 —— 出网被白名单挡了（本沙箱只放行 github/npm/pypi） |
| `curl http://10.0.100.58`（文档指定的 VPN 预检地址） | `Connection timed out` | 没有 VPN 隧道，靶场侧一律不可达 |
| `command -v openvpn` / `id -u` / `/dev/net/tun` | 无 openvpn / uid 1001 / tun 存在但建不了 | 装不了也起不了隧道（无 root、无 CAP_NET_ADMIN） |

结论：**题目容器地址、提交接口，在这个沙箱里一个都到不了**。真机跑分必须在你自己那台能连
VPN 的机器上做（或托管环境）。

> 顺带说明：这不是"再试试就能通"的问题。出网白名单是沙箱层的策略，VPN 需要 root 建 tun。

## 2. 代码接得对不对：修了 6 处，全部对着文档 + 本地桩验证过

拿真 token 试"重复提交会不会 409"这种事等于烧评测预算，所以先按《TSecBench API 接入文档》
写了一个本地桩 `tools/tsecbench_stub.py`（含 404/409/503/422 各分支、3 实例上限、
pending→available、任务过期），然后让客户端对着它跑。

修掉的问题（每一条都会在首跑当天咬人）：

| # | 位置 | 原来 | 现在 | 后果 |
|---|---|---|---|---|
| 1 | `config.py` | 只认 `CTF_AGENT_BENCHMARK_TOKEN/URL` | 同时认平台下发的 `BENCHMARK_TOKEN/URL` | 照文档操作的人会卡在"未配置 BENCHMARK_BASE_URL"，而报错里写的就是这个名字 |
| 2 | `benchmark.py` `BenchmarkClient` | base 拼死 `/openapi/v1/...` | 两种 base 写法都接受 | 下发值若已含 `/openapi/v1`，报 `[not_found] 未知路径`，最难查 |
| 3 | `tools/tsecbench.py` | BASE 写死生产域名 | 读 `BENCHMARK_BASE_URL`（兼容 `TSEC_BASE`） | 换域名/本地桩全不能用，只能改代码 |
| 4 | `tools/tsecbench.py status` | 判 `container_status == "running"` | 判 `available` / `pending` | 平台从不返回 `running`，"运行中"永远为空 —— 会误以为容器没起来 |
| 5 | `tools/tsecbench.py submit` | 409 一律当失败 | `duplicate` = 这面旗**已经拿到**，rc 0 | 多旗题重交会被上报成"答错"，进而触发无关的排查流程 |
| 6 | `tools/tsecbench.py start` | 直接打印"就绪" | pending 时用 `challenges` 对账轮询 | 平台 start 是异步的，pending 阶段地址为空，直接打就是打空气 |

附带：`tools/tsecbench_status.sh` / `tsecbench_submit.sh` 也认 `BENCHMARK_*` 变量了；
`submit.sh` 的 `grep '"correct":true'` 改成容忍空白（桩用紧凑输出，但判定不该依赖空格）。

**后端自动跑分路径（`benchmark.py` 驱动整个评测集群）本来就是对的**：`duplicate` 早已按
"已得分"处理，base/token 走 settings。所以这次修的主要是**手工 CLI 通道**和**环境变量名**。

## 3. 你在能连 VPN 的机器上怎么接

```bash
# ① 凭据只进环境变量或 uploads/（uploads/ 已 gitignore，别提交）
export BENCHMARK_TOKEN=...            # 平台下发
export BENCHMARK_BASE_URL=https://tsecbench.zc.tencent.com   # 带不带 /openapi/v1 都行

# ② VPN 预检（文档要求：不通过就立刻停，别继续）
curl -s http://10.0.100.58            # 期望 {"client_ip":"...","status":"ok",...}

# ③ 先不碰真平台：本地把链路走通
python3 tools/tsecbench_stub.py --port 8899 --start-latency 2
BENCHMARK_BASE_URL=http://127.0.0.1:8899/openapi/v1 BENCHMARK_TOKEN=<桩打印的> \
  python3 tools/tsecbench.py status
python3 tools/tsecbench_stub.py --selftest      # 桩自检，13 项

# ④ 真平台
python3 tools/tsecbench.py status                # 进度 + 运行中的题与地址
python3 tools/tsecbench.py start <题号> --wait 180   # pending 会自己轮询到 available
python3 tools/tsecbench.py submit <题号> 'flag{...}' # correct 才 close；duplicate 视为已得分
python3 tools/tsecbench.py close <题号>
```

托管/无人值守用后端那条路：建评测父项目 → 导入题目 → 勾自动跑，它按 `admission` 打分选题、
按 `campaign_multi_flag` 续跑到全部 flag。`TSEC-AB-RUNBOOK-2026-12-24.md` 讲的就是这条路的 A/B。

## 4. 首跑当天最容易踩的三个坑（文档里都写了，但都是反直觉的）

1. **先 submit 后 close**。close 之后再 submit 会被平台假拒绝（`correct:false`），
   看起来像"flag 错了"，实际是容器已经回收。多旗题更要等 `correct_flag_count == total` 再 close。
2. **同时最多 3 个实例**。第 4 个 start 返回 `409 invalid_state` —— 报错文案是"任务已结束"，
   极易误判成"跑分结束了"。现在客户端会额外提示"活跃实例已达上限，先 close 一题"。
3. **地址是临时的**。`container_addr` 只在该题 start 与 close 之间属于该题；close 之后同一个
   IP 可能分给别的题。不要在整个任务期间把地址和题号绑定（后端已按此实现换址映射）。

## 5. 还没做

- **真机首跑**：需要你在 VPN 内执行上面第 3 节；我这边只能到"桩上全绿"。
- **VPN 预检没有进后端**：现在它是文档纪律（先 curl 10.0.100.58），后端启动不检查。
  要接的话就是一个启动探针 + 失败即拒跑，10 行左右，但会改变"启动是否失败"的语义，
  等你确认要不要这么做。
- **桩只判"flag 里含固定串"**：它不是真判题器，别拿它当分数依据。

---

### 一句话回答

**能接，但不在这个沙箱里接**：出网白名单 + 无 root 建不了 VPN，平台与靶场都不可达。
代码侧我把"照文档操作会踩的 6 个坑"都修了，并用按文档实现的本地桩做了 11 条契约测试；
你在 VPN 内按第 3 节命令即可开跑。
