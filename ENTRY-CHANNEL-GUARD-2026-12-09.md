# 通道闸：整段靶场不可达 ≠ 本题容器僵尸（2026-12-09）

## 症状

同一轮平台验证（`pace-02 / pace-25 / pace-27`，agent6 镜像）开跑后 11 分钟里：

- 三题共 **0 面旗**，成本 $0.0（都在做连通性自证）；
- 每题日志里出现大量「入口换址：已搁置 N 条仍指向旧地址的 Intent」；
- `pace-25` 触发 **8 次**入口重绑，`pace-27` **4 次**；
- 两个 worker 都独立写出了同一条结论：「10.0.180.0/24 整段 TCP drop，
  ping 100% 丢包，对照网关 HTTP 口 111 ECONNREFUSED，判定 infra」。

worker 的判断其实**是对的**，问题在于上层代码不相信它。

## 根因

本机到靶场的 VPN 掉了（`openvpn` 进程消失，`tun0` 不存在，
`ip route get 10.0.180.37` 走默认网关 192.168.177.2）。
判据（VPN 恢复前后同一条命令）：

```
VPN 掉线时： /dev/tcp/10.0.180.37/6379 -> FAIL；curl http://10.0.100.58 -> 000
VPN 恢复后： /dev/tcp/10.0.180.37/6379 -> OPEN；curl http://10.0.100.58 -> 200
```

而代码把入口不可达**一律**解释成「本题容器僵尸」：

1. `_revive_ephemeral_entry` → `revive_challenge(force_new=True)`
   → `close_challenge` + `start_challenge`；
2. `reuse_open_container` 里 `addrs_tcp_alive(addrs)` 为假 → `close_challenge`；
3. `probe_environment()` 只问**平台 API**（走公网 `tsecbench.zc.tencent.com`），
   通道断了它照样回 `ok` —— 所以「环境还在」这道判据完全拦不住。

代价三层，都不是钱能补的：

| 代价 | 实测 |
|---|---|
| 白烧 attempt | 每次 start 都是一次 attempt；12 次重建 |
| 地址漂移 | 每次重建重新分配 `container_addr`（`.35:80/.34:8080` ↔ `.34:80/.35:8080`），本地 `entry_fp` 全失效 |
| 攻击图被搅乱 | 每次换址触发 `adopt_entry_host`，把仍指向**同题另一台主机**的 open Intent 搁置 3~5 条 |

## 改动

### 1. 通道探针 `vpn_path_ok()`（`benchmark.py`）

用靶场网段内的**已知网关**做探针（`settings.vpn_canary_addr`，默认
`10.0.100.58:80`；`run_tsecbench.py` 本来就用它做开跑前置闸）。

**fail-open** 是硬要求：没配探针 / 格式不对 / 探针自身抛错 → 一律返回 `True`。
只有「探针地址明确 TCP 不通」才返回 `False`。理由：探针误报会**永久堵死**
正常恢复路径（g-24 那种「重建后 86 秒通关」的路径不能因为探针 bug 失效）。

### 2. 重绑前先过闸（`engine/loop.py`）

`_revive_ephemeral_entry` 在 `revive_challenge` **之前**插入：

```
入口死 + 通道探针死  → halt_env="env_unreachable"，不建容器、让槽
入口死 + 通道通      → 照旧重建（g-24 路径不变）
```

选 `env_unreachable` 而不是 `env_closed`：`should_mark_parent_env_closed()`
只认 `env_closed`，所以这只会让**本题**让槽，不会连坐把整场评测判死。

### 3. 通道死时不要白关容器（`benchmark.py::reuse_open_container`）

```
平台标 running + 入口全死 + 通道也死 → 只放弃复用，不 close_challenge
```

关掉一个可能完全正常的实例，只会在通道恢复后多烧一次 start。

## 测试

新增 `backend/ctfagent/test_entry_channel_guard.py` **12 条**：

- 决策层：通道死→不重建且 `halt_env=env_unreachable`；通道通→照样重建；
  探针抛错→fail-open 照样重建；
- 探针层：网关不通→False（并确认探的就是网关）；网关通→True；
  未配置/格式错/探针抛错→True；
- reuse 层：通道死时不调 `close_challenge`；
- 源码锚点：闸在 `revive_challenge` 之前；`reuse_open_container` 有闸；
  `config.py` 有 `vpn_canary_addr`。

`test_p36_entry_focus.py` 的 `_wire()` 补了 `vpn_path_ok` 打桩——那些用例断言的是
重绑**决策**，不该依赖真实网络（否则 CI 里会去连 10.0.100.58）。

结果：`test_entry_channel_guard.py` + `test_p36_entry_focus.py` = **24 passed**。

## 仍然存在、未修的问题（下一轮再做）

平台的多机题（`HostTrio`）每个地址**自带自己的端口**：

```
pace-25 真实：10.0.180.34:80  / 10.0.180.35:8080 / 10.0.180.37:6379
             （.34 只有 80 活，.35 只有 8080 活，.37 只有 6379 活）
```

而 `scope_from_addrs()` 把端口**拍平**成 `ports=[80,6379,8080]` 挂到单一 `target` 上，
`_entry_ports()` 于是对 `10.0.180.34` 探 80/6379/8080 —— 后两个必然不通。
现在没炸是因为 `entry_focus` 走的是成对地址（`_declared_focus_entry` 直接解析
`host:port`），但任何回退到 `target + ports` 的路径都会踩到。

正确形状是显式保存 `endpoints = [(host, port), ...]` 并让探活/扫描按对走。
本轮未改：改动面涉及 scope/brief/图，风险大于收益，且当前焦点路径已能工作。

## 待验证

- 通道闸本身要等下一次真实掉线才可验证（不希望为了验证故意断网）；
  当前只用单测锁死决策分支。
- 本轮 11 分钟的空转是**外部环境故障**（VPN 断），不是 agent 能力问题：
  VPN 恢复后 2 分钟内 `pace-02` 通关、`pace-27` 拿到第 1 面旗、
  `pace-25` 拿到 2/3 面并转到内网横向。计时对比时必须把这 11 分钟扣掉。
