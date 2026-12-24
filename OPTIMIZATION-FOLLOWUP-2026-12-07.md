# 优化计划剩余六项整改报告（2026-12-07）

## 已完成

1. **record_memory / critic 后台化**：每项目单 worker、最多一个最新待办，退出短等/有界取消；critic 单在飞、下回合消费、关键事实复核，不阻塞 wrap/关容器。
2. **命令软超时与清理**：普通命令默认 90 秒无活动超时，长任务识别窗口 1800 秒；stdout/stderr/进程组 CPU 活动续期，TERM→KILL 整组清理，显式 timeout 优先。
3. **HTTP 缓存与 G0**：本地 python/编译不再误清缓存，仅远端写/认证/refresh/Set-Cookie 失效；首条命令自动写真实 route.json 并继续执行，失败不伪造不阻断。
4. **src-hunt 与 foothold 热会话**：flag 模式注册源码/配置审计角色，second-angle/attachment 不再静默丢弃；foothold 后保留热角色、flag-hunt 置前、去 recon，多 flag 保留 lateral，shell/Pi 池不动。
5. **多身份 Cookie Jar**：显式 A/B session 独立 cookies、缓存和 httpx client，default 兼容旧行为；支持 refresh 和统一关闭。
6. **交互自适应等待**：expect_regex/idle_settle_ms/max_wait，跨 chunk 正则、超时/退出/取消清理；旧会话无 wait_output 时回退原 sleep+read，read 不二次消费。

## 验证

- 首轮联合专项：39 passed。
- 最终全量回归：**1818 passed + 26 subtests**。
- `tools.py` U+FFFD：0；`git diff --check` 通过；关键文件 `py_compile` 通过。
- 未提交 commit，未构建或导出新镜像。

## 边界

这些是代码和行为测试证据，不是实际平台提速承诺。下一步应在同 token、同版本、独立任务下比较首旗时间、解题率、Token 成本和挂死次数。原大改造前备份仍保留，后续打包应从当前工作树进行。
