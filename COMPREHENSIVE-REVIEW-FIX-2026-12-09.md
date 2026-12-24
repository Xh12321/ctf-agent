# 全面体检报告核验与整改（2026-12-09）

依据：`comprehensive-review.md`（对源码归档的全面体检）。

## 逐条核验结果

| ID | 审计结论 | 核验 | 处置 |
|---|---|---|---|
| C-01 | curl `-L/-R` 绕过范围守卫；解释器代码体不解析 | **属实** | 已修复 |
| C-02 | HTTP 重定向不逐跳重验 scope | **属实** | 已修复 |
| C-03 | bgserve stop 假成功、端口被旧服务冒认 | **未复现** | 本仓库 `test_round8_bgserve.py` 38 passed；环境无 fuser/systemd user bus，差异来自环境 |
| C-04 | 超时收口取消 lead 丢结果 | **属实** | 已修复（上一轮） |
| C-05 | 源码包缺 `tools/recon` | **属实** | 已修复（上一轮） |
| C-06 | 源码包缺 `tools/protocol/protolib` | **属实** | 已修复 |
| C-07 | 缺 jailbreak/binsecrets/loot 等 | 部分属实 | 属“源码包非完整运行环境”定位；不影响托管镜像 |
| C-08 | deskb/nuclei 数据缺失 | 属实 | 属数据范围问题；托管镜像有数据 |
| C-09 | 全量测试不可收集 | 属实 | 由 C-05/C-06 引起，已修复后可收集 |
| C-10 | CAPABILITIES.md 写死构建机绝对路径 | **属实** | 已修复 |
| C-11 | OOB 立即 killpg 断言 | **未复现** | 本仓库 `test_relay_oob.py` 20 passed |

## 已实施修复

### C-01 命令范围守卫（`exec/guard.py`）

根因：`_SKIP_VALUE_FLAGS` 把 `-L`、`-R` 当成"吞掉下一个值"的选项，
而它们其实是**布尔开关**，导致后面的 URL 被整体跳过。

实测（修复前）：

```text
DENY   curl https://outside.example.net/
ALLOW  curl -L https://outside.example.net/     ← 绕过
ALLOW  curl -R https://outside.example.net/     ← 绕过
```

修复：新增 `_NO_VALUE_FLAGS`（布尔开关集合），在**两条**抽取路径
（通用 token 扫描与 `_CONNECT_PROGS` 直连参数）都不再吞掉下一个 token；
`-d/-H/--data` 这类**带值**选项仍照旧吞自己的值，避免 payload 里的 URL 误杀。

修复后：`-L/-R/--location/--remote-name/-k/-s` 等都正确参与边界校验；
范围内目标仍放行。

### C-02 HTTP 重定向（`agents/context.py`）

根因：初始 URL 过了 `_http_blocked()`，但 httpx `follow_redirects=True`
会自动跟随重定向，后续跳不再校验。

实测（修复前）：`target.example` 302 → `outside.example.net`，请求被实际发出。

修复：新增 `_redirect_guard` 作为 httpx `request` 事件钩子，**发出前逐跳**
调用 `_http_blocked()`；越界直接抛 `TooManyRedirects`，不落到范围外。
范围内重定向（含跳回环被拦截）行为正确。

### C-05/C-06/C-09 交付缺项（源码包）

根因：打包脚本只收录 `tools/*.py` 顶层 + 4 个子目录，
`tools/recon/`、`tools/protocol/` 未收录，而 `tools.py`/`journal.py`
直接 import 它们。

修复：打包脚本新增 `recon`、`outsum`、`protocol`。

- 重新打包：639 文件，2,512,151 bytes
- 解包后 `tools/recon/lanrecon.py`、`tools/protocol/protolib.py` 均存在
- `from recon import lanrecon`、`from protolib import data_dir` 导入成功
- `tools/journal.py --help` 正常

### C-10 静态能力表路径漂移

根因：`markdown_catalog()` 用构建机绝对路径渲染 `tools/CAPABILITIES.md`，
该文件会被复制进镜像（仓库根为 `/opt/ctf-agent`），模型照抄必然失败。

修复：新增 `_portable_cmd()`，静态文档统一写 `{T}` 占位；
运行时 `capability_index()` 仍按实际 `REPO_ROOT` 渲染真实路径。

- 重新生成后写死路径数：237 → **0**
- 路由条数不变（242 条）

## 验证

新增 `backend/ctfagent/test_scope_redirect_guard.py`：17 项，覆盖 C-01 与 C-02。

**负向验证**（确认用例真的覆盖缺陷）：

- 移除 C-01 修复 → 4 项失败（`-L`/`-R`/`-s -L`/`wget -L` 均绕过）；
- 移除 C-02 修复 → 2 项失败（重定向确实被跟随到范围外）；
- 恢复后 → 17 passed。

其它回归：guard/scope/http 专项 62 passed、36 passed；
`test_round8_bgserve.py` 38 passed、`test_relay_oob.py` 20 passed。

**全量：2049 passed + 26 subtests**，`git diff --check` 通过。

源码包已重新生成：
`/home/kali/Desktop/ctfer/bak/ctf-agent-src.zip`
SHA-256 `4feb2b84e079af7b1ba3799597a0f74f45cd8889257950312b8dc610ae6a09b5`

未构建镜像，未 commit。

## 仍未处理（需决策）

- **解释器代码体不解析连接目标**（`python3 -c requests.get(...)`）：
  命令行解析器无法可靠提取任意代码里的目标，审计也指出"命令解析器不能替代容器/网络层 egress 限制"。
  正确解法是网络层默认拒绝 + 白名单，不是继续加正则。
- **C-03 bgserve 生命周期**：本仓库不复现，但若托管环境同样缺 `fuser`/systemd，
  仍可能发生。建议在托管镜像里确认 `fuser` 存在（comp2 基础镜像已带 psmisc 时应有）。
- **`verify=False`**：httpx 客户端全局关闭证书校验，属于既有设计（靶场自签证书），
  但对真实外网有风险，建议仅在托管/靶场模式下关闭。
