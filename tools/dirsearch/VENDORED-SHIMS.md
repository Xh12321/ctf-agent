# 本仓库 vendor 的最小 shim(2026-10 env-3 复盘落地)

问题:基准沙箱/最小化环境只保证 python3+requests,dirsearch 顶层硬 import
`defusedcsv`、`colorama`、`requests_ntlm`、`httpx_ntlm`、
`requests_toolbelt.adapters.socket_options` 之一即整个崩掉,目录枚举
(本仓库唯一许可的目录扫描器)退化为手写脚本,严重拖慢解题。

方案:在 dirsearch 根目录 vendor 行为等价/诚实报错的最小 shim
(执行时 sys.path[0] 即本目录,自动优先生效):

| shim | 行为 | 与真包差异 |
|---|---|---|
| `defusedcsv/` | re-export 标准库 csv;writer 侧公式注入消毒(= + - @ \t \r 前置单引号) | 与 defusedcsv 3.0.0 防护语义一致 |
| `colorama/` | POSIX no-op;AnsiToWin32 透传原流;Fore/Style/Back 真 ANSI 常量 | 不支持 Windows(colorama.win32 未提供) |
| `requests_ntlm.py` | import 通过;实例化抛 NotImplementedError | 无 NTLM 能力 |
| `httpx_ntlm.py` | 同上 | 无 NTLM 能力 |
| `requests_toolbelt/` | import 通过;SocketOptionsAdapter 实例化抛 NotImplementedError | 无 socket 选项能力 |

安装了真包时:pip 包在 site-packages,与本 shim 同名——由于 sys.path[0]
(脚本目录)优先,**shim 会遮蔽真包**。需要 NTLM/socket 选项/Windows 彩色
终端时,删除对应 shim 目录即可(`python3 - <<'EOF'\nimport shutil, pathlib\n...` 或手动)。
日常目录枚举不受影响。

冒烟验证:`python3 tools/dirsearch/dirsearch.py -u http://127.0.0.1:PORT/ -e php -t 8`

## db/dicc.txt 词汇补充（2026-10）

在默认词表末尾追加了 9 条通用高价值路径（原表缺失）：
`admin/info admin/config admin/export admin/backup admin/settings
debug/vars .env.bak .env.old admin/login.php.bak`。
均为公开常见路径（非任何目标特有），用于认证态重扫/凭据矩阵工作流。
升级 vendored dirsearch 时需重新追加。
