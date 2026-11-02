"""Vendored stub of `requests_toolbelt.adapters.socket_options`。

dirsearch 在 lib/connection/requester.py 顶层硬 import SocketOptionsAdapter
并派生 PathPreservingSocketOptionsAdapter;仅在配置 socket 选项时实例化。
最小化环境没装真包时让 import 通过,实例化即抛 NotImplementedError。
"""


class SocketOptionsAdapter:
    def __init__(self, *args, **kwargs):
        raise NotImplementedError(
            "socket options need the real package: pip install requests-toolbelt"
        )
