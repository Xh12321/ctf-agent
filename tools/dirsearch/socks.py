"""Vendored stub of PySocks(`socks`)(仓库本地修复,见 VENDORED-SHIMS.md)。

urllib3.contrib.socks 在 import 时 `import socks` 并在类注解/异常捕获中
引用 socks.create_connection / socks.ProxyError / socks.PROXY_TYPE_*。
dirsearch 顶层 `from urllib3.contrib import socks` 导致最小化环境(无
PySocks)整个崩掉。本 stub 提供这些名字让 import 通过;真用 SOCKS 代理
时 socks.create_connection / socksocket 抛 NotImplementedError。

需要真 SOCKS 代理支持时:`pip install PySocks` 并删除本文件。
"""

PROXY_TYPE_SOCKS4 = 1
PROXY_TYPE_SOCKS5 = 2
PROXY_TYPE_HTTP = 3


class ProxyError(OSError):
    pass


class GeneralProxyError(ProxyError):
    pass


def _unsupported(*args, **kwargs):
    raise NotImplementedError("SOCKS support needs the real package: pip install PySocks")


socksocket = None  # 仅类型注解使用(socks.socksocket),不实例化
create_connection = _unsupported
