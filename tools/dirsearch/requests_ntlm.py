"""Vendored stub of `requests_ntlm`(仓库本地修复,见 VENDORED-SHIMS.md)。

dirsearch 在 lib/connection/requester.py 顶层硬 import HttpNtlmAuth,但该
能力仅在 `-a ntlm` 认证时真正实例化。最小化环境没装真包时,本 stub 让
import 通过;一旦真的用到 NTLM 认证,实例化即抛 NotImplementedError,
提示安装真包,而不是静默错行为。
"""


class HttpNtlmAuth:
    def __init__(self, *args, **kwargs):
        raise NotImplementedError(
            "NTLM auth needs the real package: pip install requests_ntlm"
        )
