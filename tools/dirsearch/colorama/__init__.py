"""Vendored POSIX no-op shim of `colorama`(仓库本地修复,见 VENDORED-SHIMS.md)。

背景:基准沙箱等最小化环境没有 colorama,dirsearch 在
lib/view/terminal.py 顶层 `from colorama import AnsiToWin32` 直接崩。
POSIX 终端原生支持 ANSI 转义,无需转换;colorama 在非 Windows 平台本就
近似透传。本 shim 提供:
  - init() / just_fix_windows_console():no-op
  - AnsiToWin32(stream, ...):返回原流(POSIX 无需 Win32 转换)
  - Fore/Style/Back:标准 ANSI 转义常量(保持输出着色)
Windows 分支(colorama.win32)未提供——IS_WINDOWS 时请 pip 安装真包。
"""


def init(*args, **kwargs):
    return None


def just_fix_windows_console(*args, **kwargs):
    return None


class AnsiToWin32:
    """POSIX 透传:不包装流,should_wrap() 恒 False。

    真包在 Windows 上把 ANSI 转成 Win32 调用;POSIX 终端原生支持 ANSI,
    调用方(dirsearch terminal.py)按 should_wrap() False 走原流分支。
    """

    def __init__(self, stream, convert=None, strip=None, autoreset=None):
        self.stream = stream

    def should_wrap(self):
        return False

    def write(self, *args, **kwargs):
        return self.stream.write(*args, **kwargs)

    def flush(self, *args, **kwargs):
        return self.stream.flush(*args, **kwargs)


class _AnsiCodes:
    def __init__(self, codes):
        self.__dict__.update(codes)


Fore = _AnsiCodes({
    "BLACK": "\x1b[30m", "RED": "\x1b[31m", "GREEN": "\x1b[32m",
    "YELLOW": "\x1b[33m", "BLUE": "\x1b[34m", "MAGENTA": "\x1b[35m",
    "CYAN": "\x1b[36m", "WHITE": "\x1b[37m", "RESET": "\x1b[39m",
})
Style = _AnsiCodes({
    "DIM": "\x1b[2m", "NORMAL": "\x1b[22m", "BRIGHT": "\x1b[1m",
    "RESET_ALL": "\x1b[0m",
})
Back = _AnsiCodes({
    "BLACK": "\x1b[40m", "RED": "\x1b[41m", "GREEN": "\x1b[42m",
    "YELLOW": "\x1b[43m", "BLUE": "\x1b[44m", "MAGENTA": "\x1b[45m",
    "CYAN": "\x1b[46m", "WHITE": "\x1b[47m", "RESET": "\x1b[49m",
})
