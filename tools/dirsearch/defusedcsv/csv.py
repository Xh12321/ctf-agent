"""defusedcsv shim —— 见 ../__init__.py 说明。"""
import csv as _stdlib_csv
from csv import *  # noqa: F401,F403  先 re-export 标准库全部名字

# CSV 公式注入前缀(与 defusedcsv 一致)
_UNSAFE_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _sanitize_cell(cell):
    if isinstance(cell, str) and cell.startswith(_UNSAFE_PREFIXES):
        return "'" + cell
    return cell


class _SafeWriter:
    """包装 csv.writer,写出行前对危险前缀单元格消毒。"""

    def __init__(self, writer):
        self._writer = writer

    def writerow(self, row):
        self._writer.writerow([_sanitize_cell(c) for c in row])

    def writerows(self, rows):
        for row in rows:
            self.writerow(row)

    def __getattr__(self, name):
        return getattr(self._writer, name)


def writer(f, dialect="excel", **fmtparams):
    return _SafeWriter(_stdlib_csv.writer(f, dialect, **fmtparams))


# reader 侧透传(报告文件由本工具自己写出,读取场景无注入面)
reader = _stdlib_csv.reader
