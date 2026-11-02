"""Vendored minimal shim of the `defusedcsv` PyPI package (AGPL repo local fix).

背景:dirsearch 0.4.x+ 在 lib/report/csv_report.py 里 `from defusedcsv import csv`,
但离线/最小化部署经常没装 defusedcsv(本仓库 2026-10 实测:模块缺失导致 dirsearch
完全跑不起来,目录枚举退化为手写脚本)。requirements.txt 虽已 pin defusedcsv==3.0.0,
但 pip 安装不跨会话持久——所以直接 vendor 一个行为等价的 shim 进仓库。

行为:re-export 标准库 csv;writer 侧做 CSV 公式注入防护(单元格以 = + - @ \t \r
开头时前置单引号),与 defusedcsv 的防护语义一致;reader 侧透传。

仅实现 dirsearch 用到的接口(reader/writer + dialect 参数)。若上游 dirsearch
改用更多 defusedcsv 能力,以 `pip install defusedcsv==3.0.0` 的真实包为准。
"""
from . import csv  # noqa: F401

__all__ = ["csv"]
