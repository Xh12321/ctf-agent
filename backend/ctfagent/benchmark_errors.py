"""挑战平台异常类型（轻量）。

单独拆出来是为了让各平台适配器（benchmark_slab 等）不必 import 整个
benchmark.py —— 那条链路会拖进 config → pydantic_settings，在只装了 httpx 的
轻环境里直接 ModuleNotFoundError，工具连自检都跑不了。

这里**不要** import 任何项目内模块，保持零依赖。
"""
from __future__ import annotations


class BenchmarkError(Exception):
    """平台侧错误（鉴权失败/题目不存在/环境未就绪/网络不通…）。

    code    平台错误码或本地语义码（"network_error"/"not_configured"…）
    message 人类可读原因
    status  HTTP 状态码（有则为 None）
    """

    def __init__(self, code: str, message: str, status: int | None = None) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.status = status
