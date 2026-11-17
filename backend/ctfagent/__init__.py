"""ctf-agent — 红队 AI 多智能体自循环渗透平台。"""

# 必须在任何 httpcore/httpx 导入之前：Python 3.14 下 httpcore 1.0.7 的
# 模块尾 setattr 会崩（AttributeError: 'typing.Union' ...），导致
# httpx.AsyncClient 构造即失败、所有 http_request 返回 status=0。
# 症状看起来像"没网"，实际是 HTTP 客户端起不来。详见 pyhhtpfix 文档。
try:
    from .pyhhtpfix import install as _install_httpcore_fix
    _install_httpcore_fix()
except Exception:
    pass

try:
    from .app_version import local_version
    __version__ = local_version()
except Exception:
    __version__ = "1.4.0"
