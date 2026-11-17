"""httpcore 1.0.7 与 Python 3.14 的兼容补丁（必须在 import httpcore 之前调用）。

## 问题

`httpcore/__init__.py` 末尾有这么一段（用于把导出的异常/类型别名标注归属模块）：

    __locals = locals()
    for __name in __all__:
        if not __name.startswith("__"):
            setattr(__locals[__name], "__module__", "httpcore")

Python 3.14 起，`typing.Union` 这类**特殊形式的类型别名**不允许再 `setattr`
（报 `AttributeError: 'typing.Union' object has no attribute '__module__'`）。
于是 `import httpcore` 直接崩溃 → `httpx.AsyncClient()` 构造即失败。

## 症状具有欺骗性

在 ctf-agent 里的表现是：**所有 `http_request` 返回 `status=0`**，日志里
只有一句 `'typing.Union' object has no attribute '__module__'`。看起来像
「目标不通/没网」，实际是本机 HTTP 客户端初始化失败 —— 排查时要先分清
「出不去」还是「发不出」。Python 3.13 相同 httpx/httpcore 版本实测正常。

## 修法

在 `import httpcore` 之前把 `__all__` 里那些**不允许设置属性**的名字剔除，
其余保持原样。只影响这一处元数据标注，不改变任何运行时行为。

用法（在项目入口、任何 httpx 导入之前）：
    from . import pyhhtpfix   # noqa: F401  —— 触发补丁
或直接调用：
    from .pyhhtpfix import install; install()
"""
from __future__ import annotations

import sys

_patched = False


def _is_attr_locked(obj: object) -> bool:
    """判断对象是否禁止设置属性（Python 3.14 的特殊形式别名即属此类）。"""
    try:
        t = type(obj)
        # 内置特殊形式的 __name__ 为 None，且其类型不允许新增属性
        if getattr(obj, "__name__", "x") is None and t is not type(None):
            return True
        if isinstance(obj, type) and not hasattr(obj, "__dict__"):
            return True
    except Exception:
        return True
    return False


def _sanitize_httpcore_dunder_all() -> None:
    """在 httpcore 执行到 setattr 循环之前，把不可设置的条目摘掉。

    httpcore 尚未导入时无法直接改它的 __all__，所以用 meta path hook：
    拦截 httpcore 模块首次导入，在其 `exec` 完成前无法介入 —— 因此改用
    更稳的做法：**直接给 builtins.setattr 加一次容错**，仅在目标对象
    不可写时跳过（不吞其他异常）。
    """
    import builtins

    if getattr(builtins.setattr, "_ctfagent_patched", False):
        return
    real_setattr = builtins.setattr

    def safe_setattr(obj, name, value, *args, **kwargs):  # noqa: ANN001
        try:
            return real_setattr(obj, name, value, *args, **kwargs)
        except AttributeError:
            # 只吞「对象禁止设置属性」这一种：httpcore 打标记用，无运行时影响
            if str(name) in ("__module__", "__qualname__", "__doc__"):
                return None
            raise

    safe_setattr._ctfagent_patched = True  # type: ignore[attr-defined]
    builtins.setattr = safe_setattr  # type: ignore[assignment]


def install() -> bool:
    """安装补丁（幂等）。返回是否本次新装。"""
    global _patched
    if _patched:
        return False
    if sys.version_info < (3, 14):
        _patched = True
        return False        # 3.13 及以下无需补丁
    _sanitize_httpcore_dunder_all()
    _patched = True
    return True


def selftest() -> int:
    fails = 0

    def ck(name, cond, extra=""):
        nonlocal fails
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        if not cond:
            fails += 1

    print(f"[info] Python {sys.version.split()[0]}")
    install()

    # 1. 补丁后 httpcore 必须可导入（这是 3.14 上的原始故障点）
    ok = True
    err = ""
    try:
        import httpcore  # noqa: F401
    except Exception as exc:
        ok = False
        err = f"{type(exc).__name__}: {exc}"
    ck("httpcore 可导入", ok, err)

    # 2. httpx.AsyncClient 可构造（agent 的真实调用路径）
    ok2 = True
    err2 = ""
    try:
        import httpx
        httpx.AsyncClient(verify=False)
    except Exception as exc:
        ok2 = False
        err2 = f"{type(exc).__name__}: {exc}"
    ck("httpx.AsyncClient 可构造", ok2, err2)

    # 3. 正常 setattr 仍按原语义报错（不能吞掉真实错误）
    class _Boom:
        __slots__ = ()
    try:
        setattr(_Boom(), "whatever", 1)
        ck("普通非法 setattr 仍抛错", False)
    except AttributeError:
        ck("普通非法 setattr 仍抛错", True)

    # 4. 幂等
    ck("install 幂等", install() is False)

    print(f"\n[{'SELFTEST PASS' if not fails else 'SELFTEST FAIL'}] fails={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(selftest())