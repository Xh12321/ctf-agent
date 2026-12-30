"""小集合先扫完再否证：固定验证码/重置码这类 ≤20 条的集合，不该用两三个随机值判死。

## 为什么（与具体题目无关）

实测（CourseCrack 第二轮）：一道题的找回密码用**固定验证码**，参照解一次就过；
那一轮打了 42 次 `forgot/reset`，用的都是随机/错误码，拿到"错误验证码统一 400"之后
就把它写成了"这一面已否证"——**固定码表一个都没试**，整面丢了。

这类"小集合"（4~6 位固定码、常见弱口令、`0000/1111/8888` 这种）的共同点：
- 全集小到可以穷举（≤20 发）；
- 单次失败长得和"真的没有"一模一样（统一 400 / 统一"验证码错误"）；
- 于是它最容易被"两三次失败"误判成否证。

## 做法

1. 从工具入参里抽"像验证码/重置码"的值（`code=`、`captcha`、`otp`、`vcode`、`smsCode`…）；
2. 按项目记：试过哪些值、失败了几次；
3. 失败 ≥2 次、试过的不同值 <5、且**一个固定码都没试过**时，给一次提示并列出那 20 条。

只提示，不替你发请求，也不改动任何"已否证"的记账 —— 判断权仍在使用者；它只是把
"你其实还没扫完"这件事说清楚。同一项目 30 分钟只说一次。
"""
from __future__ import annotations

import re
import threading
import time

# 固定码/弱验证码的标准前缀表：覆盖"后端写死一个码"这一整类实现
FIXED_CODES = (
    "000000", "111111", "123456", "654321", "888888", "666666",
    "123123", "112233", "121212", "131313", "520520", "123321",
    "0000", "1111", "8888", "6666", "1234", "999999", "147258", "abc123",
)
CODE_KEYS = ("code", "captcha", "otp", "vcode", "verifycode", "verify_code",
             "smscode", "sms_code", "msgcode", "msg_code", "resetcode", "reset_code",
             "checkcode", "check_code", "authcode", "auth_code")

MIN_FAILS = 2          # 失败几次之后才提醒（1 次可能是打错接口）
MIN_DISTINCT = 5       # 试过这么多个不同值，就算"在扫"了，不再提示
GAP_SEC = 1800.0       # 同一项目 30 分钟只说一次

_CODE_RE = re.compile(
    r"(?i)(?:" + "|".join(re.escape(k) for k in CODE_KEYS) + r")[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9]{4,8})"
)

_LOCK = threading.Lock()
# project_id -> {"tried": set, "fails": int, "said": ts}
_STATE: dict[str, dict] = {}


def reset() -> None:
    with _LOCK:
        _STATE.clear()


def _rec(pid: str) -> dict:
    return _STATE.setdefault(pid, {"tried": set(), "fails": 0, "said": 0.0})


def extract_codes(blob: object) -> list[str]:
    """从入参/命令文本里抽出"像验证码"的值（去重、保持顺序）。"""
    out: list[str] = []
    for m in _CODE_RE.finditer(str(blob or "")):
        v = m.group(1)
        if v not in out:
            out.append(v)
    return out


def observe(project_id, blob: object, *, failed: bool,
            now: float | None = None, gap: float = GAP_SEC,
            min_fails: int = MIN_FAILS, min_distinct: int = MIN_DISTINCT) -> str:
    """记一发；需要提醒时返回提示文本，否则空串。"""
    pid = str(project_id or "")
    if not pid:
        return ""
    codes = extract_codes(blob)
    if not codes:
        return ""
    ts = time.time() if now is None else float(now)
    with _LOCK:
        rec = _rec(pid)
        rec["tried"].update(codes)
        if failed:
            rec["fails"] += 1
        tried = set(rec["tried"])
        fails = int(rec["fails"])
        if fails < int(min_fails):
            return ""
        if len(tried) >= int(min_distinct):
            return ""
        if any(c in FIXED_CODES for c in tried):
            return ""                      # 已经在扫固定码了，不用唠叨
        if rec["said"] and (ts - float(rec["said"])) < float(gap):
            return ""
        rec["said"] = ts
    shown = "、".join(FIXED_CODES[:10]) + " …"
    return (
        f"⚠ 小集合没扫完就否证：这一面你只试过 {len(tried)} 个值（失败 {fails} 次），"
        "其中一个固定码都没试。验证码/重置码这类「后端写死」的实现，全集小到 <20 发就能穷举，"
        "而失败长得和「真的没有」一模一样。先把这 20 条过一遍再谈否证："
        f"{shown}（完整表：{', '.join(FIXED_CODES)}）。"
        "扫完仍全错，再写「这一面已否证」并注明「固定码表 20 条已试」。"
    )


def stats() -> dict:
    with _LOCK:
        return {pid: {"tried": len(r["tried"]), "fails": r["fails"]}
                for pid, r in _STATE.items() if r["tried"]}


__all__ = ["FIXED_CODES", "CODE_KEYS", "GAP_SEC", "extract_codes", "observe", "stats", "reset"]
