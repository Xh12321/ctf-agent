"""图形码流水线读数：出现了几次、有几次真的用了现成工具、有几次在从零手搓。

## 为什么（与具体题目无关）

`captcha_hint` 早就存在（响应里带验证码图就指路 `tools/captcha.py` / `authloop.py`），
但它只解决"告没告诉模型"。复盘真正要回答的是三段：

- **出现**：这一局撞到图形码几次（决定值不值得把这条流水线做厚）；
- **照做**：提示之后有没有真的去用 `tools/captcha.py` / `webprobe/authloop.py`；
- **手搓**：是不是还在 `run_cmd` 里现写 PIL 二值化/颜色聚类（实测那套要十几发才读出一个码）。

只看命令文本与响应形状，不看题目，也不改任何判据/节流。
"""
from __future__ import annotations

import re
import threading

_LOCK = threading.Lock()
_COUNT: dict[str, dict] = {}

_TOOL_RE = re.compile(r"tools/captcha\.py|webprobe/authloop\.py|\bcaptcha\.py\b", re.I)
_HAND_RE = re.compile(
    r"\bPIL\b|from\s+PIL|Image\.open|ImageOps|二值化|颜色聚类|灰度|threshold|"
    r"cv2\.|pytesseract|tesseract",
    re.I,
)


def reset() -> None:
    with _LOCK:
        _COUNT.clear()


def _rec(pid: str) -> dict:
    return _COUNT.setdefault(pid, {"seen": 0, "used": 0, "hand": 0})


def note_seen(project_id) -> None:
    pid = str(project_id or "")
    if not pid:
        return
    with _LOCK:
        _rec(pid)["seen"] += 1


def note_command(project_id, command: object) -> None:
    """一条 `run_cmd`：用了现成工具记 used，出现手搓线索记 hand（同一条命令只记一类）。"""
    pid = str(project_id or "")
    cmd = str(command or "")
    if not pid or not cmd:
        return
    with _LOCK:
        rec = _rec(pid)
        if _TOOL_RE.search(cmd):
            rec["used"] += 1
        elif _HAND_RE.search(cmd):
            rec["hand"] += 1


def stats(project_id) -> dict:
    with _LOCK:
        rec = _COUNT.get(str(project_id or "")) or {}
        return {"seen": int(rec.get("seen") or 0), "used": int(rec.get("used") or 0),
                "hand": int(rec.get("hand") or 0)}


def stats_many(project_ids) -> dict:
    out = {"seen": 0, "used": 0, "hand": 0}
    for pid in project_ids or []:
        st = stats(pid)
        for k in out:
            out[k] += st[k]
    return out


def line(project_ids) -> str:
    """一行读数；没撞到图形码就不打。"""
    st = stats_many(project_ids)
    if st["seen"] <= 0:
        return ""
    pct = int(round(100.0 * st["used"] / st["seen"])) if st["seen"] else 0
    tail = f"；手搓线索 {st['hand']} 次" if st["hand"] else ""
    return (f"🛈 图形码读数：出现 {st['seen']} 次；之后用了现成工具 {st['used']} 次（{pct}%）{tail}")
