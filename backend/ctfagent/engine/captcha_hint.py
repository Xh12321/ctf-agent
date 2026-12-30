"""响应里出现图形码时，直接告诉你「仓库里有现成工具」，别从零手搓。

## 为什么（与具体题目无关）

实测（CourseCrack 第二轮开局）：登录强制图形码，每个业务请求都要带码。模型从零手搓了
十几次 `run_cmd`（PIL 二值化 → 噪声线分析 → RGB 主色聚类 → 按色分块 → 发现字符被拆开 →
再重试）才读出 5 个字符，花掉开局 2.5 分钟。

而仓库里**早就有** `tools/captcha.py`（切分 + 逐块 ASCII + 模板学习 + `--learn`），
能力索引里也有一条路由 —— 但它只在"入口返回 image/*"这种形状时才会被想起来；
这次图形码是**放在 JSON 的 base64 字段里**返回的，于是没人联想到那条路由。

这里补的只是一句话：**在真出现图形码的那次响应后面**，把"用哪个工具、怎么用"说出来。
与题目无关：判据只看响应本身（`data:image/...;base64,` 或 image/png 的魔数），
不看题目内容，也不猜验证码会怎么校验。
"""
from __future__ import annotations

import re

_B64_IMG_RE = re.compile(r"data:image/(?:png|jpe?g|bmp|gif);base64,[A-Za-z0-9+/=\s]{200,}", re.I)
_PNG_MAGIC_B64 = ("iVBORw0KGgo",)          # PNG 的 base64 头
_JPEG_MAGIC_B64 = ("/9j/4",)

HINT = (
    "\n[图形码] 这次响应里带了一张验证码图。**别从零手搓 PIL 二值化/颜色聚类**——"
    "仓库里有现成工具：\n"
    "  ① 先把图存成文件（或直接把 base64 里的 payload 落盘为 cap.png）；\n"
    "  ② `python3 tools/captcha.py solve --file cap.png --ascii` → 切分 + 逐块 ASCII + 候选串；\n"
    "  ③ 认不准时：`--learn <正确串>` 用 3~5 个已知样本学模板，之后每枪重跑一次（图形码通常一枪一换）。\n"
    "  ④ 要连「取码 → 提交 → 按『验证码错误』重来」的循环，用 `tools/webprobe/authloop.py run`。\n"
    "手搓那套（逐像素聚类、按色分块）实测要十几发才读出一个码，等于把预算烧在入场券上。"
)


def looks_like_captcha(body: object, headers: object = None) -> bool:
    """响应里是不是有一张图形码？只看形状，不看题目。"""
    text = str(body or "")
    if not text:
        return False
    hdrs = headers if isinstance(headers, dict) else {}
    ctype = ""
    for k, v in hdrs.items():
        if str(k).lower() == "content-type":
            ctype = str(v).lower()
            break
    if ctype.startswith("image/"):
        return True
    if _B64_IMG_RE.search(text):
        return True
    compact = re.sub(r"\s+", "", text)[:4000]
    return any(m in compact for m in _PNG_MAGIC_B64 + _JPEG_MAGIC_B64)


def note(body: object, headers: object = None) -> str:
    """要提示就返回提示文本，否则空串。"""
    try:
        return HINT if looks_like_captcha(body, headers) else ""
    except Exception:
        return ""


__all__ = ["HINT", "looks_like_captcha", "note"]
