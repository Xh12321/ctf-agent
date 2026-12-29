"""中继截断闸：**「体只有 4096 字节」不是「目标取不到」**。

## 为什么（T-Vuls 2026-12-08，会话 6053004/6053043，005 嵌套 SSRF）

005 的入口是一台 URL 预览服务，把内层响应包成 `{"body": "...", "status": N}` 回给我们。
worker 通过 SSRF 打到了内层投递页（`web` → `loader-labyrinth-package.zip`），然后写下这段收尾：

    14:25 起 web:80 已 Connection refused，且样本经入口中继被 **4096 字符截断 + UTF-8 lossy 解码**
    （U+FFFD×1956，无中央目录），二进制不可复原 → 样本内 flag 需文本化通道或等 web:80 重上线立刻取。

模型其实已经看清了「截断」与「文本化通道」，但这一题的会话到这里就结束了（14:31:37 收尾）。
**截断说的是这条通道的字段有上限，不是目标不可达**——把这两件事混成一句「不可复原」，
一道题就这么没有了第二面旗。

## 口径

- **截断证据**：响应被某个固定上限切掉 —— `"body"` 的 JSON 字符串长恰是 1024/2048/4096/8192/16384、
  `truncat`/`截断` + 数字、`U+FFFD` 成片、`Content-Length` 明显大于实际 `"body"` 长度。
- **判死话术**：`取不到`、`不可复原`、`无法取`、`放弃`、`死路`、`not retrievable`、`can't retrieve`。
- 两者同时出现在同一份文本里才提醒（只有截断、还没判死时不必吵）。

判死必须与截断**同句**，且被否定的判死（`别放弃`、`≠ 拿不到`、`禁止再`）不算 ——
96 份真日志上这条闸只报 **2 个会话**（6053043 / 6053208，都是 005 这条线），
不加这两道限制会误报 7 个。

提醒里给的是**下一步要试的通道**，不是"再想想"：目标侧文本化（base64/hex/逐文件列目录）、
中继自己的第二个代理端点、Range 分片。
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterable

CAPS = (1024, 2048, 4096, 8192, 16384, 32768)
CAP_SLACK = 4          # 允许 ±4 的浮动（换行/转义会让长度差一点）

_CLIP_WORDS = re.compile(r"截断|truncat|clipped|U\+FFFD", re.I)
_DEAD_WORDS = re.compile(
    r"取不到|不可复原|无法取|拿不到|放弃|死路|不可恢复|not\s+retrievable|can'?t\s+retrieve|"
    r"unrecoverable|give\s+up",
    re.I,
)
_BODY_JSON = re.compile(r'"body"\s*:\s*\\?"((?:[^"\\]|\\.){0,40000})', re.S)
_LEN_FIELD = re.compile(r'"(?:len|length|body_len)"\s*:\s*(\d{2,7})')
_LEN_TEXT = re.compile(r"(?:body|响应体|体长)[^\n]{0,12}?(\d{3,6})\s*(?:字符|字节|bytes|B)\b", re.I)
_CL_HEADER = re.compile(r"(?im)^content-length:\s*(\d{2,7})\s*$")


def _near_cap(n: int) -> int | None:
    for cap in CAPS:
        if abs(int(n) - cap) <= CAP_SLACK:
            return cap
    return None


def clip_evidence(*texts: Any) -> dict[str, Any]:
    """找出「被某个固定上限切掉」的证据。返回 {clipped, cap, why}。"""
    blob = "\n".join(str(t or "") for t in texts)
    # 1) JSON 包体：`"body": "…"` 的原始长度贴着某个上限
    for m in _BODY_JSON.finditer(blob):
        raw = m.group(1) or ""
        cap = _near_cap(len(raw))
        if cap:
            return {"clipped": True, "cap": cap, "why": f'"body" 字段长 {len(raw)}，贴着 {cap} 上限'}
    # 2) 显式字段/文本里的长度
    for rx in (_LEN_FIELD, _LEN_TEXT):
        for m in rx.finditer(blob):
            try:
                n = int(m.group(1))
            except (TypeError, ValueError):
                continue
            cap = _near_cap(n)
            if cap:
                return {"clipped": True, "cap": cap, "why": f"体长 {n}，贴着 {cap} 上限"}
    # 3) 有截断字样 + 出现了上限数字
    if _CLIP_WORDS.search(blob):
        for cap in CAPS:
            if re.search(rf"(?<!\d){cap}(?!\d)", blob):
                return {"clipped": True, "cap": cap, "why": f"台账写了截断，且出现 {cap} 这个上限"}
        # U+FFFD 成片也算截断（但没给出上限）
        if "U+FFFD" in blob:
            return {"clipped": True, "cap": None, "why": "响应里有成片 U+FFFD（降级解码）"}
    return {"clipped": False, "cap": None, "why": ""}


# 被否定的判死不算判死：`别放弃`、`别在一条死路上耗`、`…都拿不到响应；尤其禁止再…`
_NEGATED = re.compile(r"别|不要|勿|禁止|不是|并没有|尚未|还没")


# 判死必须与截断**同句**：跨行拼接会把「别在死路上耗」这类纪律误读成结论。
_CLIP_MARK = re.compile(r"截断|truncat|4096|2048|8192|1024|16384|U\+FFFD|上限", re.I)


def _negated(line: str, start: int, end: int) -> bool:
    return bool(_NEGATED.search(line[max(0, start - 6): start])
                or _NEGATED.search(line[end: end + 8]))


def claims_dead_end(*texts: Any) -> str:
    """文本里有没有**真的**判死（取不到/放弃/死路）；返回命中的一小段（没有就空串）。

    真数据里「别放弃本地复现」「别在一条死路上耗」这类**劝人别判死**的话满篇都是，
    以及系统提示自带的「…都拿不到响应；尤其禁止再…」。它们不能触发这条闸。
    """
    blob = "\n".join(str(t or "") for t in texts)
    for line in blob.splitlines():
        if not _CLIP_MARK.search(line):
            continue
        for m in _DEAD_WORDS.finditer(line):
            if _negated(line, m.start(), m.end()):
                continue
            # 只截命中词前后一小段：整行拖进简报会变成噪声
            return line[max(0, m.start() - 8): m.end() + 8].strip()
    return ""


def content_length_gap(*texts: Any) -> int:
    """Content-Length 与实际包体长度的差（大于 0 说明被切了）。"""
    blob = "\n".join(str(t or "") for t in texts)
    cls = [int(m.group(1)) for m in _CL_HEADER.finditer(blob)]
    body = _BODY_JSON.search(blob)
    if not cls or not body:
        return 0
    return max(0, max(cls) - len(body.group(1) or ""))


def warning(*texts: Any) -> str:
    """截断 + 判死 同时出现时的一句话；否则空串（不制造噪声）。"""
    ev = clip_evidence(*texts)
    if not ev.get("clipped"):
        return ""
    dead = claims_dead_end(*texts)
    if not dead:
        return ""
    cap = ev.get("cap")
    cap_txt = f"{cap}" if cap else "某个固定上限"
    return (
        f"⚠ 中继截断 ≠ 取不到：{ev['why']}，但台账里已经写了「{dead[:24]}」。"
        f"截断只说明这条通道的字段上限是 {cap_txt}，不说明目标不可达 —— "
        "先试文本化通道（让目标以 base64/hex/逐文件列目录返回，或走中继自己的第二个代理端点、Range 分片）"
        "再判死路；判死要写清「哪条通道、上限多少、试过哪些包装」。"
    )


def line(*texts: Any) -> str:
    """简报用的一行（空串=不插行）。"""
    return warning(*texts)


def _selftest() -> int:
    body = "A" * 4096
    doc = json.dumps({"body": body, "status": 200})
    assert clip_evidence(doc)["cap"] == 4096
    assert warning(doc + "\n4096 截断，二进制不可复原，取不到")   # 截断 + 判死（同句）
    assert warning(doc) == ""                                    # 只截断、没判死 → 不吵
    assert warning("什么都正常，取不到") == ""                    # 只判死、没截断 → 不归这条闸
    assert warning("4096 截断，别放弃本地复现") == ""             # 被否定的判死 → 不吵
    return 0


__all__ = ["CAPS", "clip_evidence", "claims_dead_end", "content_length_gap", "warning", "line"]
