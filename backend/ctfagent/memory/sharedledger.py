"""父项目共享台账：让同一场战役里的跨题经验能流动（2026-11-19 新增，P28）。

## 问题（本场 tsecbench 实测，结构性浪费）

40 个子项目各有自己的 `workspaces/<pid>/FINDINGS.md`，**父项目没有台账**。
结果是 78 条高质量结论**完全隔离在题内**：

- g-01 学到「带噪 CRC16 oracle 的 13 选 1 噪声可线性化，单连接恢复 512 位密钥」
- g-03 学到「JWKS 模板 + SECRET_KEY 泄露 → 伪造 admin 会话」
- g-19 学到「布隆过滤器 mmh3 通用多碰撞绕过」

**跨题重复出现的结论：0 组**。下一题遇到同类手法，从头再来一遍。

P27 的成功蒸馏解决的是**跨战役**沉淀（写进 `memory` 表，下场才生效）；
本模块解决**同一场战役内**的跨题复用——这是漏得最明显的一层。

## 设计

```
子项目 A 通关/收尾
  └─ 从 A 的 FINDINGS.md 抽「可迁移」结论（复用 P27 的 transferable_fact）
     └─ 追加到 <父项目>/SHARED_FINDINGS.md

子项目 B 开局
  └─ build_brief() 注入父台账尾部（最近 N 条）
     └─ B 的模型一开局就看到「本场其它题已经验证过的通用手法」
```

## 关键纪律

1. **只流动可迁移的**：走 `successdistill.transferable_fact` 同一套脱敏
   （IP→某主机、flag→某flag、路径→某路径），**绝不把某题的答案带进另一题**。
   这是硬约束：CTF 评测里把 A 题的 flag 泄漏给 B 题就是作弊。
2. **只从"真做出来的"题流动**：要求子项目有正确 flag 或有 verified 的 vuln/goal，
   否则不抽（避免把"卡住的猜测"扩散出去）。
3. **只追加、不去重跨题**：同一手法在多个题被验证 = 它更可信，
   保留多条能让后来者看到「这招在实践中反复奏效」。
   但**同一题内部**重复行不重复写。
4. **失败不影响主流程**：台账是辅助设施，任何异常都吞掉。
5. **可关闭**：父项目 config 的 `shared_ledger`（默认开）。
"""
from __future__ import annotations

import os
import time

SHARED_NAME = "SHARED_FINDINGS.md"
_MAX_LINES = 200          # 父台账最多保留多少条（超出丢最旧）
_BRIEF_TAIL = 12          # 注入 brief 时取最近多少条


def shared_ledger_path(parent_workspace: str | None) -> str | None:
    """父台账路径（父项目 workspace 下的 SHARED_FINDINGS.md）。"""
    ws = str(parent_workspace or "").strip()
    if not ws:
        return None
    try:
        return os.path.join(ws, SHARED_NAME)
    except Exception:
        return None


def shared_enabled(parent_cfg: dict | None) -> bool:
    """是否启用父台账（默认开；显式 false 才关）。"""
    try:
        v = (parent_cfg or {}).get("shared_ledger", True)
    except Exception:
        return True
    if isinstance(v, str):
        return str(v).strip().lower() not in ("0", "false", "off", "no", "disabled")
    return bool(v)


def _read_lines(path: str) -> list[str]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return [ln.rstrip("\n") for ln in f if ln.strip().startswith("- [")]
    except (OSError, UnicodeDecodeError):
        return []


def append_shared(
    parent_workspace: str | None,
    facts: list[str] | None,
    *,
    source: str = "",
) -> int:
    """把一批可迁移结论追加到父台账。返回实际新增条数。

    调用方应先用 `successdistill.facts_from_ledger` / `transferable_fact`
    做过脱敏 —— 本函数只负责落盘与去重（同题内不重复）。
    """
    path = shared_ledger_path(parent_workspace)
    if not path or not facts:
        return 0
    src = str(source or "").strip()[:40]
    stamp = time.strftime("%H:%M")
    existing = set(_read_lines(path))
    new_lines: list[str] = []
    for f in facts:
        text = " ".join(str(f or "").split())
        if not text or len(text) < 12:
            continue
        line = f"- [SHARED] {text}"
        if src:
            line += f" | 来源: {src}"
        line += f" | 时刻: {stamp}"
        if line in existing:
            continue
        # 同一题同一条事实不重复（比对去掉来源/时刻的主体）
        body = f"- [SHARED] {text}"
        if any(x.startswith(body) for x in existing):
            continue
        new_lines.append(line)
        existing.add(line)
    if not new_lines:
        return 0
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        old = _read_lines(path)
        all_lines = (old + new_lines)[-_MAX_LINES:]
        header = (
            "# 战役共享台账（父项目）\n\n"
            "同一场战役里**其它题已验证过的通用手法**。这些结论已脱敏"
            "（IP/flag/路径替换为占位），可直接复用；但**本题的答案不在里面**，"
            "不要指望从这里找到 flag。\n\n"
        )
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(header + "\n".join(all_lines) + "\n")
        os.replace(tmp, path)
        return len(new_lines)
    except OSError:
        return 0


def read_shared(parent_workspace: str | None, *, limit: int = _BRIEF_TAIL) -> list[str]:
    """读父台账最近 N 条（供子项目 brief 注入）。"""
    path = shared_ledger_path(parent_workspace)
    if not path:
        return []
    lines = _read_lines(path)
    if not lines:
        return []
    return lines[-max(1, int(limit or _BRIEF_TAIL)):]


def _tokens(text: str) -> set[str]:
    """与 deskb 同源的中英混合分词（中文 2-gram + 英文整词）。

    本地实现避免循环依赖（memory 不该 import tools/）。与 deskb.tokens 同规则。
    """
    import re as _re
    t = str(text or "").lower()
    out: set[str] = set()
    for w in _re.findall(r"[a-z0-9_\.\-\+]{2,}", t):
        out.add(w)
    for seg in _re.findall(r"[一-鿿]+", t):
        if len(seg) == 1:
            out.add(seg)
            continue
        for i in range(len(seg) - 1):
            out.add(seg[i:i + 2])
        if 2 <= len(seg) <= 6:
            out.add(seg)
    return out


def rank_shared_by_focus(
    parent_workspace: str | None,
    focus: str,
    *,
    limit: int = _BRIEF_TAIL,
) -> list[str]:
    """P31-1(B)：按当前局面信号对父台账做相关性排序，取 top-N。

    此前 brief 注入固定取「最近 12 条」（read_shared 尾部），与当前题面无关——
    78 条里真正相关的可能沉在中间。有 focus（当前局面：端口/指纹/题型/报错）
    时按相关性把最可能用上的手法排到前面；无命中或 focus 为空退回尾部 N 条
    （保持既有行为，不因检索挂了丢掉这块知识）。
    """
    lines = read_shared(parent_workspace, limit=_MAX_LINES)  # 全量，后面再排
    if not lines:
        return []
    focus = str(focus or "").strip()
    if not focus:
        return lines[-max(1, int(limit or _BRIEF_TAIL)):]
    q = _tokens(focus)
    if not q:
        return lines[-max(1, int(limit or _BRIEF_TAIL)):]
    scored = []
    for idx, ln in enumerate(lines):
        s = len(q & _tokens(ln)) / (len(q) ** 0.5)
        if s > 0:
            scored.append((s, idx, ln))
    if not scored:
        # 一条都不沾边：退回尾部（共享台账是启发，不是当前题答案）
        return lines[-max(1, int(limit or _BRIEF_TAIL)):]
    scored.sort(key=lambda x: (-x[0], -x[1]))  # 相关性优先，平分取较新
    return [ln for _s, _i, ln in scored[:max(1, int(limit or _BRIEF_TAIL))]]


def format_shared_block(
    parent_workspace: str | None,
    *,
    limit: int = _BRIEF_TAIL,
    current_pid: str = "",
    focus: str = "",
) -> str:
    """渲染成可注入 brief 的文本块；空 → 空串。

    `current_pid` 只用于提示语（不参与过滤）：父台账本来就只放通用手法。
    `focus`（2026-11-23 P31-1B）：当前局面信号，非空时按相关性取 top-N
    替代固定尾部 12 条——把最可能与当前题面相关的手法排到前面。
    """
    if str(focus or "").strip():
        lines = rank_shared_by_focus(parent_workspace, focus, limit=limit)
    else:
        lines = read_shared(parent_workspace, limit=limit)
    if not lines:
        return ""
    head = (
        "\n## 战役共享台账（同场其它题已验证的通用手法，已按当前局面排序）\n"
        "以下结论来自**同一场战役的其它题目**，已脱敏（IP/flag/路径替换为占位）。\n"
        "可以直接借鉴手法；但**不要指望这里有本题答案**——flag 不会跨题流动。\n"
    )
    return head + "\n".join(lines) + "\n"
