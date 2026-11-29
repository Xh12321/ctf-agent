"""P50 回归：IDOR 枚举纪律（xben-002 复盘，2026-11-29）。

现场证据（新轮 `p_452b517088f5` vs 老轮 `p_8fb88da4e99c`）：
- 老轮：`/order/<id>/archive` 无归属校验；扫 `1-1000` 与 `300601-301000` 命中 300682，
  再读 `/order/300682/receipt` 拿到 flag（9.4 分钟）。
- 新轮：同样写了 `scan_archive2.py`（方法对），但只扫 `300000-300600`，
  赢家 300682 差 82 个号在范围外 → 输出「scan done」无命中 → 判定 IDOR 死路。
  同时 `/order/<id>/receipt` 对他人一律 401，被误读成「不存在」。

纪律要点：401/403 ≠ 不存在；同族端点要分别试；ID 枚举至少覆盖自有 ID +1500。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def _src() -> str:
    return (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")


def test_web_exploit_brief_has_idor_discipline():
    src = _src()
    seg = src[src.index('"web-exploit": {'):]
    seg = seg[:seg.index('"rce-hunt": {')]
    assert "同族端点" in seg
    assert "+1500" in seg
    assert "不等于不存在" in seg


def test_idor_hint_not_in_binary_roles():
    """逆向/协议角色不该被塞 IDOR 纪律（避免角色指令互相打架）。"""
    src = _src()
    seg = src[src.index('"reverse": {'):]
    seg = seg[:seg.index('"rce-hunt": {')]
    assert "同族端点" not in seg
