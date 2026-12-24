"""白做的重建要停手：连续重建后入口仍不可达 → 让槽，别再烧 attempt（2026-12-09）。

## 事故

第二轮平台验证（`pace-28` / `pace-18` / `pace-01`）根本没跑起来：
平台 `start` 返回 `available` + 地址，实例 TCP 通 1~6 秒，随后被回收成 `stopped`。
用**未经 agent 的裸 REST 调用**复现（容器停掉、直接打 `openapi/v1/challenges/start`），
在 5 道题上（含从未碰过的 `pace-30`）全部同一现象。

三题各自触发一次「续跑：原容器已停，已起新容器」——**三次重建全是白做**：
新容器同样 10 秒内被回收。第一轮的教训是「VPN 断线被当成容器僵尸，重建 12 次」，
A 修复（`vpn_path_ok` 通道闸）只能挡住「通道网关也死」；本轮网关是通的，
所以闸没拦，重建照做。这说明还缺一道**结果闸**：重建之后还是不可达，就别再重建。

## 本文件锁死的行为

1. 重建后入口不可达 → `fruitless_rebinds` +1，写进项目 config（跨 pass 累计）；
2. 达到 `benchmark_fruitless_rebind_limit`（默认 2）→ 记 `env_unreachable` 并让槽；
3. 重建后入口恢复 → 计数清零，下次仍允许正常重建；
4. 0 = 不限制（保留旧行为）。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import backend.ctfagent.engine.loop as L  # noqa: E402


def _proj():
    return {"id": "p1", "config": {"benchmark": {"unique_code": "pace-28"}}}


def _wire_persist(monkeypatch) -> list:
    saved: list[dict] = []

    async def _update(pid, cfg):
        saved.append(cfg)
        return None

    import backend.ctfagent.projects as projmod
    monkeypatch.setattr(projmod, "update_config", _update)
    return saved


def test_bump_increments_and_persists(monkeypatch):
    saved = _wire_persist(monkeypatch)
    proj = _proj()
    n1 = asyncio.run(L._bump_fruitless_rebinds("p1", proj))
    n2 = asyncio.run(L._bump_fruitless_rebinds("p1", proj))
    assert (n1, n2) == (1, 2), f"计数没累加：{n1},{n2}"
    assert len(saved) == 2
    assert saved[-1]["fruitless_rebinds"] == 2
    assert proj["config"]["fruitless_rebinds"] == 2, "内存里的 project 没同步"
    # 不能把 benchmark 段弄丢
    assert saved[-1]["benchmark"]["unique_code"] == "pace-28"


def test_reset_clears(monkeypatch):
    saved = _wire_persist(monkeypatch)
    proj = _proj()
    asyncio.run(L._bump_fruitless_rebinds("p1", proj))
    asyncio.run(L._reset_fruitless_rebinds("p1", proj))
    assert "fruitless_rebinds" not in proj["config"]
    assert saved and saved[-1] == {"benchmark": {"unique_code": "pace-28"}}


def test_reset_is_noop_when_absent(monkeypatch):
    saved = _wire_persist(monkeypatch)
    asyncio.run(L._reset_fruitless_rebinds("p1", _proj()))
    assert saved == [], "没有计数也去写库（每次回合都白写一次）"


def test_limit_setting_exists():
    from backend.ctfagent.config import settings
    assert int(getattr(settings, "benchmark_fruitless_rebind_limit", -1)) == 2


def test_gate_sits_in_rebind_branch():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    seg = src[src.index("            if supervisor.drain_rebind():"):]
    seg = seg[: seg.index("            if await _maybe_halt_expired_env(")]
    assert "_bump_fruitless_rebinds" in seg, "重建分支里没有白做计数"
    assert "benchmark_fruitless_rebind_limit" in seg, "没有上限判断"
    assert 'pause_reason = "env_unreachable"' in seg, "到上限没让槽"
    # 成功路径必须清零
    assert "_reset_fruitless_rebinds" in seg
