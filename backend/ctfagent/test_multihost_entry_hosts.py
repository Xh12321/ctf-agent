"""多机题（HostTrio）入口主机：同级兄弟主机不能被当成「换址残留」（2026-12-09）。

## 事故

`pace-25`（HostTrioC，3 台机）那轮虽然 5 分钟拿满 3 面旗，但库里留下 **28 次**
「入口换址：已搁置 N 条仍指向旧地址的 Intent」（N = 2~9，current_host 反复是
同一个 `10.0.180.34`/`10.0.180.38`）。

原因链：

1. `get_graph(heal=False)` —— **只读路径** —— 每次都调 `adopt_entry_host(...)`
   做「自愈」。一回合里 `get_graph` 被调用几十次 → 换址逻辑几十次；
2. `defer_intents_for_absent_entry_hosts()` 判定「哪些主机是换址残留」时，
   只看**攻击图上已有节点的主机**（`_live_graph_hosts`）＋当前入口主机；
3. 多机题的兄弟主机（`.35` / `.37`）此刻可能还没有独立节点 → 被判成残留 →
   指向它们的 Intent 全被 `deferred`；
4. 主手看到计划空了又重排，下一回合再次被搁置 —— 自己拆自己的计划。

## 本文件锁死的行为

1. `keep_hosts`（本题自己的**全部**入口主机）必须被排除在「残留主机」之外，
   并直接算作 live；
2. 不传 `keep_hosts` 时行为不变（单机题/真实红队目标的既有语义）；
3. `adopt_entry_host` 必须把 keep 透传给 defer 逻辑。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import backend.ctfagent.graph.store as store_mod  # noqa: E402

# pace-25 的真实形状：三台机各一个端口
TRIO_HOSTS = {"10.0.180.34", "10.0.180.35", "10.0.180.37"}

NODES = [
    # 只有 .34 已经有 target 节点，.35/.37 还没被画进图（这就是事故现场）
    {"key": "target:10.0.180.34", "type": "target", "tags": ["entry"]},
]

INTENTS = [
    {
        "id": "i_1", "strategy_key": "0-10-180-37-6379::protocol",
        "description": "对 10.0.180.37:6379 做协议建模",
        "rationale": "同题第三台机", "from_keys": '["svc:6379@10.0.180.37"]',
    },
    {
        "id": "i_2", "strategy_key": "0-10-180-35-8080::content_enum",
        "description": "对 10.0.180.35:8080 做目录枚举",
        "rationale": "同题第二台机", "from_keys": '["svc:8080@10.0.180.35"]',
    },
    {
        "id": "i_3", "strategy_key": "0-10-180-34-80::access_control",
        "description": "对 10.0.180.34:80 测未授权访问",
        "rationale": "当前入口", "from_keys": '["svc:80@10.0.180.34"]',
    },
]


class _FakeDb:
    async def fetchall(self, sql: str, params=()):
        if "FROM intents" in sql:
            return [dict(r) for r in INTENTS]
        return [dict(r) for r in NODES]


def _wire(monkeypatch) -> dict:
    deferred: dict[str, str] = {}
    emitted: list[dict] = []

    async def _set_status(project_id, intent_id, status, **kw):
        deferred[intent_id] = status
        return True

    async def _emit(project_id, typ, payload, **_kw):
        emitted.append(payload)
        return None

    monkeypatch.setattr(store_mod, "db", _FakeDb())
    monkeypatch.setattr(store_mod, "set_intent_status", _set_status)
    monkeypatch.setattr(store_mod, "emit", _emit)
    return {"deferred": deferred, "emitted": emitted}


def _run(project_id: str, current: str, keep_hosts=None) -> dict:
    state = _state
    return asyncio.run(store_mod.defer_intents_for_absent_entry_hosts(
        project_id, current, keep_hosts=keep_hosts, run_id="r1",
    ))


_state: dict = {}


def test_sibling_entry_hosts_are_not_deferred(monkeypatch):
    """核心回归：三台机都在 keep 里 → 一条都不许搁置。"""
    global _state
    _state = _wire(monkeypatch)
    n = _run("p_trio", "10.0.180.34", keep_hosts=sorted(TRIO_HOSTS))
    assert n == 0, f"又把同题兄弟主机当换址残留了：{_state['deferred']}"
    assert not _state["deferred"], f"计划被搁置：{_state['deferred']}"
    assert not [e for e in _state["emitted"] if "入口换址" in str(e.get("message") or "")]


def test_current_host_alone_still_defers_siblings(monkeypatch):
    """不传 keep（旧语义）：兄弟主机仍按残留处理——保证单机题行为不变。"""
    global _state
    _state = _wire(monkeypatch)
    n = _run("p_trio", "10.0.180.34", keep_hosts=None)
    assert n == 2, f"旧语义变了：只该搁置 2 条（.35/.37），实际 {n}"
    assert set(_state["deferred"]) == {"i_1", "i_2"}


def test_current_host_intent_never_deferred(monkeypatch):
    global _state
    _state = _wire(monkeypatch)
    _run("p_trio", "10.0.180.34", keep_hosts=None)
    assert "i_3" not in _state["deferred"], "当前入口自己的 Intent 被搁置了"


def test_keep_includes_current_host_is_harmless(monkeypatch):
    global _state
    _state = _wire(monkeypatch)
    n = _run("p_trio", "10.0.180.34",
             keep_hosts=sorted(TRIO_HOSTS | {"10.0.180.34"}))
    assert n == 0


def test_adopt_passes_keep_hosts_to_defer():
    src = (REPO / "backend/ctfagent/graph/store.py").read_text(encoding="utf-8")
    seg = src[src.index("async def adopt_entry_host"):]
    seg = seg[: seg.index("async def _live_graph_hosts")]
    assert "keep_hosts=sorted(keep)" in seg, "adopt_entry_host 没把 keep 透传给 defer"


def test_defer_respects_keep_param_in_source():
    src = (REPO / "backend/ctfagent/graph/store.py").read_text(encoding="utf-8")
    seg = src[src.index("async def defer_intents_for_absent_entry_hosts"):]
    seg = seg[: seg.index("_LOCAL_CLOSEOUT_TACS")]
    assert "keep_hosts" in seg
    assert "live |= keep" in seg, "keep 没有被算作 live"


def test_no_duplicate_host_in_default_reason(monkeypatch):
    """回归：纯函数层面对同题地址不做 retire。"""
    decision, retire = store_mod.entry_adopt_retire_hosts(
        "10.0.180.34", ["10.0.180.35", "10.0.180.37"],
        keep_hosts=sorted(TRIO_HOSTS), peer_hosts=set(),
    )
    assert decision == "ok"
    assert retire == [], f"同题兄弟主机被 retire 了：{retire}"
