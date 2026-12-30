"""「一批地址在连接层就不通」的读数（2026-12-24，`agents/stoploss.py` 补丁）。

依据：T-Vuls 那轮某题 6 个候选源站里 5 个 ARP/路由不通，却被当成"活目标只是还没打进去"。
原来的 D-3 把 refused/timeout 全归 `infra`（对单一目标保守正确），于是"整批不在"
在信号里根本不存在。这里只验**读数**：不动 kinds 的语义、不拦任何调用。
"""
from __future__ import annotations

from pathlib import Path

from ctfagent.agents import stoploss as S

REPO = Path(__file__).resolve().parents[3]


def _rows(items):
    """items: [(url, command, text)] → collect_signals 认识的 rows（时间正序）。"""
    out = []
    for url, cmd, text in items:
        out.append({"type": "tool", "payload": {"tool": "http_request", "url": url, "command": cmd}})
        out.append({"type": "tool_result", "payload": {
            "tool": "http_request", "url": url, "command": cmd,
            "stdout_preview": text,
        }})
    return out


def test_target_of_normalizes_host_and_port():
    assert S.target_of("http://10.0.171.5:8080/login") == "10.0.171.5"
    assert S.target_of("", "curl -sv http://10.0.171.5:8080/ 2>&1") == "10.0.171.5"
    # 同一地址换端口 = 同一个地址（重复不算"一批"）
    assert S.target_of("http://10.0.171.5:80/") == S.target_of("http://10.0.171.5:8080/")
    # 认不出就打空串，不猜
    assert S.target_of("", "ls -la") == ""


def test_batch_of_dead_addresses_is_named():
    rows = _rows([
        ("http://10.0.171.5:80/", "", "curl: (7) Failed to connect: Connection refused"),
        ("http://10.0.171.6:80/", "", "No route to host"),
        ("", "ping -c1 10.0.171.7", "100% packet loss"),
    ])
    sig = S.collect_signals(rows)
    assert sig["dead_targets"] == ["10.0.171.5", "10.0.171.6", "10.0.171.7"]
    note = S.stop_note(sig)
    assert "3 个**不同**地址在连接层就不通" in note
    assert "到不了" in note and "ip route" in note


def test_same_address_repeated_is_not_a_batch():
    # 容器没起好 = 一个地址反复不通；不能因此说"这批不在"。
    rows = _rows([("http://10.0.171.5:80/", "", "Connection refused")] * 5)
    sig = S.collect_signals(rows)
    assert sig["dead_targets"] == ["10.0.171.5"]
    assert "不同" not in S.stop_note(sig)


def test_two_dead_addresses_are_below_threshold():
    rows = _rows([
        ("http://10.0.171.5/", "", "Connection refused"),
        ("http://10.0.171.6/", "", "timed out"),
    ])
    assert "不同" not in S.stop_note(S.collect_signals(rows))


def test_app_layer_rejections_are_not_dead_targets():
    # 403/404 是应用层在应答 —— 这些地址是"活的"，一个都不能进 dead_targets。
    rows = _rows([
        ("http://10.0.171.5/", "", "HTTP/1.1 403 Forbidden"),
        ("http://10.0.171.6/", "", "HTTP/1.1 404 Not Found"),
        ("http://10.0.171.7/", "", "HTTP/1.1 401 Unauthorized"),
    ])
    sig = S.collect_signals(rows)
    assert sig["dead_targets"] == []
    assert "不同" not in S.stop_note(sig)


def test_d3_semantics_untouched():
    # 既有纪律：refused/timeout 仍不进 kinds（不算"这套手法无效"），只进 infra。
    rows = _rows([
        ("http://10.0.171.5/", "", "Connection refused"),
        ("http://10.0.171.6/", "", "timed out"),
    ])
    sig = S.collect_signals(rows)
    assert sig["kinds"] == {}
    assert sig["infra"] == 2


def test_note_keeps_old_closing_when_no_dead_batch():
    # 没有"一批不在"时，收尾那句必须还是原来的（不把新落点塞进普通停损）。
    rows = _rows([("http://10.0.171.9/", "", "HTTP/1.1 403 Forbidden")] * 4)
    note = S.stop_note(S.collect_signals(rows))
    assert note and "换维度" in note and "ip route" not in note


def test_wiring_is_the_existing_counter():
    """接线锚定：不需要新挂点 —— `stop_note` 已经被回合装配与工具层采样两处调用。"""
    loop_src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    tools_src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "from ..agents.stoploss import stop_note as _stop_note" in loop_src
    assert "from .stoploss import collect_signals as _cs, stop_note as _sn" in tools_src
