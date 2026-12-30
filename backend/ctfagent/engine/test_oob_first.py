"""带外回调优先：同一目标反复吃 401/403 时，先开一次监听再继续（只提示，不拦）。

依据（T-Vuls 12-30）：SSRF 题内层服务从 13.4 到 51.4 分钟一直是同一个 403，
**80 次调用拿同一个结果**，变的全是 URL 写法与三个猜的头；同一份日志里
`tools/oob/listen.py` 被调用 **0 次**（能力索引里出现过 3 次）。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import oob_first  # noqa: E402


def _fail(pid="p1", host="10.0.1.5", n=1, status=403, text="", command=""):
    out = ""
    for _ in range(n):
        out = oob_first.observe(pid, host=host, status=status, text=text, command=command)
    return out


def test_silent_until_sixth_auth_failure():
    oob_first.reset()
    assert _fail(n=5) == ""
    sixth = _fail()
    assert "换维度" in sixth and "6 次" in sixth


def test_only_auth_failures_count():
    """404/500 不算鉴权类拒绝 —— 目录枚举会大量出现 404，属正常动作。"""
    oob_first.reset()
    assert _fail(n=30, status=404) == ""
    assert _fail(n=30, status=500) == ""
    assert oob_first.stats() == {}


def test_auth_failure_detected_from_body_when_status_missing():
    oob_first.reset()
    out = ""
    for _ in range(6):
        out = oob_first.observe("p1", host="a1", status=0, text='HTTP 200 OK\n{"body":"{\\"error\\":\\"forbidden\\"}"}')
    assert "换维度" in out


def test_listener_started_suppresses_the_nudge():
    """起过监听就不再提 —— 判据是"有没有换维度"，不是"必须做"。"""
    oob_first.reset()
    oob_first.observe("p1", status=0, text="", command="nohup python3 tools/oob/listen.py --port 8888 &")
    assert oob_first.stats()["p1"]["listened"] is True
    assert _fail(n=30) == ""


def test_listener_detection_forms():
    assert oob_first.is_listener("python3 tools/oob/listen.py --port 9001")
    assert oob_first.is_listener("python3 -u listen.py --log /tmp/hits.log &")
    assert oob_first.is_listener("nc -lvnp 4444")
    assert oob_first.is_listener("socat TCP-LISTEN:8080,fork -")
    assert oob_first.is_listener("python3 -m http.server 8000")
    assert not oob_first.is_listener("curl -s http://10.0.1.5/api/flag")
    assert not oob_first.is_listener("nmap -p 443 10.0.1.5")      # 别把 -l 之外的 nc 当监听


def test_nudge_fires_once_per_host_then_at_20():
    oob_first.reset()
    fired = [i for i in range(1, 21) if _fail(n=1)]
    assert fired == [6, 20], fired        # 第 6 次一次，第 20 次再一次
    assert _fail(n=10) == ""              # 已经提示过的目标不再骚扰


def test_hosts_and_projects_are_counted_separately():
    oob_first.reset()
    _fail(pid="p1", host="a1", n=6)
    assert _fail(pid="p1", host="a2", n=5) == ""     # 另一个目标，自己数
    assert _fail(pid="p2", host="a1", n=5) == ""     # 另一个项目，自己数
    assert _fail(pid="p2", host="a1", n=1)           # 第 6 次才提示


def test_host_of_handles_urls_and_commands():
    assert oob_first.host_of("http://172.19.0.2:8000/api/flag") == "172.19.0.2"
    assert oob_first.host_of("https://app.corp.local/x") == "app.corp.local"
    assert oob_first.host_of("curl -s http://10.0.171.18:8080/healthz") == "10.0.171.18"
    assert oob_first.host_of("") == ""


def test_nudge_names_the_three_dimensions_and_the_real_tool():
    text = oob_first.nudge_text("10.0.1.5", 6)
    assert "tools/oob/listen.py" in text          # 指路到仓库里真有的工具
    assert "配置" in text and "令牌" in text        # ② 认证维度 ③ 配置维度
    assert "别再换编码" in text


def test_observe_never_blocks_anything():
    """提示只是字符串：没有放行/改请求的分支可被触发。"""
    oob_first.reset()
    for _ in range(30):
        assert isinstance(oob_first.observe("p1", host="a1", status=403), str)


def test_all_three_tool_paths_wire_it():
    """接线锚定：run_cmd / http_request / interactive_session 三条出口都要挂，
    且都走 `_tool_hint`（⑧ 可观测的前缀）。

    2026-12-24 之前只有前两条 —— webshell、ssh/nc 的 shell、会话里跑的 curl 全漏。
    """
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    # 前两条各一处（`_ob_note`），第三条在共用助手里（`note`）—— 认提示调用点，不数 import。
    assert src.count('_tool_hint(ctx, "oob-first", _ob_note)') == 2
    assert "_session_engine_notes" in src
    assert src.count('_tool_hint(ctx, "oob-first", note)') == 1
    # 从前两处提示调用点往前看：run_cmd 侧用自己的状态解析，http_request 侧用 res 的状态码
    i = src.index('_tool_hint(ctx, "oob-first", _ob_note)')
    assert "_http_status_from_stdout" in src[i - 900:i]
    j = src.index('_tool_hint(ctx, "oob-first", _ob_note)', i + 1)
    assert 'status=int(res.get("status") or 0)' in src[j - 500:j]

# ---- 第 2 档：403 分诊（算账口径，2026-12-24）----

MIXED = [
    "http GET http://t/api/flag",
    "http GET http://t/api/flag?token=1",
    "http GET http://t/api/flag?token=2",
    "http GET http://t/api//flag",
    "curl -s -H 'X-Forwarded-For: 127.0.0.1' http://t/api/flag",
    "curl -s -X POST http://t/api/flag",
]


def test_variant_of_ignores_values_keeps_shape():
    """值不同不算换维度：`?token=1` 与 `?token=2` 是同一种写法。"""
    a = oob_first.variant_of("http GET http://t/api/flag?token=1")
    b = oob_first.variant_of("http GET http://t/api/flag?token=2")
    assert a == b
    assert a == ("GET", "/api/flag", ("token",), ())


def test_variant_of_sees_method_path_and_header():
    base = ("GET", "/api/flag", (), ())
    assert oob_first.variant_of("curl -s -X POST http://t/api/flag")[0] == "POST"
    assert oob_first.variant_of("http GET http://t/api//flag")[1] == "/api//flag"
    assert oob_first.variant_of(
        "curl -H 'X-Real-IP: 127.0.0.1' http://t/api/flag")[3] == ("x-real-ip",)
    assert oob_first.variant_of("http GET http://t/api/flag") == base


def test_second_tier_does_the_arithmetic():
    oob_first.reset()
    fired = []
    for i in range(20):
        out = oob_first.observe("p1", host="t", status=403, command=MIXED[i % len(MIXED)])
        if out:
            fired.append((i + 1, out))
    assert [n for n, _ in fired] == [6, 20]
    txt = fired[1][1]
    assert "第 2 档" in txt
    assert "5 种不同写法" in txt              # 6 条命令里 5 种签名（token 值不同不算）
    assert "状态码只有 1 种" in txt and "403" in txt
    assert "变的是**写法**，不是**维度**" in txt
    # 四条换维度的动作 + 监听兜底
    for kw in ("换方法", "换认证载体", "说明书", "openapi.json", "换目标层",
               "tools/oob/listen.py"):
        assert kw in txt, kw
    # 第 1 档的口气不能被顶掉
    assert "第 2 档" not in fired[0][1] and "换维度" in fired[0][1]


def test_second_tier_says_so_when_nothing_was_even_reworded():
    oob_first.reset()
    out = ""
    for _ in range(20):
        out = oob_first.observe("p1", host="t", status=403)
    assert "连写法都没换" in out


def test_second_tier_still_silent_after_listening():
    oob_first.reset()
    oob_first.observe("p1", command="python3 tools/oob/listen.py --port 8888 &")
    assert _fail(n=30) == ""


def test_stats_exposes_variants_and_codes():
    oob_first.reset()
    for i in range(3):
        oob_first.observe("p1", host="t", status=403, command=MIXED[i])
    st = oob_first.stats()["p1"]
    assert st["variants"] == {"t": 2}         # 前两条同签名（token 值不同），第三条换参数名
    assert st["codes"] == {"t": [403]}


def test_codes_come_from_text_when_status_missing():
    oob_first.reset()
    for _ in range(6):
        out = oob_first.observe("p1", host="t", status=0,
                                text="HTTP/1.1 403 Forbidden\n{\"error\":\"forbidden\"}")
    assert "换维度" in out
    assert oob_first.stats()["p1"]["codes"] == {"t": [403]}
