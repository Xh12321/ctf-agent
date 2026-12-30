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


def test_run_cmd_and_http_request_both_wire_it():
    """接线锚定：两个出口都要挂，且都走 `_tool_hint`（⑧ 可观测的前缀）。"""
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert src.count("from ..engine import oob_first as _ob") == 2
    assert src.count('_tool_hint(ctx, "oob-first", _ob_note)') == 2
    # run_cmd 侧用自己的状态解析，http_request 侧用 res 的状态码
    i = src.index("from ..engine import oob_first as _ob")
    assert "_http_status_from_stdout" in src[i:i + 900]
    j = src.index("from ..engine import oob_first as _ob", i + 1)
    assert 'status=int(res.get("status") or 0)' in src[j:j + 500]
