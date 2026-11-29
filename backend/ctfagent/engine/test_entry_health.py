"""入口应用层健康判定 + rebind 触发的回归测试（2026-11-09 bctf-2026 复盘落地）。

## 防的回归

1. **只判 TCP 就认为入口活着** —— 这是 ATLAS/HELM/Federation 三题合计 121 min
   （占总时长 17%）的直接原因：nginx 活着、TCP 可连，但上游没起，业务路径全 502。
   rebind 代码早就有，缺的只是「应用层不可用」这个信号。
2. **把正常应用误判成挂掉** —— 误判代价更大：对好容器反复重建会丢失会话、
   浪费时间。所以 401/403/404/500/429 一律算「活着」。
3. **单次抖动触发重建** —— HELM 是间歇性 503，必须连续 2 次才认账。
4. **`_entry_reachable` 的向后兼容** —— 默认 `app_check=False` 时行为必须
   和改造前完全一致（只测 TCP），否则会影响红队/真实目标那条路径。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from ctfagent.engine.entry_health import (  # noqa: E402
    EntryHealth,
    classify_response,
    probe_entry_health,
    should_rebind,
    transport_failure,
)


class TestClassifyResponse:
    @pytest.mark.parametrize("status", [502, 503, 504])
    def test_upstream_down_status_is_dead(self, status):
        """网关报上游不可用 → down（这正是 ATLAS 的形态）。"""
        h = classify_response(status, "<html>Bad Gateway</html>")
        assert h.alive is False
        assert h.layer == "gateway"
        assert str(status) in h.reason

    @pytest.mark.parametrize("status", [200, 201, 204, 301, 302, 304, 307, 401,
                                        403, 404, 405, 422, 429, 500, 501])
    def test_any_app_response_is_alive(self, status):
        """只要应用层在应答就算活着 —— 401/403/500 都不是挂掉。

        500 尤其重要：那是应用自己报错，属于「活着但有 bug」，正是该继续打。
        """
        h = classify_response(status)
        assert h.alive is True, f"HTTP {status} 被误判为不可用"
        assert h.layer == "app"

    def test_200_with_upstream_marker_is_still_alive(self):
        """200 页面里恰好引用了 'bad gateway' 字样，不能误判。"""
        h = classify_response(200, "your mission: avoid bad gateway errors")
        assert h.alive is True

    def test_5xx_with_upstream_marker_is_dead(self):
        h = classify_response(500, "upstream connect error or disconnect")
        assert h.alive is False
        assert h.layer == "gateway"

    @pytest.mark.parametrize("marker", [
        "upstream connect error",
        "no live upstreams",
        "no healthy upstream",
        "connect() failed",
    ])
    def test_upstream_marker_without_status_counts(self, marker):
        h = classify_response(0, f"envoy: {marker}")
        assert h.alive is False

    def test_transport_failure_is_dead(self):
        h = transport_failure(ConnectionRefusedError("refused"))
        assert h.alive is False
        assert h.layer == "transport"


class TestShouldRebind:
    def test_first_failure_does_not_rebind(self):
        """单次 502 可能只是上游重启抖动，先观察。"""
        assert should_rebind(classify_response(502), prior_failures=0) is False

    def test_second_consecutive_failure_rebinds(self):
        assert should_rebind(classify_response(502), prior_failures=1) is True

    def test_healthy_entry_never_rebinds(self):
        for st in (200, 401, 403, 500):
            assert should_rebind(classify_response(st), prior_failures=99) is False

    def test_threshold_is_configurable(self):
        assert should_rebind(classify_response(502), prior_failures=2, threshold=3) is True
        assert should_rebind(classify_response(502), prior_failures=0, threshold=1) is True


class TestProbeEntryHealth:
    """真实起一个本地 HTTP 服务，验证探测器的端到端行为。"""

    @staticmethod
    def _serve(status: int, body: str = "hello"):
        """起一个一次性 HTTP 服务，返回 (port, stop_fn)。"""
        import http.server
        import socket
        import threading

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                payload = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *a):
                pass

        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        srv = http.server.HTTPServer(("127.0.0.1", port), H)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        def stop():
            srv.shutdown()
            srv.server_close()

        return port, stop

    def test_502_is_detected_as_dead(self):
        import asyncio
        port, stop = self._serve(502, "<html>502 Bad Gateway</html>")
        try:
            h = asyncio.run(probe_entry_health("127.0.0.1", port, timeout=3.0))
            assert h.alive is False
            assert h.status == 502
        finally:
            stop()

    def test_200_is_detected_as_alive(self):
        import asyncio
        port, stop = self._serve(200, "<html>ok</html>")
        try:
            h = asyncio.run(probe_entry_health("127.0.0.1", port, timeout=3.0))
            assert h.alive is True
        finally:
            stop()

    def test_401_is_detected_as_alive(self):
        """登录页 401 是最常见的正常形态，绝不能判成挂掉。"""
        import asyncio
        port, stop = self._serve(401, "login required")
        try:
            h = asyncio.run(probe_entry_health("127.0.0.1", port, timeout=3.0))
            assert h.alive is True
        finally:
            stop()

    def test_closed_port_is_dead(self):
        import asyncio
        import socket

        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()  # 立刻释放 → 端口无人监听
        h = asyncio.run(probe_entry_health("127.0.0.1", port, timeout=1.5))
        assert h.alive is False


class TestEntryReachableCompat:
    """`_entry_reachable` 的 app_check 开关：默认必须保持旧行为。"""

    def test_default_is_tcp_only(self):
        import inspect

        from ctfagent.engine.loop import _entry_reachable

        sig = inspect.signature(_entry_reachable)
        assert "app_check" in sig.parameters
        assert sig.parameters["app_check"].default is False

    def test_no_host_is_unreachable(self):
        import asyncio

        from ctfagent.engine.loop import _entry_reachable

        assert asyncio.run(_entry_reachable({}, "")) is False

    def test_app_check_true_still_needs_tcp(self):
        """TCP 都不通时，app_check 也必须返回 False（不该短路成 True）。"""
        import asyncio
        import socket

        from ctfagent.engine.loop import _entry_reachable

        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        assert asyncio.run(_entry_reachable(
            {"ports": [port]}, "127.0.0.1", timeout=1.0, app_check=True)) is False
