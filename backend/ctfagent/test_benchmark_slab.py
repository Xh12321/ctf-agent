"""slab-match 平台适配器单测：接口映射、响应信封、错误分支、地址摊平。

不联网：全部用 httpx.MockTransport 注入假响应。
"""
from __future__ import annotations

import json
import unittest

import httpx

from .benchmark import BenchmarkError
from .benchmark_slab import (
    SlabClient,
    _endpoints_to_addrs,
    _looks_like_wrong_answer,
    _to_exercise_id,
)


def _client(handler) -> SlabClient:
    """构造一个走 MockTransport 的 SlabClient。"""
    c = SlabClient("https://example.test", "ak_test")
    c._http = httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=5)
    return c


class _Resp:
    """记录请求的假 handler 工厂。"""

    def __init__(self, routes: dict):
        self.routes = routes
        self.calls: list[tuple[str, str, dict]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append((request.method, path, dict(request.url.params)))
        for key, (status, body) in self.routes.items():
            if path.endswith(key):
                if isinstance(body, (dict, list)):
                    return httpx.Response(status, json=body)
                return httpx.Response(status, text=body)
        return httpx.Response(404, json={"code": "404", "message": "no route"})


class EnvelopeTests(unittest.TestCase):
    def test_success_code_returns_data(self) -> None:
        resp = _Resp({"/ctf/exercise-list": (200, {"code": "00000", "data": []})})
        c = _client(resp)
        import asyncio

        self.assertEqual(asyncio.run(c.list_challenges()), [])
        self.assertEqual(resp.calls[0][0], "GET")
        self.assertEqual(resp.calls[0][1], "/slab-match/api/v1/agent/ctf/exercise-list")

    def test_non_ok_code_raises_benchmark_error(self) -> None:
        resp = _Resp({"/match/notice/match-info": (200, {"code": "40301", "message": "无权访问"})})
        c = _client(resp)
        import asyncio

        with self.assertRaises(BenchmarkError) as ctx:
            asyncio.run(c.match_info())
        self.assertEqual(ctx.exception.code, "40301")
        self.assertIn("无权访问", ctx.exception.message)

    def test_access_key_header_sent(self) -> None:
        seen: dict = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen.update(request.headers)
            return httpx.Response(200, json={"code": "00000", "data": {}})

        c = _client(handler)
        import asyncio

        asyncio.run(c.match_info())
        self.assertEqual(seen.get("x-agent-accesskey"), "ak_test")

    def test_http_error_uses_platform_message(self) -> None:
        resp = _Resp({"/ctf/exercise-list": (500, {"code": "50000", "message": "内部错误"})})
        c = _client(resp)
        import asyncio

        with self.assertRaises(BenchmarkError) as ctx:
            asyncio.run(c.list_challenges())
        self.assertEqual(ctx.exception.status, 500)
        self.assertIn("内部错误", ctx.exception.message)


class ListTests(unittest.TestCase):
    def test_nested_corpus_is_flattened(self) -> None:
        body = {
            "code": "00000",
            "data": [
                {
                    "id": 10, "name": "Web", "order": 1,
                    "corpus": [
                        {"id": 1001, "name": "easy-web", "order": 1,
                         "isOpen": True, "hasSolved": False},
                        {"id": 1002, "name": "hard-web", "order": 2,
                         "isOpen": True, "hasSolved": True},
                    ],
                },
                {"id": 20, "name": "Pwn", "corpus": [{"id": 2001, "name": "baby"}]},
            ],
        }
        resp = _Resp({"/ctf/exercise-list": (200, body)})
        c = _client(resp)
        import asyncio

        items = asyncio.run(c.list_challenges())
        self.assertEqual(len(items), 3)
        self.assertEqual(items[0]["unique_code"], "1001")
        self.assertEqual(items[0]["exercise_id"], 1001)
        self.assertEqual(items[0]["group"], "Web")
        self.assertEqual(items[0]["flag_count"], 1)
        self.assertFalse(items[0]["has_solved"])
        self.assertTrue(items[1]["has_solved"])
        self.assertEqual(items[2]["group"], "Pwn")

    def test_empty_corpus_yields_nothing(self) -> None:
        resp = _Resp({"/ctf/exercise-list": (200, {"code": "00000", "data": [
            {"id": 1, "name": "empty", "corpus": []}]})})
        c = _client(resp)
        import asyncio

        self.assertEqual(asyncio.run(c.list_challenges()), [])


class StartTests(unittest.TestCase):
    def test_async_build_then_poll_until_ready(self) -> None:
        state = {"checks": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/build-exercise-env"):
                assert json.loads(request.content) == {"exerciseId": 1001}
                return httpx.Response(200, json={"code": "00000", "data": None})
            if request.url.path.endswith("/ctf/exercise"):
                state["checks"] += 1
                if state["checks"] < 2:
                    return httpx.Response(200, json={"code": "00000", "data": {
                        "isNeedInit": False, "isNeedCheck": True, "endpoints": []}})
                return httpx.Response(200, json={"code": "00000", "data": {
                    "isNeedInit": False, "isNeedCheck": False,
                    "endpoints": [{"exposeIps": ["10.0.0.10"], "ports": ["80"]}]}})
            return httpx.Response(404, json={"code": "404"})

        c = _client(handler)
        import asyncio
        import ctfagent.benchmark_slab as bs

        bs._POLL_INTERVAL_SEC = 0.01  # 测试里别真等 3 秒
        res = asyncio.run(c.start("1001"))
        self.assertEqual(res["container_addr"], ["10.0.0.10:80"])
        self.assertGreaterEqual(state["checks"], 2)

    def test_need_init_triggers_rebuild(self) -> None:
        builds = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/build-exercise-env"):
                builds["n"] += 1
                return httpx.Response(200, json={"code": "00000", "data": None})
            return httpx.Response(200, json={"code": "00000", "data": {
                "isNeedInit": builds["n"] < 2, "isNeedCheck": False,
                "endpoints": [{"exposeIps": ["10.0.0.9"], "ports": ["8080"]}]}})

        c = _client(handler)
        import asyncio
        import ctfagent.benchmark_slab as bs

        bs._POLL_INTERVAL_SEC = 0.01
        res = asyncio.run(c.start("1001"))
        self.assertGreaterEqual(builds["n"], 2)
        self.assertEqual(res["container_addr"], ["10.0.0.9:8080"])

    def test_timeout_raises_env_timeout(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/build-exercise-env"):
                return httpx.Response(200, json={"code": "00000", "data": None})
            return httpx.Response(200, json={"code": "00000", "data": {
                "isNeedInit": False, "isNeedCheck": True, "endpoints": []}})

        c = _client(handler)
        import asyncio
        import ctfagent.benchmark_slab as bs

        bs._POLL_INTERVAL_SEC = 0.01
        # 超时窗口由 start() 内部默认 180s 决定 → 直接调 _wait_ready 并给短超时
        with self.assertRaises(BenchmarkError) as ctx:
            asyncio.run(c._wait_ready(1001, timeout_sec=0.05))
        self.assertEqual(ctx.exception.code, "env_timeout")


class SubmitTests(unittest.TestCase):
    def test_correct_answer(self) -> None:
        resp = _Resp({"/answer-panel/answer": (200, {
            "code": "00000", "data": {"isCorrect": True}})})
        c = _client(resp)
        import asyncio

        res = asyncio.run(c.submit("1001", "flag{x}"))
        self.assertTrue(res["correct"])
        self.assertEqual(res["awarded"], 0.0)

    def test_incorrect_answer_is_not_an_exception(self) -> None:
        resp = _Resp({"/answer-panel/answer": (200, {
            "code": "00000", "data": {"isCorrect": False}})})
        c = _client(resp)
        import asyncio

        res = asyncio.run(c.submit("1001", "flag{bad}"))
        self.assertFalse(res["correct"])
        self.assertEqual(res["error"], "incorrect")

    def test_wrong_answer_business_code_becomes_incorrect(self) -> None:
        resp = _Resp({"/answer-panel/answer": (200, {
            "code": "40001", "message": "答案不正确"})})
        c = _client(resp)
        import asyncio

        res = asyncio.run(c.submit("1001", "flag{bad}"))
        self.assertFalse(res["correct"])
        self.assertEqual(res["error"], "40001")

    def test_auth_failure_raises(self) -> None:
        resp = _Resp({"/answer-panel/answer": (401, {
            "code": "40100", "message": "AccessKey 无效"})})
        c = _client(resp)
        import asyncio

        with self.assertRaises(BenchmarkError):
            asyncio.run(c.submit("1001", "flag{x}"))


class CloseTests(unittest.TestCase):
    def test_recover_env(self) -> None:
        resp = _Resp({"/recover-exercise-env": (200, {"code": "00000", "data": None})})
        c = _client(resp)
        import asyncio

        asyncio.run(c.close("1001"))
        self.assertEqual(resp.calls[0][1], "/slab-match/api/v1/agent/ctf/recover-exercise-env")


class HelperTests(unittest.TestCase):
    def test_exercise_id_must_be_int(self) -> None:
        self.assertEqual(_to_exercise_id("1001"), 1001)
        with self.assertRaises(BenchmarkError):
            _to_exercise_id("abc")

    def test_wrong_answer_detection(self) -> None:
        self.assertTrue(_looks_like_wrong_answer(BenchmarkError("40001", "答案不正确")))
        self.assertTrue(_looks_like_wrong_answer(BenchmarkError("x", "invalid answer")))
        self.assertFalse(_looks_like_wrong_answer(BenchmarkError("40100", "AccessKey 无效")))
        self.assertFalse(_looks_like_wrong_answer(BenchmarkError("50000", "server error")))

    def test_server_error_is_not_wrong_answer(self) -> None:
        """服务端故障**不能**被当成"答案错了"。

        否则平台 5xx 时 agent 会以为答错而放弃重试，把真故障当成解题失败。
        回归用例：中文服务端错误消息里含"错误"二字，旧实现会误判。
        """
        for code, msg in [
            ("50000", "服务器内部错误"),
            ("50000", "内部错误"),
            ("50002", "数据库错误"),
            ("50001", "服务异常"),
            ("50000", "gateway timeout"),
            ("http_502", "Bad Gateway"),
            ("http_500", "Internal Server Error"),
        ]:
            with self.subTest(code=code, msg=msg):
                self.assertFalse(_looks_like_wrong_answer(BenchmarkError(code, msg)))

    def test_auth_error_is_not_wrong_answer(self) -> None:
        for code, msg in [
            ("40100", "AccessKey 无效"),
            ("40301", "无权访问"),
            ("40300", "forbidden"),
        ]:
            with self.subTest(code=code, msg=msg):
                self.assertFalse(_looks_like_wrong_answer(BenchmarkError(code, msg)))

    def test_unwrap_numeric_zero_code_is_error(self) -> None:
        """code 缺失/None 才走裸响应容错；数字 code 必须严格比对。

        旧实现 `str(payload.get("code") or "")` 会把数字 0 变成空串，
        从而落进"裸响应"分支返回整个信封而不是 data。
        """
        from .benchmark_slab import _unwrap

        # 数字 0 不是成功码，必须抛错
        with self.assertRaises(BenchmarkError):
            _unwrap({"code": 0, "data": {"x": 1}})
        # 数字 500 同样抛错
        with self.assertRaises(BenchmarkError):
            _unwrap({"code": 500, "message": "err"})
        # 字符串成功码正常返回 data
        self.assertEqual(_unwrap({"code": "00000", "data": {"x": 1}}), {"x": 1})
        # code 缺失 -> 裸响应容错
        self.assertEqual(_unwrap({"data": {"x": 1}}), {"data": {"x": 1}})

    def test_endpoints_direct(self) -> None:
        addrs = _endpoints_to_addrs({"endpoints": [
            {"exposeIps": ["10.0.0.10"], "ports": ["80", "22"]}]})
        self.assertIn("10.0.0.10:80", addrs)

    def test_endpoints_proxy_uses_proxy_ips(self) -> None:
        addrs = _endpoints_to_addrs({"endpoints": [
            {"exposeIps": ["10.0.0.10"], "ports": ["80"], "isProxy": True,
             "proxyIps": ["1.2.3.4"],
             "portMappings": [{"type": "tcp", "port": "80", "proxy": "30080"}]}]})
        self.assertIn("1.2.3.4:80", addrs)
        self.assertNotIn("10.0.0.10:80", addrs)

    def test_endpoints_empty(self) -> None:
        self.assertEqual(_endpoints_to_addrs({}), [])
        self.assertEqual(_endpoints_to_addrs({"endpoints": []}), [])

    def test_endpoints_real_proxy_shape(self) -> None:
        """pro.dasctf.com 实测形态：exposeIps 带端口 + ports 是 nc/4000 + 代理映射。"""
        addrs = _endpoints_to_addrs({"endpoints": [{
            "exposeIps": ["1.14.76.59:22382"],
            "ports": ["nc/4000"],
            "isProxy": True,
            "proxyIps": ["1.14.76.59"],
            "portMappings": [{"type": "nc", "port": "4000", "proxy": "22382"}],
        }]})
        self.assertIn("1.14.76.59:22382", addrs)
        # 原始服务端口 4000 不该出现（外部连不到）
        self.assertNotIn("1.14.76.59:4000", addrs)

    def test_endpoints_expose_ip_without_port(self) -> None:
        addrs = _endpoints_to_addrs({"endpoints": [
            {"exposeIps": ["10.0.0.10"], "ports": ["80", "22"]}]})
        self.assertIn("10.0.0.10:80", addrs)

    def test_endpoints_expose_ip_with_port_wins(self) -> None:
        addrs = _endpoints_to_addrs({"endpoints": [
            {"exposeIps": ["10.0.0.10:8080"], "ports": ["80"]}]})
        self.assertIn("10.0.0.10:8080", addrs)

    def test_port_num_parses_protocol_prefix(self) -> None:
        from .benchmark_slab import _port_num
        self.assertEqual(_port_num("4000"), 4000)
        self.assertEqual(_port_num("nc/4000"), 4000)
        self.assertEqual(_port_num("tcp/80"), 80)
        self.assertIsNone(_port_num("http"))

    def test_endpoints_dedup(self) -> None:
        addrs = _endpoints_to_addrs({"endpoints": [
            {"exposeIps": ["10.0.0.10"], "ports": ["80"]},
            {"exposeIps": ["10.0.0.10"], "ports": ["80"]}]})
        self.assertEqual(addrs, ["10.0.0.10:80"])


class PlatformDispatchTests(unittest.TestCase):
    """平台分发：config.benchmark.platform 决定用哪家的客户端。

    没有这层分发时，slab 适配器在主流程里是死代码（只被 backend/data/fpx.py 引用，
    而 backend/data/ 被 .gitignore 排除 → 正式镜像里根本没人调用）。
    """

    def test_platform_default_and_unknown(self) -> None:
        from .benchmark import _platform_of

        self.assertEqual(_platform_of({}), "tsecbench")
        self.assertEqual(_platform_of({"platform": ""}), "tsecbench")
        self.assertEqual(_platform_of({"platform": "unknown"}), "tsecbench")

    def test_platform_slab_selected(self) -> None:
        from .benchmark import _platform_of

        self.assertEqual(_platform_of({"platform": "slab"}), "slab")
        self.assertEqual(_platform_of({"platform": "SLAB"}), "slab")

    def test_make_client_returns_right_type(self) -> None:
        from .benchmark import BenchmarkClient, _make_client

        self.assertIsInstance(_make_client("slab", "https://x.test", "ak"), SlabClient)
        self.assertIsInstance(_make_client("tsecbench", "https://x.test", "tok"), BenchmarkClient)

    def test_parent_client_args_pick_slab_fields(self) -> None:
        from .benchmark import _parent_client_args

        platform, base, token = _parent_client_args(
            {"benchmark": {"platform": "slab", "base_url": "https://s.test", "token": "ak"}})
        self.assertEqual(platform, "slab")
        self.assertEqual(base, "https://s.test")
        self.assertEqual(token, "ak")

    def test_parent_client_args_default_tsecbench(self) -> None:
        from .benchmark import _parent_client_args

        platform, base, token = _parent_client_args(
            {"benchmark": {"base_url": "https://t.test", "token": "tok"}})
        self.assertEqual(platform, "tsecbench")
        self.assertEqual(base, "https://t.test")
        self.assertEqual(token, "tok")


if __name__ == "__main__":
    unittest.main()
