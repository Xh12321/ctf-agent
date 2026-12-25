"""本地靶场能不能跑 ctf-agent：把"平台替身 + 真服务 + 真 scope 闸"接起来验一遍。

为什么值得单独测：这三件事任一件不对，本地靶场就是"看起来在跑、其实一句命令都发不出去"。

1. **地址闸**：agent 看到 `container_addr` 里的回环地址时，`attacker_loopback_forbidden`
   会**放行**（那是平台给的入口，不是"打本机"）；但要是清单里写成局域网 IP，
   反而会被 `local_self_hosts` 拦下 —— 所以靶场必须报 `127.0.0.1`。
2. **存活探针**：`addrs_tcp_alive` 要能真的握手到本地服务，否则复用路径会以为题挂了。
3. **判题**：桩在 manifest 模式下必须精确比对真 flag，不能再把 `flag{stub_…}` 当答案。

这三条以前都只在真平台上验证过，等于"不可回归"。这里用两个线程内的服务把它们钉住。
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import pathlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("tsecbench_stub", ROOT / "tools" / "tsecbench_stub.py")
STUB = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(STUB)        # type: ignore[union-attr]

from backend.ctfagent.benchmark import BenchmarkClient, addrs_tcp_alive, scope_from_addrs  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402


class _FlagHandler(BaseHTTPRequestHandler):
    """最小的"题目服务"：GET / 回一个真 flag，证明服务真的在自己机器上跑着。"""

    protocol_version = "HTTP/1.1"
    flag = "flag{local_web_sqli_admin}"

    def log_message(self, fmt, *args):  # 静音
        pass

    def do_GET(self):  # noqa: N802
        raw = json.dumps({"flag": self.flag}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def _serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _fixture():
    """起一个真服务 + 一个 manifest 模式的桩，返回 (base_url, token, addr, stop_fn)。"""
    challenge = _serve(ThreadingHTTPServer(("127.0.0.1", 0), _FlagHandler))
    addr = f"127.0.0.1:{challenge.server_address[1]}"
    bank = STUB.Bank([{
        "unique_code": "local-web-sqli", "addr": addr,
        "flags": [_FlagHandler.flag], "difficulty": "easy", "total_score": 100,
        "description": "本地靶场样例",
    }])
    stub, _bank, token = STUB.serve(0, bank=bank)
    _serve(stub)
    base = f"http://127.0.0.1:{stub.server_address[1]}/openapi/v1"

    def stop():
        stub.shutdown()
        challenge.shutdown()

    return base, token, addr, stop


def test_manifest_stub_serves_the_real_local_address():
    base, token, addr, stop = _fixture()
    try:
        client = BenchmarkClient(base, token, timeout=5)

        async def go():
            await client.start("local-web-sqli")
            return await client.list_challenges()

        items = asyncio.run(go())
        row = next(i for i in items if i["unique_code"] == "local-web-sqli")
        assert row["container_addr"] == [addr]
        assert row["container_status"] == "available"
    finally:
        stop()


def test_platform_given_loopback_entry_passes_the_scope_gate():
    """平台报回来的回环地址必须放行 —— 否则本地靶场一句 curl 都发不出去。"""
    guard = Guard(scope_from_addrs(["127.0.0.1:18081"]), objective="flag")
    for cmd in ("curl -s http://127.0.0.1:18081/",
                "nmap -sV -p 18081 127.0.0.1",
                "nc 127.0.0.1 18081"):
        assert guard.check_command(cmd).allow, cmd


def test_loopback_is_still_blocked_when_platform_did_not_authorize_it():
    """反向用例：靶场报的是别的地址时，回环照样拦 —— 否则这个闸等于没有。"""
    guard = Guard(scope_from_addrs(["10.0.1.12:8080"]), objective="flag")
    assert not guard.check_command("curl -s http://127.0.0.1:18081/").allow


def test_local_service_is_tcp_alive_and_judged_by_the_real_flag():
    base, token, addr, stop = _fixture()
    try:
        assert asyncio.run(addrs_tcp_alive([addr], timeout=2)) is True

        client = BenchmarkClient(base, token, timeout=5)

        async def go():
            await client.start("local-web-sqli")
            wrong = await client.submit("local-web-sqli", "flag{stub_local-web-sqli_1}")
            right = await client.submit("local-web-sqli", _FlagHandler.flag)
            return wrong, right

        wrong, right = asyncio.run(go())
        assert wrong.get("correct") is False          # 桩的假 flag 不再算对
        assert right.get("correct") is True and right.get("awarded") == 100
    finally:
        stop()


def test_manifest_validation_catches_the_common_mistakes(tmp_path):
    bad = {
        "缺题号": [{"addr": "127.0.0.1:1"}],
        "缺端口": [{"unique_code": "a", "addr": "127.0.0.1"}],
        "空旗表": [{"unique_code": "a", "flags": []}],
        "重复题号": [{"unique_code": "a"}, {"unique_code": "a"}],
        "空清单": [],
    }
    for name, rows in bad.items():
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps({"challenges": rows}), encoding="utf-8")
        try:
            STUB.load_manifest(path)
        except ValueError:
            continue
        raise AssertionError(f"{name} 应该在启动时就报错")


def test_example_manifest_is_valid():
    rows = STUB.load_manifest(ROOT / "tools" / "local_range" / "manifest.example.json")
    assert len(rows) == 4
    assert all(str(r.get("addr", "")).startswith("127.0.0.1:") for r in rows)
    assert sum(len(r["flags"]) for r in rows) == 5      # 含一道双旗题
