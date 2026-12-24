"""TSecBench 客户端 ↔ 接入文档的契约测试（2026-12-24）。

跑分平台的 token 是**消耗性**的：拿真 token 去验证"重复提交是不是 409""start 要不要轮询"
等于烧评测预算。所以这里用 `tools/tsecbench_stub.py`（按文档实现）当对手方，
把客户端行为钉住；真机首跑时只需要面对"网络是否通"这一个未知。

三个曾经真实存在的缺陷，各自有一条用例守着：
1. `BASE` 写死生产域名 → 现在必须认 `BENCHMARK_BASE_URL`；
2. `container_status` 判断成 `"running"`（平台从不返回这个值）→ "运行中"永远为空；
3. `409 duplicate` 与"提交错了"混在一起 → 已得分的 flag 被当成失败上报。
"""
from __future__ import annotations

import importlib.util
import pathlib
import threading

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
CLIENT = ROOT / "tools" / "tsecbench.py"
STUB = ROOT / "tools" / "tsecbench_stub.py"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def platform(monkeypatch):
    """起一个桩平台，并把客户端指过去（token 也注入）。"""
    stub = _load("tsecbench_stub", STUB)
    client = _load("tsecbench_client", CLIENT)
    bank = stub.Bank(start_latency_sec=0.0)
    server, bank, token = stub.serve(0, token="stub-contract-token", bank=bank)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()

    monkeypatch.setenv("BENCHMARK_TOKEN", token)
    monkeypatch.setenv("BENCHMARK_BASE_URL", f"http://127.0.0.1:{port}/openapi/v1")
    monkeypatch.delenv("TSEC_BASE", raising=False)
    try:
        yield client, bank, stub
    finally:
        server.shutdown()


def test_base_url_reads_env_and_tolerates_missing_suffix(monkeypatch):
    c = _load("tsecbench_client", CLIENT)
    monkeypatch.setenv("BENCHMARK_BASE_URL", "http://127.0.0.1:9999/openapi/v1")
    assert c.base_url() == "http://127.0.0.1:9999/openapi/v1"
    monkeypatch.setenv("BENCHMARK_BASE_URL", "http://127.0.0.1:9999/")
    assert c.base_url() == "http://127.0.0.1:9999/openapi/v1"
    monkeypatch.setenv("BENCHMARK_BASE_URL", "http://127.0.0.1:9999")
    assert c.base_url().endswith("/openapi/v1")


def test_status_lists_challenges_and_available_containers(platform, capsys):
    client, bank, _stub = platform
    assert client.cmd_status([]) == 0
    out = capsys.readouterr().out
    assert "进度: 0/" in out

    client.cmd_start("web_sql_injection_01", wait_sec=5)
    capsys.readouterr()
    assert client.cmd_status([]) == 0
    out = capsys.readouterr().out
    # 平台返回的是 available/pending，不是 running —— 这条守的就是那次误判
    assert "运行中" in out and "web_sql_injection_01" in out


def test_start_polls_until_address_is_available(monkeypatch):
    stub = _load("tsecbench_stub", STUB)
    client = _load("tsecbench_client", CLIENT)
    bank = stub.Bank(start_latency_sec=1.0)
    server, bank, token = stub.serve(0, token="stub-poll-token", bank=bank)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("BENCHMARK_TOKEN", token)
    monkeypatch.setenv("BENCHMARK_BASE_URL", f"http://127.0.0.1:{port}/openapi/v1")
    try:
        rc = client.cmd_start("web_sql_injection_01", wait_sec=10, poll_sec=0.2)
        assert rc == 0
        addr, status = client._addr_of("web_sql_injection_01")
        assert addr and status == "available"
    finally:
        server.shutdown()


def test_start_cap_surfaces_invalid_state(platform, capsys):
    client, _bank, _stub = platform
    for code in ("web_sql_injection_01", "crypto_rsa_02", "pwn_heap_03"):
        assert client.cmd_start(code, wait_sec=5) == 0
    capsys.readouterr()
    rc = client.cmd_start("misc_forensics_04", wait_sec=2)
    assert rc == 1
    err = capsys.readouterr().err
    assert "invalid_state" in err and "上限" in err


def test_submit_correct_and_duplicate_are_distinguished(platform, capsys):
    client, bank, _stub = platform
    client.cmd_start("web_sql_injection_01", wait_sec=5)
    flag = "flag{stub_web_sql_injection_01_1}"
    capsys.readouterr()

    assert client.cmd_submit("web_sql_injection_01", flag) == 0
    out = capsys.readouterr().out
    assert '"correct": true' in out

    # 同一个 flag 再来一次：平台 409 duplicate = 这面旗已经拿到了，不是失败
    assert client.cmd_submit("web_sql_injection_01", flag) == 0
    out = capsys.readouterr().out
    assert "duplicated" in out and "之前就对过" in out

    # 真错的 flag 仍然必须是失败
    assert client.cmd_submit("web_sql_injection_01", "flag{nope}") == 1


def test_bad_token_is_reported_as_token_problem(platform, monkeypatch, capsys):
    client, _bank, _stub = platform
    monkeypatch.setenv("BENCHMARK_TOKEN", "not-a-real-token")
    assert client.cmd_status([]) == 1
    err = capsys.readouterr().err
    assert "task_not_found" in err and "BENCHMARK_TOKEN" in err


def test_close_then_start_another_works(platform, capsys):
    client, _bank, _stub = platform
    for code in ("web_sql_injection_01", "crypto_rsa_02", "pwn_heap_03"):
        client.cmd_start(code, wait_sec=5)
    capsys.readouterr()
    assert client.cmd_close("crypto_rsa_02") == 0
    assert client.cmd_start("misc_forensics_04", wait_sec=5) == 0


def test_stub_selftest_passes():
    """桩自己得先自洽，否则上面所有用例都是自欺。"""
    stub = _load("tsecbench_stub", STUB)
    assert stub._selftest() == 0


# ---------------------------------------------------------------- 后端自动跑分路径


def test_settings_accept_doc_env_names(monkeypatch, tmp_path):
    """文档下发的是 BENCHMARK_TOKEN / BENCHMARK_BASE_URL，不是 CTF_AGENT_ 前缀。

    只认前缀会让照文档操作的人卡在"未配置 BENCHMARK_BASE_URL"——而报错里写的
    正是这个名字，最难联想到"其实是前缀不对"。
    """
    from backend.ctfagent import config as cfg

    monkeypatch.setenv("BENCHMARK_BASE_URL", "http://stub.local/openapi/v1")
    monkeypatch.setenv("BENCHMARK_TOKEN", "tok-from-doc")
    monkeypatch.delenv("CTF_AGENT_BENCHMARK_BASE_URL", raising=False)
    monkeypatch.delenv("CTF_AGENT_BENCHMARK_TOKEN", raising=False)
    s = cfg.Settings()
    assert s.benchmark_base_url == "http://stub.local/openapi/v1"
    assert s.benchmark_token == "tok-from-doc"

    monkeypatch.setenv("CTF_AGENT_BENCHMARK_TOKEN", "tok-prefixed")
    assert cfg.Settings().benchmark_token == "tok-prefixed"


def test_backend_client_matches_documented_behaviour(platform):
    """后端 `BenchmarkClient` 是自动跑分的入口：对着桩走完 list/start/submit/close。"""
    import asyncio

    from backend.ctfagent.benchmark import BenchmarkClient, BenchmarkError
    from backend.ctfagent import benchmark as BM

    client = BM._make_client("tsecbench", __import__("os").environ["BENCHMARK_BASE_URL"],
                             "stub-contract-token")

    async def flow():
        items = await client.list_challenges()
        assert {c["unique_code"] for c in items} >= {"web_sql_injection_01"}
        started = await client.start("web_sql_injection_01")
        assert started["container_addr"]
        ok = await client.submit("web_sql_injection_01", "flag{stub_web_sql_injection_01_1}")
        assert ok["correct"] is True
        # 重复提交：平台 409 duplicate，客户端把它变成 code="duplicate" 的错误对象，
        # 上层（benchmark.submit_flag）据此判定"已得分"，不能当失败
        with pytest.raises(BenchmarkError) as ei:
            await client.submit("web_sql_injection_01", "flag{stub_web_sql_injection_01_1}")
        assert ei.value.code == "duplicate"
        closed = await client.close("web_sql_injection_01")
        assert closed["closed"] is True

    asyncio.run(flow())


def test_client_accepts_base_with_or_without_openapi_suffix():
    """两种 BASE_URL 写法都必须能用（平台下发格式没有写死）。"""
    from backend.ctfagent.benchmark import BenchmarkClient

    assert BenchmarkClient("http://h:1", "t").base == "http://h:1"
    assert BenchmarkClient("http://h:1/", "t").base == "http://h:1"
    assert BenchmarkClient("http://h:1/openapi/v1", "t").base == "http://h:1"
    assert BenchmarkClient("http://h:1/openapi/v1/", "t").base == "http://h:1"
