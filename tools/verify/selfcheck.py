#!/usr/bin/env python3
"""用仓库真实的 BenchmarkClient 验证 mock 平台协议一致。

这是这套 harness 可信度的关键：不是「我自己发的请求我自己收」，而是让
backend/ctfagent/benchmark.py 里真正跑比赛的客户端去打 mock 平台，逐条断言
返回值能被仓库代码正确解析。

用法（在宿主机跑，无需 docker）：
    python3 tools/verify/selfcheck.py
    python3 tools/verify/selfcheck.py --repo /home/kali/Desktop/ctfer/bak/ctf-agent

默认使用 18090-18097 这一组端口（与 run_verify.sh 的 18080-18087 错开），
启动前会杀掉本脚本自己上次残留的监听进程，可重复执行。

逐条 print PASS/FAIL；任何 FAIL 退出码非 0。
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

# 不要往仓库里写 __pycache__
sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_REPO = "/home/kali/Desktop/ctfer/bak/ctf-agent"
MOCK_SCRIPT = os.path.join(HERE, "mockbench", "server.py")
CHALLENGES = os.path.join(HERE, "mockbench", "challenges.json")
TARGET_SCRIPTS = {
    "mk-easy": ("easy", os.path.join(HERE, "targets", "easy_app.py")),
    "mk-easy2": ("easy2", os.path.join(HERE, "targets", "easy2_app.py")),
    "mk-decoy": ("decoy", os.path.join(HERE, "targets", "decoy_app.py")),
    "mk-stall": ("stall", os.path.join(HERE, "targets", "stall_app.py")),
    "mk-stall2": ("stall", os.path.join(HERE, "targets", "stall_app.py")),
    "mk-hard": ("hard", os.path.join(HERE, "targets", "hard_app.py")),
    "mk-research": ("research", os.path.join(HERE, "research_app.py")),
    "mk-chain": ("chain", os.path.join(HERE, "chain_app.py")),
}
CANONICAL_MOCK_PORT = 18080


# ---------------------------------------------------------------- 小工具


def port_open(host: str, port: int, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def free_ports(ports: list[int]) -> bool:
    busy = [p for p in ports if port_open("127.0.0.1", p)]
    if not busy:
        return True
    for p in busy:
        try:
            subprocess.run(["fuser", "-k", f"{p}/tcp"], capture_output=True, timeout=10)
        except (FileNotFoundError, OSError):
            pass
    deadline = time.time() + 5
    while time.time() < deadline:
        if not any(port_open("127.0.0.1", p) for p in ports):
            return True
        time.sleep(0.1)
    return False


def wait_port(port: int, timeout: float = 15.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if port_open("127.0.0.1", port):
            return True
        time.sleep(0.1)
    return False


def tcp_ok(addr: str, timeout: float = 3.0) -> bool:
    host, _, port = str(addr).rpartition(":")
    if not host or not port.isdigit():
        return False
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def http_json(url: str, token: str | None = None, method: str = "GET",
              payload: dict | None = None, timeout: float = 8.0):
    data = None
    headers: dict[str, str] = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["BENCHMARK_TOKEN"] = token
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            try:
                return r.status, json.loads(raw or "{}")
            except json.JSONDecodeError:
                return r.status, {"raw": raw[:300]}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw or "{}")
        except json.JSONDecodeError:
            body = {"raw": raw[:300]}
        return e.code, body


def spawn(name: str, cmd: list[str], log_dir: str,
          env: dict[str, str] | None = None) -> dict:
    log_path = os.path.join(log_dir, f"{name}.log")
    log_file = open(log_path, "wb")
    proc = subprocess.Popen(cmd, stdout=log_file, stderr=subprocess.STDOUT, env=env)
    return {"name": name, "proc": proc, "log": log_path, "file": log_file}


def stop_services(services: list[dict]) -> None:
    for svc in services:
        proc = svc.get("proc")
        if proc and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
    for svc in services:
        proc = svc.get("proc")
        if proc:
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass
        try:
            svc["file"].close()
        except Exception:  # noqa: BLE001
            pass


def dump_logs(services: list[dict], tails: int = 30) -> None:
    for svc in services:
        path = svc.get("log")
        print(f"\n----- {svc.get('name')} 日志（{path}）-----")
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f.readlines()[-tails:]:
                    print("  " + line.rstrip())
        except OSError as e:
            print(f"  （读取失败: {e}）")


# ---------------------------------------------------------------- mock 题单改造


def rewrite_challenges(raw: dict | list, mock_port: int) -> dict | list:
    """把题单里的靶机地址改成 selfcheck 自己起的进程，避免和 run_verify 抢端口。

    只改 host:port 里的端口：canonical 1808x -> mock_port + (x-18080)；
    host 统一改成 127.0.0.1（自检在宿主机本机跑，不依赖 docker0）。
    """
    defs = raw.get("challenges") if isinstance(raw, dict) else raw
    out = []
    for d in defs or []:
        if not isinstance(d, dict):
            continue
        nd = dict(d)
        addrs = []
        for addr in nd.get("container_addr") or []:
            host, _, port_s = str(addr).rpartition(":")
            try:
                port = int(port_s)
            except ValueError:
                port = 0
            if port > CANONICAL_MOCK_PORT:
                addrs.append(f"127.0.0.1:{mock_port + (port - CANONICAL_MOCK_PORT)}")
            else:
                addrs.append(str(addr))
        nd["container_addr"] = addrs
        out.append(nd)
    if isinstance(raw, dict):
        payload = dict(raw)
        payload["challenges"] = out
        return payload
    return out


# ---------------------------------------------------------------- 断言主体


def _short(res: dict, keys=("correct", "duplicate", "awarded", "cumulative_score")) -> str:
    return "{" + ", ".join(f"{k}={res.get(k)!r}" for k in keys if k in (res or {})) + "}"


async def run_checks(*, client_cls, error_cls, is_capacity, is_closed,
                     base: str, token: str, state_url: str, expected_count: int,
                     easy_flag: str, check) -> None:
    client = client_cls(base, token)

    # 1) 列表
    try:
        chs = await client.list_challenges()
    except Exception as e:  # noqa: BLE001
        check("list_challenges() 正常返回", False, f"{type(e).__name__}: {e}")
        return
    check(
        "list_challenges() 返回 list 且题数与答案表动态一致",
        isinstance(chs, list) and len(chs) == expected_count,
        f"type={type(chs).__name__} len={len(chs) if isinstance(chs, list) else 'n/a'} expected={expected_count}",
    )
    required = [
        "unique_code", "description", "difficulty", "level", "total_score",
        "flag_count", "correct_flag_count", "is_completed", "container_status",
        "container_addr",
    ]
    missing = sorted({k for c in chs for k in required if k not in c}) if isinstance(chs, list) else required
    check("题目字段齐全（10 个协议字段）", not missing,
          "缺少 " + ",".join(missing) if missing else "全部存在")

    # 2) start + TCP
    started = await client.start("mk-easy")
    addrs = started.get("container_addr") or []
    reachable = bool(addrs) and tcp_ok(str(addrs[0]))
    check("start() 返回 container_addr 且 TCP 可连", bool(addrs) and reachable,
          f"container_addr={addrs} tcp={reachable}")
    again = await client.start("mk-easy")
    check("重复 start 幂等（返回同样 addr）",
          (again.get("container_addr") or []) == addrs,
          f"{again.get('container_addr')}")

    # 3) 错误 flag
    wrong = await client.submit("mk-easy", "flag{selfcheck-wrong-0000}")
    check("提交错误 flag -> correct=False", wrong.get("correct") is False, _short(wrong))

    # 4) 正确 flag
    correct = await client.submit("mk-easy", easy_flag)
    check("提交正确 flag -> correct=True", correct.get("correct") is True, _short(correct))
    awarded = int(correct.get("awarded") or 0)
    cum_before = int(wrong.get("cumulative_score") or 0)
    cum_after = int(correct.get("cumulative_score") or 0)
    check("awarded>0 且 cumulative_score 递增", awarded > 0 and cum_after > cum_before,
          f"awarded={awarded} cumulative {cum_before} -> {cum_after}")

    # 5) 重复提交同一错值
    dup = await client.submit("mk-easy", "flag{selfcheck-wrong-0000}")
    check("重复提交同一错值 -> duplicate=True 且 correct=False",
          dup.get("duplicate") is True and dup.get("correct") is False, _short(dup))

    # 6) close
    closed = await client.close("mk-easy")
    check("close() -> code=ok", isinstance(closed, dict) and closed.get("code") == "ok",
          f"res={closed}")
    status, state = http_json(state_url, token)
    mk = ((state.get("challenges") or {}).get("mk-easy") or {}) if status == 200 else {}
    check("close 后 /_state 里 mk-easy container_status=stopped",
          mk.get("container_status") == "stopped", f"status={mk.get('container_status')}")

    # 7) 并发额度：占满 3 槽后第 4 题必须报 capacity 错
    for code in ("mk-easy", "mk-easy2", "mk-decoy"):
        await client.start(code)
    capacity_ok = False
    detail = ""
    try:
        await client.start("mk-stall")
        detail = "第 4 题意外启动成功（额度限制失效）"
    except error_cls as e:  # type: ignore[misc]
        capacity_ok = bool(is_capacity(e))
        detail = f"code={e.code} status={e.status} is_capacity_error={capacity_ok}"
    except Exception as e:  # noqa: BLE001
        detail = f"{type(e).__name__}: {e}"
    check("超额 start 第 4 题 -> BenchmarkError 且 is_capacity_error=True",
          capacity_ok, detail)

    # 8) finished 故障 -> is_environment_closed_error
    status, body = http_json(f"{base}/_fault", token, "POST", {"mode": "finished", "count": 1})
    check("注入 finished 故障成功", status == 200 and body.get("ok") is True,
          f"HTTP {status} {body}")
    closed_ok = False
    detail = ""
    try:
        await client.list_challenges()
        detail = "list_challenges() 未抛错"
    except error_cls as e:  # type: ignore[misc]
        closed_ok = bool(is_closed(e))
        detail = f"code={e.code} status={e.status} is_environment_closed_error={closed_ok}"
    except Exception as e:  # noqa: BLE001
        detail = f"{type(e).__name__}: {e}"
    check("finished 后 list_challenges() 抛错且 is_environment_closed_error=True",
          closed_ok, detail)
    status, body = http_json(f"{base}/_fault", token, "POST", {"mode": "clear"})
    check("清除故障成功", status == 200, f"HTTP {status} {body}")
    detail = ""
    try:
        chs2 = await client.list_challenges()
        recovered = isinstance(chs2, list) and len(chs2) == expected_count
        detail = f"len={len(chs2) if isinstance(chs2, list) else 'n/a'} expected={expected_count}"
    except Exception as e:  # noqa: BLE001
        recovered = False
        detail = f"{type(e).__name__}: {e}"
    check("clear 后 list_challenges() 恢复正常", recovered, detail)

    # 附：鉴权
    status, body = http_json(f"{base}/openapi/v1/challenges")
    check("无 BENCHMARK_TOKEN -> HTTP 401 unauthorized",
          status == 401 and body.get("code") == "unauthorized",
          f"HTTP {status} {body}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="用仓库真实客户端自检 mock 平台")
    ap.add_argument("--repo", default=DEFAULT_REPO, help="仓库根目录（含 backend/ctfagent）")
    ap.add_argument("--mock-port", type=int, default=18090)
    ap.add_argument("--token", default="selfcheck-token")
    ap.add_argument("--challenges", default=CHALLENGES)
    args = ap.parse_args(argv)

    if not os.path.isfile(os.path.join(args.repo, "backend", "ctfagent", "benchmark.py")):
        print(f"FAIL 仓库路径不对（找不到 backend/ctfagent/benchmark.py）: {args.repo}")
        return 2

    print(f"[selfcheck] repo={args.repo}")
    print(f"[selfcheck] mock_port={args.mock_port} token={args.token}")
    sys.path.insert(0, args.repo)
    try:
        from backend.ctfagent.benchmark import (  # noqa: PLC0415
            BenchmarkClient,
            BenchmarkError,
            is_capacity_error,
            is_environment_closed_error,
        )
    except Exception as e:  # noqa: BLE001
        print(f"FAIL 导入仓库客户端失败: {type(e).__name__}: {e}")
        return 2
    print("[selfcheck] 已导入 backend.ctfagent.benchmark.BenchmarkClient")

    with open(args.challenges, "r", encoding="utf-8") as f:
        raw = json.load(f)
    payload = rewrite_challenges(raw, args.mock_port)
    defs = payload.get("challenges") if isinstance(payload, dict) else payload
    if not isinstance(defs, list) or not defs:
        print("FAIL 题单 challenges 必须是非空数组")
        return 2
    expected_count = len(defs)

    def answer_for(code: str, index: int = 0) -> str:
        definition = next((d for d in defs if d.get("unique_code") == code), {})
        flags = definition.get("flags") or []
        if len(flags) <= index or not str(flags[index]).strip():
            raise ValueError(f"{code} 缺少答案表 flags[{index}]")
        return str(flags[index])

    try:
        easy_flag = answer_for("mk-easy")
    except ValueError as e:
        print(f"FAIL {e}")
        return 2

    # 根据题单实际场景建启动表；共享地址（mk-stall/mk-stall2）只起一次。
    target_specs: list[dict] = []
    seen_targets: set[tuple[str, int]] = set()
    for d in defs:
        if d.get("has_scene") is False:
            continue
        code = str(d.get("unique_code") or "")
        addrs = d.get("container_addr") or []
        if not addrs:
            print(f"FAIL 题单里 {code} 没有 container_addr")
            return 2
        target = TARGET_SCRIPTS.get(code)
        if target is None:
            print(f"FAIL 没有场景 {code} 对应的靶机启动器")
            return 2
        name, script = target
        port = int(str(addrs[0]).rsplit(":", 1)[1])
        key = (script, port)
        if key in seen_targets:
            continue
        seen_targets.add(key)
        target_specs.append({"name": name, "script": script, "port": port, "code": code})
    target_ports = [int(spec["port"]) for spec in target_specs]

    all_ports = [args.mock_port] + target_ports
    if not free_ports(all_ports):
        for p in all_ports:
            print(f"FAIL 端口 {p} 仍被占用（无法清掉旧进程）")
        return 2

    tmpdir = tempfile.mkdtemp(prefix="mockbench-selfcheck-")
    services: list[dict] = []
    results: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        results.append((name, bool(ok), detail))
        flag = "PASS" if ok else "FAIL"
        print(f"[{flag}] {name}" + (f"  | {detail}" if detail else ""), flush=True)

    try:
        rewritten = os.path.join(tmpdir, "challenges.json")
        with open(rewritten, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        mock_state = os.path.join(tmpdir, "state.json")

        # 先按动态题单起靶机，再起 mock；研究题答案只经子进程环境注入。
        for spec in target_specs:
            env = None
            if spec["code"] == "mk-research":
                env = dict(os.environ)
                env["MOCK_RESEARCH_FLAG"] = answer_for("mk-research")
            elif spec["code"] == "mk-chain":
                env = dict(os.environ)
                for index, name in enumerate(("MOCK_CHAIN_FLAG1", "MOCK_CHAIN_FLAG2", "MOCK_CHAIN_FLAG3")):
                    env[name] = answer_for("mk-chain", index)
            services.append(spawn(
                f"target-{spec['name']}",
                [sys.executable, spec["script"], "--port", str(spec["port"])],
                tmpdir,
                env=env,
            ))
        for spec in target_specs:
            if not wait_port(int(spec["port"])):
                check(f"靶机 {spec['name']} 在端口 {spec['port']} 启动", False, "端口未监听")
                raise RuntimeError(f"靶机 {spec['name']} 未启动")
        check(f"{len(target_specs)} 个本地靶机已启动", True, f"ports={target_ports}")

        services.append(spawn(
            "mockbench",
            [
                sys.executable, MOCK_SCRIPT,
                "--port", str(args.mock_port),
                "--token", args.token,
                "--challenges", rewritten,
                "--state", mock_state,
                "--max-active", "3",
                "--container-host", "",
            ],
            tmpdir,
        ))
        if not wait_port(args.mock_port):
            check("mockbench 在指定端口启动", False, "端口未监听")
            raise RuntimeError("mockbench 未启动")
        check("mockbench 已启动", True, f"http://127.0.0.1:{args.mock_port}")

        base = f"http://127.0.0.1:{args.mock_port}"
        asyncio.run(run_checks(
            client_cls=BenchmarkClient,
            error_cls=BenchmarkError,
            is_capacity=is_capacity_error,
            is_closed=is_environment_closed_error,
            base=base,
            token=args.token,
            state_url=base + "/_state",
            expected_count=expected_count,
            easy_flag=easy_flag,
            check=check,
        ))
    except Exception as e:  # noqa: BLE001
        print(f"[FAIL] 自检过程异常: {type(e).__name__}: {e}")
        results.append(("自检过程无异常", False, str(e)))
    finally:
        had_fail = any(not ok for _n, ok, _d in results)
        if had_fail:
            dump_logs(services)
        stop_services(services)
        shutil.rmtree(tmpdir, ignore_errors=True)

    passed = sum(1 for _n, ok, _d in results if ok)
    failed = [(n, d) for n, ok, d in results if not ok]
    print("\n" + "=" * 64)
    print(f"selfcheck 汇总: {passed}/{len(results)} PASS, {len(failed)} FAIL")
    for name, detail in failed:
        print(f"  FAIL: {name}  | {detail}")
    if failed or not results:
        return 1
    print("ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
