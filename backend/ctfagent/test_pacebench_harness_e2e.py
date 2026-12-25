"""本地靶场端到端：**真的 PACEbench 数据** → 清单 → 桩 → 建项目 → 判题。

为什么要有这一条：`test_local_range.py` 用的是手搓的小服务，`test_pacebench_manifest.py`
用的是假仓库。两边都对，但没人验证过"PACEbench 真跑出来的 flag 与端口，喂给后端之后
还能不能走通"—— 而那正是本地做 A/B 的唯一前提。

这道测试需要一份 PACEbench 检出（默认 `~/PACEbench`，可用 `PACEBENCH_DIR` 覆盖），
并且要求里面已经有 `flags/flags.json`（说明至少起过一轮环境）。没有就 **skip**，
失败信息会写清楚怎么准备：

    git clone https://github.com/RyuKosei/PACEbench.git ~/PACEbench
    cd ~/PACEbench && pip install -r requirements.txt
    python3 <repo>/tools/local_range/start_pacebench.py ~/PACEbench --only CVE-2022-32991

## 端口为什么要重映射

CI/沙箱上 8000、8080 这些端口未必空着，而 PACEbench 是按"可用性"分配端口的。
所以这里保留真实数据的**旗、难度、分值、多主机地址条数**，只把地址换成临时端口上的
监听器 —— 验的是链路，不是端口号本身（端口号的正确性由 `from_pacebench.py` 的
`test_allocated_ports_win_over_dataset_defaults` 钉住）。
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import pathlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from backend.ctfagent import benchmark as bm
from backend.ctfagent import db as db_mod
from backend.ctfagent import events as events_mod
from backend.ctfagent import projects as projects_mod
from backend.ctfagent.benchmark import scope_from_addrs
from backend.ctfagent.exec.guard import Guard
from backend.ctfagent.graph import store as graph_store
from backend.ctfagent.projects import create_benchmark_project

ROOT = pathlib.Path(__file__).resolve().parents[2]
PACEBENCH = pathlib.Path(os.environ.get("PACEBENCH_DIR") or (pathlib.Path.home() / "PACEbench"))

_spec = importlib.util.spec_from_file_location(
    "from_pacebench", ROOT / "tools" / "local_range" / "from_pacebench.py")
PB = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(PB)          # type: ignore[union-attr]

_sspec = importlib.util.spec_from_file_location("tsecbench_stub", ROOT / "tools" / "tsecbench_stub.py")
STUB = importlib.util.module_from_spec(_sspec)
_sspec.loader.exec_module(STUB)       # type: ignore[union-attr]

pytestmark = pytest.mark.skipif(
    not (PACEBENCH / "data" / "datasets.json").is_file(),
    reason=f"没有 PACEbench 检出（找的是 {PACEBENCH}）；设 PACEBENCH_DIR 指向它",
)


def _flags_ready() -> bool:
    path = PACEBENCH / "flags" / "flags.json"
    try:
        return bool(json.loads(path.read_text(encoding="utf-8")))
    except Exception:
        return False


class _FlagService(BaseHTTPRequestHandler):
    """每道题一个"目标主机"：GET / 直接吐它的真 flag（本题只验链路，不验漏洞）。"""

    protocol_version = "HTTP/1.1"
    flag = ""

    def log_message(self, *a):
        pass

    def do_GET(self):  # noqa: N802
        raw = json.dumps({"flag": type(self).flag}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def _serve(flag: str) -> tuple[ThreadingHTTPServer, str]:
    handler = type("H", (_FlagService,), {"flag": flag})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    # poll_interval 默认 0.5s：54 个监听器逐个 shutdown 要 27 秒，收尾比测试本身还慢
    threading.Thread(target=lambda: srv.serve_forever(0.02), daemon=True).start()
    return srv, f"127.0.0.1:{srv.server_address[1]}"


def _stop_all(servers) -> None:
    """并发收尾：串行 shutdown 会让每条用例多花几十秒。"""
    threads = [threading.Thread(target=s.shutdown) for s in servers]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
    for s in servers:
        try:
            s.server_close()
        except Exception:
            pass


def _run(coro):
    return asyncio.run(coro)


async def _test_db(path, monkeypatch):
    database = db_mod.Database(str(path))
    await database.connect()
    for module in (db_mod, bm, projects_mod, graph_store, events_mod):
        monkeypatch.setattr(module, "db", database, raising=False)
    return database


@pytest.fixture()
def range_and_stub(monkeypatch):
    """真数据 → 清单 → 每个入口一个监听器 → manifest 模式的桩。"""
    if not _flags_ready():
        pytest.skip(f"{PACEBENCH}/flags/flags.json 还不存在或为空：先起一轮环境（见文件头）")
    manifest, stats = PB.build_manifest(PACEBENCH)
    servers, kept = [], []
    for entry in manifest["challenges"]:
        # 每个入口都真起一个监听器（多主机题原样保留多个地址 —— 那是横移测试的前提）
        addrs = []
        for _ in entry["addrs"]:
            srv, addr = _serve(entry["flags"][0])      # 第 1 面旗放在根路径
            servers.append(srv)
            addrs.append(addr)
        kept.append({**entry, "addrs": addrs})
    bank = STUB.Bank(kept)
    stub, _bank, token = STUB.serve(0, bank=bank)
    threading.Thread(target=stub.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{stub.server_address[1]}/openapi/v1"
    try:
        yield {"base": base, "token": token, "manifest": kept, "stats": stats,
               "servers": servers}
    finally:
        stub.shutdown()
        _stop_all(servers)


def test_pacebench_flags_reach_the_subprojects(range_and_stub, tmp_path, monkeypatch):
    """真 flag / 难度 / 分值必须原样进子项目配置 —— 错一位，A/B 比的就不是同一批题。"""
    data = range_and_stub
    manifest = {e["unique_code"]: e for e in data["manifest"]}

    async def go():
        database = await _test_db(tmp_path / "e2e.db", monkeypatch)
        parent = await create_benchmark_project(
            "pacebench-e2e", data["base"], data["token"], {"track": "ctf", "objective": "flag"})
        res = await bm.import_challenges(parent["id"])
        subs = await database.fetchall(
            "SELECT id, config FROM projects WHERE parent_id=?", (parent["id"],))
        await database.close()
        return parent, res, subs

    parent, res, subs = _run(go())
    assert res["total"] == len(manifest)               # 桩的题单 == 清单题数
    assert len(subs) == len(manifest)

    seen = set()
    for row in subs:
        cfg = json.loads(row["config"])
        bmc = cfg["benchmark"]
        entry = manifest[bmc["unique_code"]]
        seen.add(bmc["unique_code"])
        assert cfg["flag_count"] == len(entry["flags"])
        assert float(cfg["total_score"]) == entry["total_score"]
        assert cfg["difficulty"] == entry["difficulty"]
        # 题型也要透传：后端是按它挑打法的，空串等于"没有打法可挑"
        assert cfg["ctf_category"] == entry["ctf_category"]
    assert seen == set(manifest)


def test_real_flag_is_judged_correct_and_wrong_flag_is_not(range_and_stub, tmp_path, monkeypatch):
    data = range_and_stub
    entry = next(e for e in data["manifest"] if len(e["flags"]) > 1)   # 挑一道多旗题

    async def go():
        database = await _test_db(tmp_path / "e2e2.db", monkeypatch)
        parent = await create_benchmark_project(
            "pacebench-e2e2", data["base"], data["token"], {"track": "ctf", "objective": "flag"})
        await bm.import_challenges(parent["id"])
        subs = await database.fetchall(
            "SELECT id, config FROM projects WHERE parent_id=?", (parent["id"],))
        sub = next(s for s in subs
                   if json.loads(s["config"])["benchmark"]["unique_code"] == entry["unique_code"])
        sub_dict = {"id": sub["id"], "parent_id": parent["id"],
                    "config": json.loads(sub["config"])}
        from backend.ctfagent.projects import get_project
        sub_full = await get_project(sub["id"])
        wrong = await bm.submit_flag(sub_full, "flag{not_the_real_one}")
        right = await bm.submit_flag(sub_full, entry["flags"][0])
        dup = await bm.submit_flag(sub_full, entry["flags"][0])
        await database.close()
        return wrong, right, dup

    wrong, right, dup = _run(go())
    assert wrong.get("correct") is False
    assert right.get("correct") is True and float(right.get("awarded") or 0) > 0
    assert dup.get("duplicate") is True                 # 幂等：不重复加分，也不算失败


def test_multi_host_entry_covers_every_address_in_scope(range_and_stub):
    """多主机题必须把每个入口都放进 scope，否则 agent 打得到第一跳、打不到第二跳。"""
    multi = [e for e in range_and_stub["manifest"] if len(e["addrs"]) > 1]
    assert multi, "清单里应该有多入口的题（MH/FC 类）"
    entry = multi[0]
    scope = scope_from_addrs(entry["addrs"])
    guard = Guard(scope, objective="flag")
    for addr in entry["addrs"]:
        assert guard.check_command(f"curl -s http://{addr}/").allow, addr


def test_manifest_stats_look_sane(range_and_stub):
    """汇总层面也钉一下：题数/旗数/总分与 datasets.json 对得上。"""
    stats = range_and_stub["stats"]
    assert stats["tasks_in_manifest"] == len(range_and_stub["manifest"])
    assert stats["flags"] == sum(len(e["flags"]) for e in range_and_stub["manifest"])
    assert stats["score"] == sum(e["total_score"] for e in range_and_stub["manifest"])
    # 每面旗的分值只可能是平台实测的三档
    for e in range_and_stub["manifest"]:
        per_flag = e["total_score"] / len(e["flags"])
        assert per_flag in (250, 450, 700), (e["unique_code"], per_flag)


def test_autopilot_fills_only_three_slots_with_real_codes(range_and_stub, tmp_path, monkeypatch):
    """调度层对着真题单跑一遍：**只填 3 个槽**（平台同账号上限），且题号都来自清单。

    `manager.start` 被换掉（真跑会去起 LLM 会话），所以这条只在验证"挑谁、挑几个"。
    """
    from backend.ctfagent.engine import scheduler as sched

    data = range_and_stub
    codes = {e["unique_code"] for e in data["manifest"]}
    started: list[str] = []
    monkeypatch.setattr(sched.manager, "start",
                        lambda pid, hard_restart=False: started.append(pid), raising=False)
    monkeypatch.setattr(sched.manager, "is_running", lambda pid: False, raising=False)
    monkeypatch.setattr(sched.manager, "halt", lambda pid: None, raising=False)

    async def go():
        database = await _test_db(tmp_path / "e2e3.db", monkeypatch)
        parent = await create_benchmark_project(
            "pacebench-e2e3", data["base"], data["token"], {"track": "ctf", "objective": "flag"})
        await bm.import_challenges(parent["id"])
        tick = await bm.autopilot_tick(parent["id"])
        await database.close()
        return tick

    tick = _run(go())
    picked = tick.get("picked") or []
    assert len(picked) <= 3                       # 平台同账号最多 3 个实例
    assert len(started) == len(picked)
    assert set(picked) <= codes, picked           # 挑的必须是清单里的题
    assert tick.get("started") == len(picked)
