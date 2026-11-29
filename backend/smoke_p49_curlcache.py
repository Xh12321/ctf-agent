"""P49 冒烟：验证裸 curl GET 真的命中同一份 90s 响应缓存（端到端，跑完自清理）。

本机 IP / 回环会被 guard 的 self_protection 与「self endpoint 过滤」挡掉，
所以这里 (1) 用 AllowGuard 只验缓存链路，(2) 关掉 _is_self_endpoint 过滤，
(3) 工作区放在 data/workspaces 下，让 curl shim 的 trace 文件真的落盘。
"""
import asyncio
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

HITS = {"n": 0}


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        HITS["n"] += 1
        body = ("SMOKE-%d" % HITS["n"]).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def main():
    root = "/home/kali/Desktop/ctfer/bak/ctf-agent/backend"
    sys.path.insert(0, root)
    os.chdir(root)

    srv = HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    from ctfagent.agents import tools as tools_mod
    from ctfagent.agents.context import AgentContext
    from ctfagent.exec.guard import GuardDecision
    from ctfagent.scope import Scope
    from ctfagent.db import db

    tools_mod._is_self_endpoint = lambda url: False   # 冒烟专用：回环也算目标

    class AllowGuard:
        objective = "flag"

        def __init__(self):
            self.workspace_dir = ws
            self.primary_port = port
            self.domain = None

        def check_command(self, command):
            return GuardDecision(True, "", "ok")

    url = f"http://127.0.0.1:{port}/cache-me"
    ws = os.path.join(root, "data", "workspaces", "p_smoke_p49")
    os.makedirs(ws + "/loot", exist_ok=True)
    scope = Scope(targets=["127.0.0.1"], ports=[port])
    ctx = AgentContext(
        project_id="p_smoke_p49", workspace_dir=ws, loot_dir=ws + "/loot",
        scope=scope, guard=AllowGuard(), objective="flag",
    )
    ctx.project = {
        "id": "p_smoke_p49", "target": "127.0.0.1", "ports": [port],
        "config": {"objective": "flag", "flag_count": 1},
        "scope": {"targets": ["127.0.0.1"], "ports": [port]},
    }

    def text(r):
        return "".join(c.get("text", "") for c in r.get("content", []))

    async def run():
        await db.connect()
        run_cmd = {t._ctfagent_name: t for t in tools_mod.build_ctfagent_tools(ctx)}["run_cmd"]
        # 第一遍可能被 G0 开题闸门拦一次：拦了再调
        for _ in range(3):
            r = await run_cmd({"command": f"curl -s {url}", "rationale": "smoke-1"})
            if "SMOKE-1" in text(r):
                break
        print("① 首次执行：服务端访问", HITS["n"], "| 片段:", text(r)[:60].replace("\n", " "))
        # 换一个等价但字面不同的命令，绕过 60s 命令去重，直测 HTTP 缓存
        r2 = await run_cmd({"command": f"curl -sS {url}", "rationale": "smoke-2"})
        print("② 等价命令：服务端访问", HITS["n"], "| 命中 HTTP 缓存:", "HTTP 缓存" in text(r2))
        # 带 cd 前缀（归一化后再命中同一键）
        r3 = await run_cmd({"command": f"cd {ws} && curl -k -s {url}", "rationale": "smoke-3"})
        print("③ 带 cd 前缀：服务端访问", HITS["n"], "| 命中 HTTP 缓存:", "HTTP 缓存" in text(r3),
              "| 剥离后命令是否被执行:", "SMOKE" in text(r3) or "HTTP 缓存" in text(r3))
        from ctfagent.http_cache import cache_key
        key = cache_key("GET", url, {}, "")
        print("④ 缓存条数:", len(ctx._http_cache), "| 键存在:", ctx._http_cache.get(key) is not None)
        ok = HITS["n"] == 1 and "HTTP 缓存" in text(r2) and "HTTP 缓存" in text(r3)
        print("结论:", "PASS" if ok else "FAIL")

    try:
        asyncio.run(run())
    finally:
        try:
            async def cleanup():
                await db.execute("DELETE FROM events WHERE project_id=?", ("p_smoke_p49",))
                await db.execute("DELETE FROM http_exchanges WHERE project_id=?", ("p_smoke_p49",))
                await db.close()
            asyncio.run(cleanup())
        except Exception as e:
            print("清理失败:", e)
        srv.shutdown()
        import shutil
        shutil.rmtree(ws, ignore_errors=True)


if __name__ == "__main__":
    main()
