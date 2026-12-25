#!/usr/bin/env python3
"""Mock LLM：一个脚本化的 OpenAI 兼容模型，用来在本地把 agent 跑完整一轮。

## 为什么要它

真模型要钱、要网、还会随机；而"autopilot → 起题 → 解题 → 交旗 → 收口"这条链路的
正确性**与模型聪不聪明无关**。所以这里放一个只会照着剧本走的模型：

| 第几轮 | 回什么 |
|---|---|
| 还没工具结果 | 调 `entry_probe` 探入口（主页/robots/sitemap/链接表单，1 次调用） |
| 有一次工具结果 | 调 `http_request` 打本地靶场的登录口（SQL 注入那一发） |
| 有一次工具结果 | 从结果里抠出 flag，调 `report_flag` 交上去 |
| 之后 | 一句收尾，不再调工具 |

它照的是 OpenAI `/chat/completions` 的形状（含 SSE 流式），所以 Pi CLI 那边一行代码都不用改。

## 用法

```bash
python3 tools/local_range/mock_llm.py --port 8899 --flag 'flag{demo}' --target http://127.0.0.1:18081
```

剧本可以通过 `--script` 换成 JSON，默认剧本见 `DEFAULT_SCRIPT`。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_SCRIPT = [
    # (说明, 工具名, 参数模板) —— {target} / {flag} 会被替换
    # 开局第一发走 entry_probe：一次拿齐主页头/标题/指纹 + robots + sitemap + 链接表单。
    # 剧本里放它，是为了让 e2e 真的**走一遍新工具**（注册→派发→解析→进证据），
    # 而不只是单测里调函数。
    {"note": "开局探针：一次收齐入口静态线索", "tool": "entry_probe",
     "args": {"url": "{target}"}},
    {"note": "打登录口（把注入塞进 query，免得被工具重新编码）", "tool": "http_request",
     "args": {"url": "{target}/login?username=admin'--+-&password=x", "method": "GET"}},
    {"note": "把工具输出里读到的旗交上去", "tool": "report_flag",
     "args": {"flag": "{flag}", "evidence": "登录口 SQL 注入后响应体里的 flag"}},
]

FLAG_RE = re.compile(r"flag\{[^}]{1,200}\}")


def _render(value, ctx: dict):
    if isinstance(value, str):
        out = value
        for k, v in ctx.items():
            out = out.replace("{" + k + "}", str(v))
        return out
    if isinstance(value, dict):
        return {k: _render(v, ctx) for k, v in value.items()}
    if isinstance(value, list):
        return [_render(v, ctx) for v in value]
    return value


def _usage(body: dict, plan: dict) -> dict:
    """给真客户端一个像样的 usage —— 没有它，账本上的 token 恒为 0。

    Pi 只从 `message_end` 的 assistant 消息里读 usage；模型不回 usage，整轮就记成 0 次调用。
    这里按 4 字符≈1 token 估：够图表动起来，也够验证"usage 链路通不通"。
    """
    prompt = len(json.dumps(body.get("messages") or [], ensure_ascii=False))
    if "tool" in plan:
        done = json.dumps(plan.get("args") or {}, ensure_ascii=False)
    else:
        done = str(plan.get("text") or "")
    inp, out = max(1, prompt // 4), max(1, len(done) // 4)
    return {"prompt_tokens": inp, "completion_tokens": out, "total_tokens": inp + out}


# 这些字样说明工具**没真的干活**：被编排阶段挡回、被闸门拒收、或没进 scope。
REFUSAL_MARKS = ("⛔", "【系统】", "wrap_up", "只读收尾", "拒绝", "不允许",
                 "不在 scope", "越界", "预算", "is_error")


def _refused(text: str) -> bool:
    return any(m in str(text or "") for m in REFUSAL_MARKS)


def _tool_texts(messages: list) -> list[str]:
    """按顺序取出每条工具结果的正文。"""
    out = []
    for m in messages or []:
        if not isinstance(m, dict) or m.get("role") not in ("tool", "function"):
            continue
        content = m.get("content")
        if isinstance(content, list):              # 有的客户端把工具结果包成 parts
            content = " ".join(str(p.get("text") or "") for p in content if isinstance(p, dict))
        out.append(str(content or ""))
    return out


def decide(messages: list, *, flag: str, target: str, script: list,
           max_retry: int = 5) -> dict:
    """按"已经成功了几步"选下一步。返回 {tool, args} 或 {text}。

    只数**成功**的工具结果：被编排器挡回来的（wrap_up 只读收尾、`【系统】` 提示、
    scope 拒绝、report_flag 闸门）不算走完一步，同一发重试，最多 `max_retry` 次。
    没有这一层时，第一发撞上"本题已进入收尾阶段"就会一路空转到超时，
    看起来像链路坏了，其实只是模型没换招。
    """
    results = _tool_texts(messages)
    ok = [t for t in results if not _refused(t)]
    if len(results) - len(ok) > max_retry:
        return {"text": "工具一直被挡，先收手。"}
    seen = FLAG_RE.search("\n".join(ok))
    ctx = {"flag": seen.group(0) if seen else flag, "target": target, "real_flag": flag}
    if len(ok) < len(script):
        step = script[len(ok)]
        return {"tool": step["tool"], "args": _render(step.get("args") or {}, ctx)}
    return {"text": "已拿到 flag 并提交，收工。"}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    script: list = DEFAULT_SCRIPT
    flag: str = "flag{mock}"
    target: str = ""

    def log_message(self, *a):
        pass

    # ---------------------------------------------------------------- 响应拼装
    def _plan(self, body: dict) -> dict:
        messages = body.get("messages") or []
        return decide(messages, flag=type(self).flag, target=type(self).target,
                      script=type(self).script)

    def _send_json(self, payload: dict) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _sse(self, chunks: list[dict]) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        for chunk in chunks:
            self.wfile.write(f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n".encode())
            self.wfile.flush()
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()

    def do_POST(self):  # noqa: N802
        if not self.path.rstrip("/").endswith("/chat/completions"):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            body = {}
        dump = str(getattr(type(self), "dump", "") or os.environ.get("CTF_AGENT_MOCK_DUMP", "")).strip()
        if dump:
            try:
                with open(dump, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(body, ensure_ascii=False)[:200000] + "\n")
            except Exception:
                pass
        plan = self._plan(body)
        model = str(body.get("model") or "mock-1")
        usage = _usage(body, plan)
        chat_id = f"chatcmpl-{int(time.time() * 1000)}"
        base = {"id": chat_id, "created": int(time.time()), "model": model}

        if body.get("stream"):
            chunks: list[dict] = []
            if "tool" in plan:
                chunks.append({**base, "object": "chat.completion.chunk", "choices": [{
                    "index": 0, "delta": {"role": "assistant", "tool_calls": [{
                        "index": 0, "id": f"call_{int(time.time() * 1000)}", "type": "function",
                        "function": {"name": plan["tool"],
                                     "arguments": json.dumps(plan["args"], ensure_ascii=False)},
                    }]}, "finish_reason": None}]})
                finish = "tool_calls"
            else:
                chunks.append({**base, "object": "chat.completion.chunk", "choices": [{
                    "index": 0, "delta": {"role": "assistant", "content": plan["text"]},
                    "finish_reason": None}]})
                finish = "stop"
            chunks.append({**base, "object": "chat.completion.chunk", "choices": [{
                "index": 0, "delta": {}, "finish_reason": finish}], "usage": usage})
            return self._sse(chunks)

        if "tool" in plan:
            message = {"role": "assistant", "content": None, "tool_calls": [{
                "id": f"call_{int(time.time() * 1000)}", "type": "function",
                "function": {"name": plan["tool"],
                             "arguments": json.dumps(plan["args"], ensure_ascii=False)},
            }]}
            finish = "tool_calls"
        else:
            message = {"role": "assistant", "content": plan["text"]}
            finish = "stop"
        self._send_json({**base, "object": "chat.completion", "choices": [{
            "index": 0, "message": message, "finish_reason": finish}], "usage": usage})

    def do_GET(self):  # noqa: N802
        # /v1/models —— 有的客户端启动时会探一下
        if self.path.rstrip("/").endswith("/models"):
            return self._send_json({"object": "list", "data": [
                {"id": "mock-1", "object": "model", "owned_by": "local"}]})
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()


def serve(port: int = 0, *, flag: str, target: str, script: list | None = None,
          dump: str = ""):
    handler = type("H", (_Handler,), {
        "flag": flag, "target": target, "script": script or DEFAULT_SCRIPT, "dump": dump,
    })
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    srv.daemon_threads = True
    return srv


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="脚本化的 OpenAI 兼容 mock 模型（本地 e2e 用）")
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--flag", required=True, help="要交上去的 flag（靶场里那个）")
    ap.add_argument("--target", default="http://127.0.0.1:18081", help="靶场入口")
    ap.add_argument("--script", default="", help="剧本 JSON 文件（覆盖默认两轮）")
    args = ap.parse_args(argv)
    script = DEFAULT_SCRIPT
    if args.script:
        script = json.loads(open(args.script, encoding="utf-8").read())
    srv = serve(args.port, flag=args.flag, target=args.target, script=script)
    print(f"mock LLM: http://127.0.0.1:{srv.server_address[1]}/v1  (model=mock-1)")
    try:
        srv.serve_forever(0.1)
    except KeyboardInterrupt:
        print("\n停止")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
