#!/usr/bin/env python3
"""authloop —— 把「取图形码 → 识别 → 提交登录 → 错了重来」做成一条命令。

## 为什么要这个（CourseCrack 参照解 vs 我们的日志）

参照解的两面旗（数据库口令、档案迁移密钥）都来自 `login.email` 的**报错注入**，
而它的前提是 `cap_solve2.py` + `sqli38_y.py` 组成的**每发一枪解一个新码**的循环：
图形码一次性、错一次就换图。

我们这边的情况正好相反：
- 会解验证码（用过 PIL 手写 OCR），但把它当成"偶尔要过一下的闸"，每次都重写一遍；
- 于是"登录注入"这条线每轮都要重新起步，最后被自己的 `@Email 会拦` 假设 +
  「不要回头只打登录表单注入」一起劝退，43 分钟一面旗没多（见
  `COURSECRACK-COM2-001-LOG-ANALYSIS-2026-12-24.md` §2.3 / §8）。

这个工具不重新发明 OCR —— 它只负责**循环**：取图、调 `tools/captcha.py` 解、
把码塞进登录请求模板、按重试标记重新来，成功就落 token。

## 用法

```bash
# 参照解的形状：POST /api/captcha 回 {captchaId, image(dataURL)}，登录体是 JSON
python3 tools/webprobe/authloop.py run \
  --captcha-url http://T/api/captcha --captcha-method POST \
  --login-url http://T/api/auth/login \
  --data '{"email":"student@lab.local","password":"Student#2026","captchaId":"{captcha_id}","captchaCode":"{code}"}' \
  --token-out token.txt --attempts 8

# 需要自定义识别器（模板学习/另一种字体）时换掉 solver，占位符 {img} 是落盘的图片路径
python3 tools/webprobe/authloop.py run ... --solver 'python3 tools/captcha.py solve --file {img} --ascii'

python3 tools/webprobe/authloop.py --selftest     # 本地假目标，验循环/重试/token 落盘
```

退出码：0 拿到会话 / 1 试满次数仍未过 / 2 参数或连通失败。
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import shlex
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

UA = "Mozilla/5.0 (authloop)"
DEFAULT_SOLVER = "python3 {tools}/captcha.py solve --file {img}"
CODE_RE = re.compile(r"^[A-Za-z0-9]{3,8}$")


def tools_dir() -> str:
    return str(Path(__file__).resolve().parents[1])


def http(method: str, url: str, *, headers: dict | None = None, data: bytes | None = None,
         timeout: float = 10.0) -> tuple[int, bytes]:
    h = {"User-Agent": UA}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read() if hasattr(exc, "read") else b""
    except Exception as exc:  # noqa: BLE001
        return -1, f"__ERR__ {type(exc).__name__}: {exc}".encode()


def decode_image(payload: dict, field: str = "image") -> bytes:
    """从响应里取图片字节：`data:image/png;base64,...` 或纯 base64 都要能吃。"""
    raw = payload.get(field)
    if isinstance(raw, dict):
        raw = raw.get("base64") or raw.get("data") or raw.get("content")
    if not isinstance(raw, str) or not raw.strip():
        return b""
    text = raw.strip()
    if text.startswith("data:"):
        _, _, text = text.partition(",")
    try:
        return base64.b64decode(text, validate=False)
    except Exception:  # noqa: BLE001
        return b""


def pick_code(stdout: str) -> str:
    """从识别器输出里挑一行像验证码的（captcha.py 会先打 ASCII 再打结果）。"""
    for line in reversed([x.strip() for x in (stdout or "").splitlines() if x.strip()]):
        cand = line.split()[0].strip("[]()")
        if CODE_RE.match(cand):
            return cand
    return ""


def solve_image(img: Path, solver: str) -> tuple[str, str]:
    """返回 (code, note)。solver 失败时 code 为空，note 说明原因。"""
    cmd = solver.replace("{img}", str(img)).replace("{tools}", tools_dir())
    try:
        proc = subprocess.run(shlex.split(cmd), capture_output=True, text=True, timeout=60)
    except Exception as exc:  # noqa: BLE001
        return "", f"solver 起不来: {type(exc).__name__}"
    code = pick_code(proc.stdout)
    if not code:
        return "", f"solver 无可用输出 (rc={proc.returncode})"
    return code, ""


def render(template: str, *, code: str, captcha_id: str) -> str:
    return (template.replace("{code}", code).replace("{captcha_id}", captcha_id)
            .replace("{cap_id}", captcha_id))


def find_token(body: str, pattern: str) -> str:
    m = re.search(pattern, body)
    return m.group(1) if m else ""


def cmd_run(cfg) -> int:
    solver = cfg.solver or DEFAULT_SOLVER.replace("{tools}", tools_dir())
    headers = json.loads(cfg.headers) if cfg.headers else {}
    head_json = dict(headers)
    head_json.setdefault("Content-Type", "application/json")
    save_dir = Path(cfg.save_dir or tempfile.mkdtemp(prefix="authloop-"))
    save_dir.mkdir(parents=True, exist_ok=True)

    print(f"== 取码 {cfg.captcha_method} {cfg.captcha_url}")
    print(f"== 登录 {cfg.login_method} {cfg.login_url}")
    print(f"== 识别 {solver}")
    print(f"== 最多 {cfg.attempts} 次；重试标记「{cfg.retry_marker}」\n")

    rows: list[tuple[int, str, int, str]] = []
    for attempt in range(1, max(1, cfg.attempts) + 1):
        cap_data = (cfg.captcha_data or "{}").encode()
        st, body = http(cfg.captcha_method, cfg.captcha_url, headers=head_json,
                        data=cap_data, timeout=cfg.timeout)
        if st < 0:
            print(f"[-] 取码失败: {body.decode('utf-8', 'replace')[:120]}", file=sys.stderr)
            return 2
        try:
            payload = json.loads(body or b"{}")
        except json.JSONDecodeError:
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        img_bytes = decode_image(payload, cfg.image_field)
        captcha_id = str(payload.get(cfg.id_field) or "")
        if not img_bytes:
            # 有的题直接回图片，不是 JSON
            img_bytes = body
        img = save_dir / f"cap_{attempt}.png"
        img.write_bytes(img_bytes)
        code, note = solve_image(img, solver)
        if not code:
            rows.append((attempt, "", 0, note or "未识别"))
            print(f"  #{attempt} 识别失败（{note}）→ 换一张重来")
            continue
        login_body = render(cfg.data, code=code, captcha_id=captcha_id).encode()
        st2, body2 = http(cfg.login_method, cfg.login_url, headers=head_json,
                          data=login_body, timeout=cfg.timeout)
        text = body2.decode("utf-8", "replace")
        rows.append((attempt, code, st2, text[:120]))
        token = find_token(text, cfg.token_regex) if 200 <= st2 < 400 else ""
        retry = cfg.retry_marker and cfg.retry_marker in text
        print(f"  #{attempt} code={code:<8} HTTP {st2:<4} "
              f"{'RETRY' if retry else 'TOKEN' if token else 'OTHER'}  {text[:100]}")
        if token:
            if cfg.token_out:
                Path(cfg.token_out).write_text(token + "\n", encoding="utf-8")
                print(f"\n[+] 会话已落盘 {cfg.token_out}（{len(token)} 字符）")
            else:
                print(f"\n[+] 会话: {token}")
            print(f"[+] 用了 {attempt} 次；后续每一枪都重跑本命令取新码。")
            return 0
        if not retry and 200 <= st2 < 300:
            print("\n[?] 200 但没匹配到 token —— 用 --token-regex 指定字段名，或先看响应结构。")
            return 0
    print(f"\n[-] {len(rows)} 次仍未过。下一步：换 --solver（模板学习 tools/captcha.py --learn）、"
          "或确认验证码是不是一次性/是否绑 IP。")
    return 1


def selftest() -> int:
    """本地假目标：第一次必拒（模拟识别错），第二次才对 —— 验循环/重试/token 落盘。"""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    png = base64.b64encode(
        bytes.fromhex("89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
                      "0000000a49444154789c6300010000050001od".replace("od", "0d"))  # 1x1 PNG
    ).decode()
    state = {"cap": 0, "login": 0}

    class H(BaseHTTPRequestHandler):
        def _send(self, code: int, body: bytes):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b"{}"
            if self.path.startswith("/cap"):
                state["cap"] += 1
                self._send(200, json.dumps({
                    "captchaId": f"cid-{state['cap']}",
                    "image": f"data:image/png;base64,{png}",
                }).encode())
                return
            if self.path.startswith("/login"):
                state["login"] += 1
                try:
                    data = json.loads(raw or b"{}")
                except json.JSONDecodeError:
                    data = {}
                if data.get("captchaCode") != "AB12":
                    self._send(400, b'{"message":"\xe5\x9b\xbe\xe5\xbd\xa2\xe9\xaa\x8c\xe8\xaf\x81\xe7\xa0\x81\xe9\x94\x99\xe8\xaf\xaf"}')
                    return
                if state["login"] == 1:      # 第一次即使码对也拒，逼出重试路径
                    self._send(400, '{"message":"图形验证码错误"}'.encode())
                    return
                self._send(200, b'{"token":"tok-selftest","user":{"userType":"STUDENT"}}')
                return
            self._send(404, b"{}")

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    tmp = Path(tempfile.mkdtemp())
    # 识别器：只在图片真的落了盘且有内容时才给码（顺带验证 {img} 传参）
    solver = tmp / "solver.py"
    solver.write_text(
        "import sys, pathlib\n"
        "p = pathlib.Path(sys.argv[1])\n"
        "assert p.is_file() and p.stat().st_size > 0, 'image not saved'\n"
        "print('noise line')\n"
        "print('AB12')\n",
        encoding="utf-8",
    )
    token_out = tmp / "token.txt"
    cfg = argparse.Namespace(
        captcha_url=f"http://127.0.0.1:{port}/cap", captcha_method="POST",
        captcha_data="{}", image_field="image", id_field="captchaId",
        login_url=f"http://127.0.0.1:{port}/login", login_method="POST",
        data='{"email":"a@b.c","captchaId":"{captcha_id}","captchaCode":"{code}"}',
        headers="", solver=f"python3 {solver} {{img}}", retry_marker="验证码",
        attempts=5, token_regex=r'"token"\s*:\s*"([^"]+)"', token_out=str(token_out),
        save_dir=str(tmp / "caps"), timeout=5,
    )
    rc = cmd_run(cfg)
    srv.shutdown()
    got = token_out.read_text(encoding="utf-8").strip() if token_out.is_file() else ""
    checks = [
        ("拿到会话（退出码 0）", rc == 0, f"rc={rc}"),
        ("token 落盘且内容正确", got == "tok-selftest", got),
        ("真的重试过（取码 ≥2 次）", state["cap"] >= 2, f"cap={state['cap']}"),
        ("图片被落盘（{img} 传参生效）", any((tmp / "caps").glob("*.png")), "caps/ 为空"),
    ]
    ok = True
    for name, cond, extra in checks:
        ok = ok and bool(cond)
        print(f"  {'✅' if cond else '❌'} {name}{'' if cond else '  ' + str(extra)}")
    print(f"selftest {'OK' if ok else 'FAILED'}")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    if "--selftest" in sys.argv:
        return selftest()
    ap = argparse.ArgumentParser(description="图形码登录循环（取码→识别→提交→重试）")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("run", help="跑一遍取码登录循环")
    p.add_argument("--captcha-url", required=True)
    p.add_argument("--captcha-method", default="POST")
    p.add_argument("--captcha-data", default="{}", help="取码请求体（JSON 字符串）")
    p.add_argument("--image-field", default="image", help="响应里放图片的字段（支持 dataURL/base64）")
    p.add_argument("--id-field", default="captchaId", help="响应里放验证码 id 的字段")
    p.add_argument("--login-url", required=True)
    p.add_argument("--login-method", default="POST")
    p.add_argument("--data", required=True,
                   help="登录体模板，用 {code} 与 {captcha_id} 占位")
    p.add_argument("--headers", default="", help='额外请求头 JSON，如 {"Cookie":"a=b"}')
    p.add_argument("--solver", default="", help="识别器命令模板，占位 {img}")
    p.add_argument("--retry-marker", default="验证码", help="响应里出现它就算识别错，换一张重来")
    p.add_argument("--attempts", type=int, default=8)
    p.add_argument("--token-regex", default=r'"(?:token|access_token|jwt)"\s*:\s*"([^"]+)"')
    p.add_argument("--token-out", default="", help="把会话写到这个文件")
    p.add_argument("--save-dir", default="", help="验证码图片存哪（默认临时目录）")
    p.add_argument("--timeout", type=float, default=10.0)
    a = ap.parse_args(argv)
    if a.cmd == "run":
        return cmd_run(a)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
