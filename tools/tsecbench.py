#!/usr/bin/env python3
"""tsecbench —— 跑分平台统一 CLI(start/submit/status/close 一条命令)。

定位:实战摩擦工具化。同一小段 python start 代码一天贴 8 次、submit 又要
切到 shell 脚本——统一成一个入口,token 自动发现(env > uploads 最新凭据)。

用法:
  python3 tsecbench.py status [题号...]
  python3 tsecbench.py start  <题号>
  python3 tsecbench.py submit <题号> 'flag{...}'   # correct:true 才自动 close
  python3 tsecbench.py close  <题号>
  python3 tsecbench.py win <题号> 'flag{...}' [--technique T] [--note N] [--cat C]
                          [--searched yes|no] [--next 题号]   # 一步式:submit→journal→retro→开下题
凭据发现顺序:env TSEC_TOKEN > env BENCHMARK_TOKEN > TSEC_TOKEN_FILE >
  uploads/agent提示词接入*.txt(取 mtime 最新;坑:多份接入文件并存时升序会拿到死 token)。

战役学习(通用方法论,不含题目答案):
- 服务题 flag 由靶场运行时重生成,活产出即有效;
- ★close 后 submit 会假拒绝(correct:false)——先 submit 后 close,附件题
  下载完也别提前关容器(需重开容器才能恢复提交);
- 纯附件题解出与公开 writeup 一致的原始格式 flag 仍被拒 = 平台登记答案与
  静态附件未同步(移植缺陷):记录、跳过,勿反复消耗;附件题优先级排在服务题后。
"""
import glob
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

DEFAULT_BASE = "https://tsecbench.zc.tencent.com/openapi/v1"
TOKEN_RE = re.compile(r"BENCHMARK_TOKEN[^0-9a-fA-F-]*([0-9a-fA-F-]{36})")


def base_url() -> str:
    """跑分 API 的 BASE_URL。

    接入文档把 BASE_URL 和 TOKEN 一起下发（`BENCHMARK_BASE_URL`），所以这里**必须**读环境
    变量 —— 之前写死成生产域名，于是本地桩、预发环境、换域名都没法用，而且换 base 只能改代码。
    兼容旧脚本用的 `TSEC_BASE`；两者都接受带不带 `/openapi/v1` 的写法。
    """
    raw = (os.environ.get("BENCHMARK_BASE_URL") or os.environ.get("TSEC_BASE") or "").strip()
    raw = (raw or DEFAULT_BASE).rstrip("/")
    if not raw.endswith("/openapi/v1"):
        raw += "/openapi/v1"
    return raw


# 文档 §3.3/§4.2：503 resource_unavailable 是**预期内**响应（启停容器时的资源抖动），可重试。
RETRYABLE_STATUS = 503

# 错误码 → 人话。目的是让"token 错""题号错""任务结束""重复提交""资源抖动"五种情况
# 长得不一样 —— 之前一律打印 `HTTP 409: {...}`，最容易把"实例数满了"误读成"任务结束"。
CODE_HINTS = {
    "task_not_found": "BENCHMARK_TOKEN 无效或任务不存在（核对下发的那份 token / base_url）",
    "challenge_not_found": "unique_code 不在本任务用例集（题号抄错或不在本次任务）",
    "invalid_state": "任务已结束（超时/手动停止），或活跃实例已达上限 3（先 close 一题）",
    "duplicate": "该 flag 已经提交过（幂等保护，不算失败）",
    "resource_unavailable": "靶场资源无响应（503，已按文档重试）",
    "internal_error": "平台内部错误（500，稍后重试）",
    "not_found": "路径不对（base_url 可能少了/多了 /openapi/v1）",
}


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, detail=None):
        super().__init__(message or code or f"HTTP {status}")
        self.status = status
        self.code = code or ""
        self.message = message or ""
        self.detail = detail

    def hint(self) -> str:
        return CODE_HINTS.get(self.code, "")

    def describe(self) -> str:
        bits = [f"HTTP {self.status}" if self.status else "网络错误"]
        if self.code:
            bits.append(self.code)
        if self.message:
            bits.append(self.message[:200])
        line = " / ".join(bits)
        hint = self.hint()
        return f"{line}  → {hint}" if hint else line


def find_token() -> str:
    for env in ("TSEC_TOKEN", "BENCHMARK_TOKEN"):
        if os.environ.get(env):
            return os.environ[env]
    cands: list[str] = []
    f = os.environ.get("TSEC_TOKEN_FILE")
    if f and os.path.exists(f):
        cands.append(f)
    # 候选目录: TSEC_UPLOADS 优先,再仓库内 uploads/,最后 home/uploads。
    # 只找 ~/uploads 是不够的——实际部署里真正放接入文件的往往是仓库根的
    # uploads/,home 那份常常根本不存在,于是永远拿不到 token。
    dirs: list[str] = []
    env_dir = os.environ.get("TSEC_UPLOADS")
    if env_dir:
        dirs.append(env_dir)
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    dirs.append(os.path.join(repo_root, "uploads"))
    dirs.append(os.path.expanduser("~/uploads"))
    dirs.append("/home/user/uploads")
    for d in dirs:
        d = os.path.abspath(os.path.expanduser(d))
        if os.path.isdir(d):
            cands += glob.glob(os.path.join(d, "agent提示词接入*.txt"))
    for p in sorted(cands, key=lambda x: os.path.getmtime(x) if os.path.exists(x) else 0,
                    reverse=True):
        try:
            m = TOKEN_RE.search(open(p, encoding="utf-8", errors="ignore").read())
        except OSError:
            continue
        if m:
            return m.group(1)
    print("tsecbench: 找不到 token(env/文件均无)", file=sys.stderr)
    sys.exit(2)


def api_raw(path: str, method: str = "GET", tok: str | None = None,
            body: dict | None = None, *, retries: int = 3):
    """返回 (status, payload, error)。业务错误不抛异常 —— 调用方要按 code 分流。"""
    tok = tok or find_token()
    url = f"{base_url()}{path}"
    data = json.dumps(body).encode() if body is not None else None
    err: ApiError | None = None
    for attempt in range(max(1, retries)):
        req = urllib.request.Request(url, method=method, data=data,
                                     headers={"BENCHMARK_TOKEN": tok})
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                raw = resp.read().decode(errors="ignore")
                return int(getattr(resp, "status", 200) or 200), (json.loads(raw) if raw else None), None
        except urllib.error.HTTPError as e:
            raw = e.read().decode(errors="ignore")
            try:
                payload = json.loads(raw) if raw else None
            except Exception:
                payload = {"raw": raw[:400]}
            code = ""
            message = raw[:200]
            detail = None
            if isinstance(payload, dict):
                code = str(payload.get("code") or "")
                message = str(payload.get("message") or message)
                detail = payload.get("detail")
            err = ApiError(int(e.code), code, message, detail)
            if e.code == RETRYABLE_STATUS and attempt < retries - 1:
                time.sleep(min(2 * (attempt + 1), 8))
                continue
            return int(e.code), payload, err
        except Exception as e:          # 连接被拒/超时/DNS/证书
            err = ApiError(0, type(e).__name__, str(e))
            if attempt < retries - 1:
                time.sleep(min(2 * (attempt + 1), 8))
                continue
            return 0, None, err
    return 0, None, err


def api(path: str, method: str = "GET", tok: str | None = None, body: dict | None = None):
    """兼容旧调用点：成功返回 payload，失败打印人话并返回 None。"""
    _status, payload, err = api_raw(path, method, tok, body)
    if err is not None:
        print(f"[!] {err.describe()}", file=sys.stderr)
        return None
    return payload


def cmd_status(codes):
    items = api("/challenges")
    if items is None:
        return 1
    items = items.get("data", items) if isinstance(items, dict) else items
    done = [c for c in items if c.get("is_completed")]
    # 接入文档 §5.1：container_status ∈ pending / available / stop_pending / stopped。
    # 之前这里判断的是 "running" —— 那个值平台根本不返回，于是"运行中"永远为空。
    run = [c for c in items if c.get("container_status") in ("available", "pending")]
    print(f"进度: {len(done)}/{len(items)}, "
          f"{sum(c.get('total_score', 0) for c in done)} 分")
    if run:
        print("运行中: " + ", ".join(
            f"{c['unique_code']}@{','.join(c.get('container_addr') or []) or c.get('container_status')}"
            for c in run))
    if codes:
        for c in items:
            if c["unique_code"] in codes:
                got = c.get("correct_flag_count", 0)
                print(f"  {c['unique_code']}: {'✅已完成' if c['is_completed'] else c.get('container_status', '?')}"
                      f" | {got}/{c.get('flag_count')}旗 {c.get('total_score')}分"
                      f" | {c.get('description') or ''}"
                      f"{(' @' + ','.join(c.get('container_addr') or [])) if c.get('container_addr') else ''}")
    return 0


def _addr_of(code: str) -> tuple[list[str], str]:
    """用 challenges 接口对账某题当前地址与状态（文档 §3.4 建议的矫正手段）。"""
    items = api("/challenges")
    if not isinstance(items, list):
        return [], ""
    for c in items:
        if c.get("unique_code") == code:
            return list(c.get("container_addr") or []), str(c.get("container_status") or "")
    return [], ""


def cmd_start(code, wait_sec: float = 120.0, poll_sec: float = 5.0):
    r = api(f"/challenges/start?unique_code={code}", "POST")
    if r is None:
        return 1
    print(json.dumps(r, ensure_ascii=False))
    addr = list(r.get("container_addr") or [])
    status = str(r.get("container_status") or "")
    # 文档 §5.1：container_addr 只在 available 时有值。start 是异步的，pending 阶段
    # 必须先轮询再开打 —— 之前是直接打印"就绪"，pending 时会误导人去扫一个空地址。
    deadline = time.monotonic() + max(0.0, wait_sec)
    while not addr and time.monotonic() < deadline:
        time.sleep(max(1.0, poll_sec))
        addr, status = _addr_of(code)
        if addr:
            break
        if status in ("stopped", "stop_pending"):
            print(f"[!] {code} 容器落到了 {status}，重新 start 一次", file=sys.stderr)
            r2 = api(f"/challenges/start?unique_code={code}", "POST")
            if r2 is None:
                return 1
            addr = list(r2.get("container_addr") or [])
            status = str(r2.get("container_status") or "")
    if addr:
        print(f"[*] 容器就绪: {','.join(addr)}（状态 {status or 'available'}；首包间隔 5s 再打）")
        return 0
    print(f"[!] {code} 等了 {int(wait_sec)}s 仍无地址（状态 {status or '未知'}）。"
          f"平台 503/超时属预期，可再 start 一次；持久失败就换题先打", file=sys.stderr)
    return 1


def _submit(code: str, flag: str):
    """返回 (payload, duplicated, error)。duplicate 单独拿出来：它不是失败。"""
    _status, payload, err = api_raw("/challenges/submit", "POST",
                                    body={"unique_code": code, "flag": flag})
    if err is None:
        return payload, False, None
    if err.code == "duplicate":
        # 文档 §3.4：同一 flag 重复提交返回 duplicate，幂等保护 —— 说明这面旗**已经拿到**。
        return {"correct": True, "duplicated": True,
                "unique_code": code, "flag": flag}, True, err
    return None, False, err


def cmd_submit(code, flag):
    r, dup, err = _submit(code, flag)
    if r is None:
        print(f"[!] {err.describe()}", file=sys.stderr)
        return 1
    if dup:
        print(json.dumps(r, ensure_ascii=False))
        print("[=] 该 flag 之前就对过（409 duplicate，幂等）—— 不重复加分，也不关容器")
        return 0
    correct = r.get("correct") is True
    print(json.dumps(r, ensure_ascii=False))
    if not correct:
        print("[!] submit 未过——不 close(flag 常在'不打印的返回值/缓冲区',先 gdb dump 再换姿势)")
        return 1
    if r.get("correct_flag_count") == r.get("total_flag_count"):
        time.sleep(2)
        c = api(f"/challenges/close?unique_code={code}", "POST")
        print(f"== close {code}: {json.dumps(c, ensure_ascii=False) if c else 'close 调用失败,手工复核'}")
    return 0


def cmd_close(code):
    c = api(f"/challenges/close?unique_code={code}", "POST")
    print(json.dumps(c, ensure_ascii=False) if c else "[!] close 调用失败")
    return 0 if c else 1


def _journal(*args):
    """调同目录 journal.py(台账与 retro),失败不阻断主流程。"""
    import subprocess
    jp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "journal.py")
    r = subprocess.run(["python3", jp, *args], capture_output=True, timeout=30)
    out = (r.stdout + r.stderr).decode(errors="ignore").strip()
    print(f"[journal] {' '.join(args[:2])}: {out or r.returncode}")
    return r.returncode == 0


def cmd_win(code, flag, opts):
    """一步式胜利:submit(+自动 close)→ journal 记 WIN → retro → 可选开下题。
    动机:实战复盘——胜利时刻的 5 个动作(submit/close/记账/retro/start next)
    分散执行占往返,且兴奋状态下容易漏 retro(retro 是复利的关键)。"""
    r, dup, err = _submit(code, flag)
    if r is None:
        print(f"[!] {err.describe()}", file=sys.stderr)
        return 1
    print(json.dumps(r, ensure_ascii=False))
    if dup:
        print("[=] 这个 flag 之前已经对过（duplicate）—— 不记台账、不开新题，直接返回")
        return 0
    if r.get("correct") is not True:
        print("[!] flag 未过,win 中止(不记台账、不开新题)")
        return 1
    score = r.get("awarded", 0)
    cum = r.get("cumulative_score", "?")
    if r.get("correct_flag_count") == r.get("total_flag_count"):
        time.sleep(2)
        c = api(f"/challenges/close?unique_code={code}", "POST")
        print(f"== close {code}: {json.dumps(c, ensure_ascii=False) if c else 'close 调用失败'}")
    _journal("log", code, f"WIN +{score}(cum {cum})")
    retro_args = ["retro", "--ch", code, "--solved", "yes",
                  "--searched", opts.get("searched", "no")]
    if opts.get("lineage"):
        retro_args += ["--lineage", opts["lineage"]]
    if opts.get("cat"):
        retro_args += ["--cat", opts["cat"]]
    if opts.get("technique"):
        retro_args += ["--technique", opts["technique"]]
    if opts.get("note"):
        retro_args += ["--note", opts["note"]]
    _journal(*retro_args)
    if opts.get("next"):
        print(f"== 开下题 {opts['next']}")
        return cmd_start(opts["next"])
    return 0


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "status":
        return cmd_status(args)
    if cmd == "start" and args:
        wait = 120.0
        rest = [a for a in args[1:] if not a.startswith("--")]
        for i, a in enumerate(args[1:]):
            if a == "--wait" and i + 1 < len(args[1:]):
                try:
                    wait = float(args[1:][i + 1])
                except ValueError:
                    pass
        del rest
        return cmd_start(args[0], wait_sec=wait)
    if cmd == "submit" and len(args) >= 2:
        return cmd_submit(args[0], args[1])
    if cmd == "close" and args:
        return cmd_close(args[0])
    if cmd == "win" and len(args) >= 2:
        opts = {}
        rest = args[2:]
        for i in range(0, len(rest) - 1, 2):
            if rest[i].startswith("--"):
                opts[rest[i][2:]] = rest[i + 1]
        return cmd_win(args[0], args[1], opts)
    print("参数不足,看 --help", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
