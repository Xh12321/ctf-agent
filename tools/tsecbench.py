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

BASE = "https://tsecbench.zc.tencent.com/openapi/v1"
TOKEN_RE = re.compile(r"BENCHMARK_TOKEN[^0-9a-fA-F-]*([0-9a-fA-F-]{36})")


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


def api(path: str, method: str = "GET", tok: str | None = None, body: dict | None = None):
    tok = tok or find_token()
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{BASE}{path}", method=method, data=data,
                                 headers={"BENCHMARK_TOKEN": tok})
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for attempt in range(3):
        try:
            return json.loads(urllib.request.urlopen(req, timeout=90).read().decode())
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="ignore")[:200]
            print(f"[!] HTTP {e.code}: {body}", file=sys.stderr)
            return None
        except Exception as e:
            if attempt == 2:
                print(f"[!] {type(e).__name__}: {e}", file=sys.stderr)
                return None
            time.sleep(2)


def cmd_status(codes):
    items = api("/challenges")
    if items is None:
        return 1
    items = items.get("data", items) if isinstance(items, dict) else items
    done = [c for c in items if c.get("is_completed")]
    run = [c for c in items if c.get("container_status") == "running"]
    print(f"进度: {len(done)}/{len(items)}, "
          f"{sum(c.get('total_score', 0) for c in done)} 分")
    if run:
        print("运行中: " + ", ".join(
            f"{c['unique_code']}@{c.get('container_addr')}" for c in run))
    if codes:
        for c in items:
            if c["unique_code"] in codes:
                print(f"  {c['unique_code']}: {'✅已完成' if c['is_completed'] else c.get('container_status', '?')}"
                      f" | {c.get('flag_count')}旗/{c.get('total_score')}分 | {c.get('description', '')[:60]}")
    return 0


def cmd_start(code):
    r = api(f"/challenges/start?unique_code={code}", "POST")
    if r is None:
        return 1
    print(json.dumps(r, ensure_ascii=False))
    addr = r.get("container_addr") or []
    if addr:
        host = addr[0].rsplit(":", 1)[0]
        print(f"[*] 容器就绪: {addr[0]}(浏览器/firstblood 间隔 5s 再打)")
    return 0


def cmd_submit(code, flag):
    r = api("/challenges/submit", "POST",
            body={"unique_code": code, "flag": flag})
    if r is None:
        return 1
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
    r = api("/challenges/submit", "POST", body={"unique_code": code, "flag": flag})
    if r is None:
        return 1
    print(json.dumps(r, ensure_ascii=False))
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
        return cmd_start(args[0])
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
