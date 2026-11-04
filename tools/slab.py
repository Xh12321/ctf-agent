#!/usr/bin/env python3
"""slab-match 赛事平台 CLI（status / start / submit / close）。

与 tools/tsecbench.py 是**两套独立协议**，各自一个 CLI，互不影响。

用法:
  python3 slab.py status [题号...]          # 题目列表 + 得分排名
  python3 slab.py info <题号>                # 单题详情（附件/靶机/状态）
  python3 slab.py start <题号>               # 起环境并等就绪，打印靶机地址
  python3 slab.py submit <题号> <flag>       # 交答案
  python3 slab.py close <题号>               # 回收环境
  python3 slab.py rules                      # 竞赛注意事项与规则

凭据发现顺序: env SLAB_ACCESS_KEY > env X_AGENT_ACCESS_KEY > env AGENT_ACCESS_KEY >
  env CTF_AGENT_SLAB_ACCESS_KEY > env SLAB_ACCESS_KEY_FILE / TSEC_TOKEN_FILE 指向的文件 >
  uploads/slab接入*.txt（取 mtime 最新，多处候选目录都找）。

地址: env SLAB_BASE_URL > env CTF_AGENT_SLAB_BASE_URL > 默认空（必填）
"""
from __future__ import annotations

import asyncio
import glob
import json
import os
import re
import sys

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_REPO_ROOT, "backend"))

try:
    from ctfagent.benchmark_slab import SlabClient  # noqa: E402
    from ctfagent.benchmark_errors import BenchmarkError  # noqa: E402
except ModuleNotFoundError as e:
    # 依赖没装(比如系统 python 缺 httpx)——给可执行的提示,别抛栈
    print(f"slab: 缺少依赖 {e.name}。"
          f"\n     请用仓库虚拟环境跑: {_REPO_ROOT}/.venv/bin/python {os.path.basename(__file__)} ..."
          f"\n     (或先 pip install httpx)", file=sys.stderr)
    raise SystemExit(3)

AK_RE = re.compile(r"(?:SLAB_ACCESS_KEY|X_AGENT_ACCESS_KEY|AGENT_ACCESS_KEY)"
                   r"[^0-9A-Za-z_\-]*([0-9A-Za-z_\-]{8,})")


def _upload_dirs() -> list[str]:
    """凭据文件候选目录。

    注意：不能只找 ``~/uploads``。实际部署里仓库根目录的 ``uploads/`` 才是
    真正放接入文件的地方（``~/uploads`` 常常根本不存在），只找 home 会导致
    永远拿不到凭据。约定与 tools/tsecbench_*.sh 的 ``TSEC_UPLOADS`` 对齐。
    """
    dirs: list[str] = []
    env_dir = os.environ.get("TSEC_UPLOADS") or os.environ.get("SLAB_UPLOADS")
    if env_dir:
        dirs.append(env_dir)
    dirs.append(os.path.join(_REPO_ROOT, "uploads"))
    dirs.append(os.path.expanduser("~/uploads"))
    dirs.append("/home/user/uploads")
    out: list[str] = []
    for d in dirs:
        d = os.path.abspath(os.path.expanduser(d))
        if d not in out and os.path.isdir(d):
            out.append(d)
    return out


def find_access_key() -> str:
    for env in ("SLAB_ACCESS_KEY", "X_AGENT_ACCESS_KEY", "AGENT_ACCESS_KEY",
                "CTF_AGENT_SLAB_ACCESS_KEY"):
        v = os.environ.get(env)
        if v:
            return v.strip()
    cands: list[str] = []
    for env in ("SLAB_ACCESS_KEY_FILE", "TSEC_TOKEN_FILE"):
        f = os.environ.get(env)
        if f and os.path.exists(f):
            cands.append(f)
    for d in _upload_dirs():
        cands += glob.glob(os.path.join(d, "slab接入*.txt"))
        cands += glob.glob(os.path.join(d, "agent提示词接入*.txt"))
    for p in sorted(cands, key=lambda x: os.path.getmtime(x) if os.path.exists(x) else 0,
                    reverse=True):
        try:
            m = AK_RE.search(open(p, encoding="utf-8", errors="ignore").read())
        except OSError:
            continue
        if m:
            return m.group(1)
    print("slab: 找不到 AccessKey"
          "（设 SLAB_ACCESS_KEY，或把接入文件放到 uploads/slab接入*.txt）", file=sys.stderr)
    sys.exit(2)


def find_base() -> str:
    for env in ("SLAB_BASE_URL", "CTF_AGENT_SLAB_BASE_URL", "SLAB_MATCH_BASE_URL"):
        v = os.environ.get(env)
        if v:
            return v.strip().rstrip("/")
    print("slab: 未设置平台地址（设 SLAB_BASE_URL）", file=sys.stderr)
    sys.exit(2)


def _client() -> SlabClient:
    return SlabClient(find_base(), find_access_key())


async def cmd_status(codes: list[str]) -> int:
    c = _client()
    items = await c.list_challenges()
    try:
        ov = await c.overview()
        print(f"得分 {ov.get('stagePoint')} / 排名 {ov.get('stageRank')}")
    except Exception:
        pass
    want = {str(x) for x in codes}
    print(f"{'题号':<8} {'题目':<28} {'分组':<12} 已解")
    for it in items:
        if want and it["unique_code"] not in want:
            continue
        print(f"{it['unique_code']:<8} {it.get('name', ''):<28} "
              f"{it.get('group', ''):<12} {'是' if it.get('has_solved') else '否'}")
    print(f"共 {len(items)} 题")
    return 0


async def cmd_info(code: str) -> int:
    c = _client()
    d = await c.exercise(code)
    print(json.dumps(d, ensure_ascii=False, indent=2))
    return 0


async def cmd_start(code: str) -> int:
    c = _client()
    res = await c.start(code)
    addrs = res.get("container_addr") or []
    print(f"exerciseId={code} 环境就绪")
    print("靶机地址: " + (", ".join(addrs) if addrs else "（平台未下发地址）"))
    return 0


async def cmd_submit(code: str, flag: str) -> int:
    c = _client()
    res = await c.submit(code, flag)
    if res.get("correct"):
        print("答案正确 ✅")
        return 0
    print(f"答案不正确 ❌ [{res.get('error')}] {res.get('message', '')}")
    return 1


async def cmd_close(code: str) -> int:
    c = _client()
    await c.close(code)
    print(f"exerciseId={code} 环境已回收")
    return 0


async def cmd_rules() -> int:
    c = _client()
    info = await c.match_info()
    print("== 注意事项 ==")
    print(info.get("note", ""))
    print("== 竞赛规则 ==")
    print(info.get("rule", ""))
    return 0


async def cmd_selftest() -> int:
    """离线自检：不联网，验证凭据发现、地址解析、参数转换等本地逻辑。

    登记在 tools/selftest_all.sh 里，工具必须能被自动验证才算写完。
    """
    ok = 0
    fail = 0

    def check(name: str, cond: bool) -> None:
        nonlocal ok, fail
        if cond:
            ok += 1
            print(f"  [ok]   {name}")
        else:
            fail += 1
            print(f"  [FAIL] {name}")

    # 1) 凭据候选目录：必须包含仓库内 uploads/（真实部署就靠它）
    dirs = _upload_dirs()
    repo_uploads = os.path.join(_REPO_ROOT, "uploads")
    check("凭据目录含仓库 uploads/",
          any(d == repo_uploads for d in dirs) or not os.path.isdir(repo_uploads))

    # 2) AccessKey 正则能从典型接入文本里抠出 key
    sample = "SLAB_ACCESS_KEY：abcdef1234567890\nBENCHMARK_BASE_URL：https://x.test"
    m = AK_RE.search(sample)
    check("AccessKey 正则可提取", bool(m) and m.group(1) == "abcdef1234567890")

    # 3) exerciseId 转换
    from ctfagent.benchmark_slab import _to_exercise_id, _looks_like_wrong_answer
    check("exerciseId 整数转换", _to_exercise_id("1001") == 1001)
    try:
        _to_exercise_id("abc")
        check("非法 exerciseId 报错", False)
    except BenchmarkError:
        check("非法 exerciseId 报错", True)

    # 4) 服务端故障不能被当成"答案错了"
    check("5xx 不算答错", not _looks_like_wrong_answer(BenchmarkError("50000", "服务器内部错误")))
    check("4xx 算答错", _looks_like_wrong_answer(BenchmarkError("40001", "答案不正确")))

    # 5) 地址摊平
    from ctfagent.benchmark_slab import _endpoints_to_addrs
    addrs = _endpoints_to_addrs({"endpoints": [
        {"exposeIps": ["10.0.0.10"], "ports": ["80"]}]})
    check("endpoints 摊平", "10.0.0.10:80" in addrs)

    print(f"  slab selftest: {ok} 通过, {fail} 失败")
    return 0 if fail == 0 else 1


async def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd, rest = argv[1], argv[2:]
    try:
        if cmd in ("--selftest", "selftest"):
            return await cmd_selftest()
        if cmd == "status":
            return await cmd_status(rest)
        if cmd == "info":
            return await cmd_info(rest[0])
        if cmd == "start":
            return await cmd_start(rest[0])
        if cmd == "submit":
            return await cmd_submit(rest[0], rest[1])
        if cmd == "close":
            return await cmd_close(rest[0])
        if cmd == "rules":
            return await cmd_rules()
    except BenchmarkError as e:
        print(f"平台错误 [{e.code}]: {e.message}", file=sys.stderr)
        return 1
    except IndexError:
        print(f"参数不足：{cmd}", file=sys.stderr)
        return 2
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv)))
