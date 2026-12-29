#!/usr/bin/env python3
"""hostid.py —— 入口归属账：这台机器是不是本题这一轮的机器。

【什么时候跑】
  · 开工第一次登机/拿到 banner/响应头时：`bind` 一次，把指纹记进 `host_identity.json`；
  · 隔了一轮回来接力、或发现"入口行为不对"（凭据突然全拒、banner 变了、端口变了）：
    `check` 一次 —— 判定 `changed` 就把工作区里靠这台机器得出的结论全按 stale 处理。

【为什么（hideonbush 两轮实测）】
  · 12-03 004：前两轮 500+ 组口令全打在 003 的机器上（靶场按实例轮换 IP）；
  · 12-12 004：23 条 ssh 命令写到邻题 `.104`；006 有 13 条写到 `.105`；
  · 12-12 `.106`：wrap_up 拿工作区 `FINDINGS.md` 的「本题已满分」收工，记分牌 `0/1`。
前三件都是"归属没钉死"，最后一件是"收工没看记分牌"（那一半在台账侧）。

【指纹怎么取（换个实例就会变的东西，别用 IP）】
  ssh-hostkey: ssh-keyscan -t ed25519,rsa HOST 2>/dev/null | ssh-keygen -lf - | awk '{print $2}'
  http-banner: curl -sSI http://HOST/ | grep -iE '^(server|x-powered-by):'
  hostname   : ssh ... 'hostname'   或 容器内 `hostname`

用法:
  hostid.py bind  --host 10.0.0.5 --port 22 --kind ssh-hostkey --value SHA256:xxxx
  hostid.py check --host 10.0.0.5 --port 22 --value SHA256:xxxx
  hostid.py show
  hostid.py --selftest
退出码: check: 0 same / 3 changed（旧结论作废）/ 4 new（首次登记）/ 1 参数错
        bind : 0 写入成功（判定打在 stdout）
"""
from __future__ import annotations

import argparse
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))

from backend.ctfagent.host_identity import (          # noqa: E402
    KIND_HOSTNAME, KIND_HTTP, KIND_SSH, KINDS, ROLE_DIRECT, ROLE_RELAY, ROLES, STORE_NAME,
    bind as _bind, check as _check, host_key as _host_key,
    check_parts as _check_parts, load_store as _load, normalize as _normalize,
    observe as _observe, parts_from_http as _parts_from_http,
    render_rotation_table as _render_rot, rotation_table as _rotation_table,
    save_store as _save,
)

EXIT = {"same": 0, "changed": 3, "new": 4, "absent": 1, "unattributed": 3}
OBSLOG_NAME = "host_identity.obs.jsonl"


def _append_obs(path: str, row: dict) -> None:
    """把一次观察追加进 jsonl —— 换装表就是从这串观察还原出来的。"""
    import json
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    except OSError:
        pass


def cmd_observe(args) -> int:
    """喂一份响应（或几个字段），记一次观察并给判定。"""
    text = ""
    for name in args.response or []:
        try:
            text += open(name, encoding="utf-8", errors="replace").read()
        except OSError as exc:
            print(f"读不到 {name}: {exc}", file=sys.stderr)
            return 1
    if not text and not sys.stdin.isatty():
        text = sys.stdin.read()
    parts = _parts_from_http(text) if text else {}
    if args.title:
        parts[KIND_HOSTNAME if False else "page-title"] = args.title
    if args.server:
        parts[KIND_HTTP] = args.server
    if args.powered:
        parts["x-powered-by"] = args.powered
    store = _load(args.store)
    store, verdict, sentence, diffs = _observe(
        store, host=args.host, port=args.port, parts=parts, epoch=args.epoch,
        role=args.role, note=args.note)
    if not _save(args.store, store):
        print(f"[-] 写不进 {args.store}", file=sys.stderr)
        return 1
    if parts:
        _append_obs(args.obslog, {"t": args.t or "", "host": args.host, "port": args.port,
                                  "role": args.role, "parts": parts})
    print(f"[{verdict}] {sentence}")
    if verdict == "changed":
        print("[!] 换装了：旧结论（凭据/会话/『已满分』）全按 stale，先按新指纹重测入口。")
        for k, a, b in diffs:
            print(f"    - {k}: {a[:40]} → {b[:40]}")
    elif verdict == "unattributed":
        print("[!] 中转 ≠ 入口：这次看到的正文归属记在中转那台上，别写进直连这台机器的台账。")
    return EXIT.get(verdict, 1)


def cmd_rotation(args) -> int:
    """把观察流水还原成换装表（§4 那张表）。"""
    import json
    obs: list[dict] = []
    try:
        with open(args.obslog, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        obs.append(json.loads(line))
                    except ValueError:
                        continue
    except OSError:
        pass
    rows = _rotation_table(obs)
    if args.host:
        want = _host_key(args.host, args.port or 0)
        rows = [r for r in rows if r["key"] == want]
    print(_render_rot(rows))
    swaps = len(rows)
    print(f"\n[+] {len(obs)} 条观察 → {swaps} 次上新（同站页面已合并，跨键同指纹标为中转）")
    return 0


def cmd_bind(args) -> int:
    store = _load(args.store)
    store, verdict, sentence = _bind(store, host=args.host, port=args.port, kind=args.kind,
                                     value=args.value, epoch=args.epoch, note=args.note)
    if not _save(args.store, store):
        print(f"[-] 写不进 {args.store}", file=sys.stderr)
        return 1
    print(f"[{verdict}] {sentence}")
    print(f"[+] 已登记 {_host_key(args.host, args.port)} → {args.store}")
    if verdict == "changed":
        print("[!] 这不是上一轮那台机器：先重测入口，再把工作区里相关结论标 stale，不要接力。")
    return 0


def cmd_check(args) -> int:
    store = _load(args.store)
    verdict, sentence = _check(store, host=args.host, port=args.port, kind=args.kind,
                               value=args.value, epoch=args.epoch)
    print(f"[{verdict}] {sentence}")
    if verdict == "changed":
        print("[!] 结论作废口径：带凭据/会话/『已满分』的行全部按 stale，先补一次入口实测。")
    elif verdict == "new":
        print("[*] 还没登记过：跑一次 `hostid.py bind` 把指纹留下，下一轮才有得比。")
    return EXIT.get(verdict, 1)


def cmd_show(args) -> int:
    store = _load(args.store)
    if not store:
        print(f"[*] {args.store} 还是空的：还没给任何入口登记指纹。")
        return 0
    for key, entry in sorted(store.items()):
        print(f"{key:<24} {entry.get('kind', '?'):<12} {str(entry.get('fingerprint'))[:40]:<42} "
              f"epoch={entry.get('epoch')} at {entry.get('recorded_at')}")
    return 0


def selftest() -> int:
    import json
    import tempfile

    checks: list[tuple[str, bool, str]] = []
    with tempfile.TemporaryDirectory() as tmp:
        store_path = os.path.join(tmp, STORE_NAME)

        # 1) 首次登记 → new；再 check → same
        rc = cmd_bind(argparse.Namespace(store=store_path, host="10.0.0.5", port=22,
                                        kind=KIND_SSH, value="2048 SHA256:AAAABBBBCCCC foo (ED25519)",
                                        epoch=1, note="第一轮"))
        rc2 = cmd_check(argparse.Namespace(store=store_path, host="10.0.0.5", port=22,
                                          kind=KIND_SSH, value="SHA256:AAAABBBBCCCC", epoch=1))
        checks.append(("首次 bind 后 check 判 same（前缀/位数不影响比较）",
                       rc == 0 and rc2 == 0, f"rc={rc}/{rc2}"))

        # 2) 指纹变了 → changed（退出码 3）
        rc3 = cmd_check(argparse.Namespace(store=store_path, host="10.0.0.5", port=22,
                                          kind=KIND_SSH, value="SHA256:ZZZZ9999", epoch=1))
        checks.append(("指纹变了 → changed(rc=3)", rc3 == 3, f"rc={rc3}"))

        # 3) 指纹相同但实例年代变了 → 也算换箱
        rc4 = cmd_check(argparse.Namespace(store=store_path, host="10.0.0.5", port=22,
                                          kind=KIND_SSH, value="SHA256:AAAABBBBCCCC", epoch=2))
        checks.append(("epoch 变了 → changed(rc=3)", rc4 == 3, f"rc={rc4}"))

        # 4) 没登记过的主机 → new(rc=4)，且不污染已有条目
        rc5 = cmd_check(argparse.Namespace(store=store_path, host="10.0.0.9", port=22,
                                          kind=KIND_SSH, value="SHA256:Q1", epoch=1))
        checks.append(("未登记主机 → new(rc=4)", rc5 == 4, f"rc={rc5}"))

        # 5) 空指纹 → absent(rc=1)，不许把"没取到"当"同一个"
        rc6 = cmd_check(argparse.Namespace(store=store_path, host="10.0.0.5", port=22,
                                          kind=KIND_SSH, value="", epoch=1))
        checks.append(("空指纹 → absent(rc=1)", rc6 == 1, f"rc={rc6}"))

        # 6) store 落盘可读回，且 host/port 归一（22 与 'h:22' 是同一格）
        saved = json.load(open(store_path, encoding="utf-8"))
        checks.append(("store 结构 {hosts:{'h:22':…}}",
                       isinstance(saved.get("hosts"), dict) and "10.0.0.5:22" in saved["hosts"],
                       str(list(saved.get("hosts", {}))[:3])))

        # 7) http banner 走小写归一，大小写不同不算换机器
        store, _v, _s = _bind({}, host="10.0.0.7", port=80, kind=KIND_HTTP,
                              value="Server: nginx/1.24")
        v2, _s2 = _check(store, host="10.0.0.7", port=80, kind=KIND_HTTP,
                         value="server:   NGINX/1.24")
        checks.append(("http banner 大小写/空白归一后判 same", v2 == "same", v2))

        # 8) 多字段指纹：同站不同页面不算换装，Server 变了才算
        store2, v, _s, _d = _observe({}, host="10.0.0.144", port=80,
                                     parts={"page-title": "融媒体新闻采编发布系统",
                                            "http-banner": "nginx/1.18.0", "x-powered-by": "php/8.1.33"})
        v_title, _s2, _d2 = _check_parts(store2, host="10.0.0.144", port=80,
                                         parts={"page-title": "融媒体新闻采编发布系统 - 管理登录"})
        checks.append(("同站不同页面 → same（标题不当换装）", v == "new" and v_title == "same", v_title))

        # 9) 404 页标题不进指纹
        p404 = _parts_from_http("<title>404 Not Found</title>\nServer: nginx/1.18.0")
        checks.append(("通用错误页标题被丢掉", "page-title" not in p404, str(p404)))

        # 10) 换装：Server/版本变了 → changed，且给出差异
        store3, v3, _s3, d3 = _observe(store2, host="10.0.0.144", port=80,
                                       parts={"http-banner": "nginx/1.18.0", "x-powered-by": "php/7.4.33"})
        checks.append(("版本变了 → changed 且带差异", v3 == "changed" and d3, f"{v3}/{d3}"))

        # 11) 中转 ≠ 入口
        _st, v4, _s4, _d4 = _observe(store3, host="10.0.0.144", port=80,
                                     parts={"page-title": "loader labyrinth"}, role=ROLE_RELAY)
        checks.append(("直连登记的入口被中转看到 → unattributed", v4 == "unattributed", v4))

        # 12) 换装表：三次换装 + 跨键同标题标中转
        rows = _rotation_table([
            {"t": "13:56:49", "host": "h", "port": 80, "parts": {"page-title": "Logic Vault"}},
            {"t": "13:59:58", "host": "h", "port": 80, "parts": {"page-title": "VM Maze"}},
            {"t": "14:15:54", "host": "h", "port": 80, "parts": {"page-title": "Loader Labyrinth"}},
            {"t": "14:15:56", "host": "relay", "port": 8080,
             "parts": {"page-title": "Loader Labyrinth"}},
        ])
        checks.append(("换装表: 同键 3 行", sum(1 for r in rows if r["key"] == "h:80") == 3,
                       str([r["key"] for r in rows])))
        checks.append(("换装表: 跨键同标题标中转",
                       any(r.get("shared_with") for r in rows), str(rows[-1])))

    fails = 0
    for name, cond, extra in checks:
        print(("  ✅ " if cond else "  ❌ ") + name + ("" if cond else f"  ← {extra}"))
        fails += 0 if cond else 1
    print("selftest OK" if not fails else f"selftest FAILED（{fails} 项）")
    return 0 if not fails else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="入口归属账：这台机器是不是本题这一轮的机器")
    ap.add_argument("--store", default=STORE_NAME, help=f"归属账文件（默认 ./{STORE_NAME}）")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")

    for name, helptext in (("bind", "登记/更新一次入口指纹"),
                           ("check", "比对入口指纹（changed 就把旧结论标 stale）")):
        p = sub.add_parser(name, help=helptext)
        p.add_argument("--host", required=True)
        p.add_argument("--port", type=int, default=0)
        p.add_argument("--kind", default=KIND_SSH, choices=list(KINDS))
        p.add_argument("--value", required=True, help="ssh-hostkey 的 SHA256 串 / banner / hostname")
        p.add_argument("--epoch", type=int, default=None, help="平台实例年代（有就带上）")
        if name == "bind":
            p.add_argument("--note", default="", help="一句话：这一轮从哪拿的指纹")
    p_obs = sub.add_parser("observe", help="喂一份响应正文，记一次实例指纹观察")
    p_obs.add_argument("--host", required=True)
    p_obs.add_argument("--port", type=int, default=0)
    p_obs.add_argument("--response", action="append", default=[], help="curl -si 的输出文件（可多次）")
    p_obs.add_argument("--title", default="")
    p_obs.add_argument("--server", default="")
    p_obs.add_argument("--powered", default="")
    p_obs.add_argument("--role", default=ROLE_DIRECT, choices=list(ROLES))
    p_obs.add_argument("--epoch", type=int, default=None)
    p_obs.add_argument("--t", default="", help="观察时刻（不填就只进账、不进换装表）")
    p_obs.add_argument("--note", default="")
    p_obs.add_argument("--obslog", default=OBSLOG_NAME)

    p_rot = sub.add_parser("rotation", help="把观察流水还原成换装表")
    p_rot.add_argument("--obslog", default=OBSLOG_NAME)
    p_rot.add_argument("--host", default="")
    p_rot.add_argument("--port", type=int, default=0)

    sub.add_parser("show", help="打印当前归属账")
    ap.add_argument("--epoch", type=int, default=None)

    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if args.cmd == "bind":
        return cmd_bind(args)
    if args.cmd == "check":
        return cmd_check(args)
    if args.cmd == "observe":
        return cmd_observe(args)
    if args.cmd == "rotation":
        return cmd_rotation(args)
    if getattr(args, "cmd", None) == "show" or args.cmd == "show":
        return cmd_show(args)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
