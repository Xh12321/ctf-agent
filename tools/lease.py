#!/usr/bin/env python3
"""lease.py —— 跨会话工作租约：同一 sink/目标同一时刻只允许一个会话在打。

【动机（P14 复盘数据）】同一题并发 3–12 个编排器会话，动作重复率 25%–70%；
FINDINGS.md 解决了"事实共享"，但没解决"工位互斥"：两个会话同时在爆同一个
注入点、同时重开容器、同时打同一个反代 —— 既烧预算又互相污染观测
（selfpoison.py 记录的"环境被我污染"有一半来自这种并发踩踏）。

本工具给 workspace 一个轻量租约表（`<dir>/.leases.json`，flock 保护 + TTL）：
  · 开打一个 sink 前先 claim，拿不到(rc=3)就去看持有人、换个正交面或等 TTL；
  · 拿到后定期 claim 刷新（心跳）；干完或换题必须 release；
  · 会话崩了不释放也没关系 —— TTL 到期别人可直接接管（防死锁）。

【key 约定】小写归一的"工位"标识，建议 `方法|主机|路径|参数` 或 `工具|目标`：
  lease.py claim --key 'post|10.0.0.3|/api/order|amount' --owner sess-7f3a

用法:
  lease.py claim  --key <工位> --owner <会话id> [--ttl 1800] [--note '正在SQLi逐位']
  lease.py refresh --key <工位> --owner <会话id>            # 心跳，续到满 TTL
  lease.py release --key <工位> --owner <会话id>
  lease.py list [--all]
  lease.py --selftest
退出码: 0=成功 / 3=被他人持有（输出持有人/剩余秒/建议）/ 1=输入错误
"""
from __future__ import annotations

import argparse
import datetime
import errno
import fcntl
import json
import os
import sys

DEF_TTL = 1800  # 30 分钟：足够一个攻坚回合，又不至于把接管者锁太久


def _lease_path(d: str) -> str:
    return os.path.join(d, ".leases.json")


def _norm_key(key: str) -> str:
    return "|".join(p.strip().lower() for p in key.split("|")) if "|" in key \
        else key.strip().lower()


def _load_locked(dirpath: str) -> tuple[dict, any]:
    """在 flock 保护下读租约表。返回 (data, 锁文件句柄)。"""
    os.makedirs(dirpath, exist_ok=True)
    lockp = _lease_path(dirpath) + ".lock"
    lf = open(lockp, "w")
    fcntl.flock(lf, fcntl.LOCK_EX)
    data = {"leases": {}}
    p = _lease_path(dirpath)
    if os.path.exists(p):
        try:
            data = json.load(open(p, encoding="utf-8"))
            if not isinstance(data.get("leases"), dict):
                data = {"leases": {}}
        except Exception:
            data = {"leases": {}}
    return data, lf


def _save_locked(dirpath: str, data: dict, lf) -> None:
    p = _lease_path(dirpath)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, p)
    fcntl.flock(lf, fcntl.LOCK_UN)
    lf.close()


def _gc(data: dict, now: float) -> list[str]:
    """剔除过期租约，返回被剔除的 key。"""
    gone = []
    for k, v in list(data["leases"].items()):
        if now >= float(v.get("expires", 0)):
            gone.append(k)
            del data["leases"][k]
    return gone


def cmd_claim(a) -> int:
    now = datetime.datetime.now().timestamp()
    key = _norm_key(a.key)
    data, lf = _load_locked(a.dir)
    _gc(data, now)
    cur = data["leases"].get(key)
    if cur and cur.get("owner") != a.owner and now < float(cur.get("expires", 0)):
        remain = int(float(cur["expires"]) - now)
        age = int(now - float(cur.get("ts", now)))
        print(f"[3] 工位被持有: {key}")
        print(f"    持有人: {cur.get('owner')}  已持 {age}s  剩余 {remain}s"
              f"  备注: {cur.get('note') or '(无)'}")
        print(f"    建议: 换正交面 / 读 FINDINGS.md 等结论 / TTL 后接管（勿对拍）")
        _save_locked(a.dir, data, lf)
        return 3
    data["leases"][key] = {
        "owner": a.owner, "ts": now, "expires": now + a.ttl,
        "note": a.note or "",
    }
    _save_locked(a.dir, data, lf)
    act = "续租" if cur and cur.get("owner") == a.owner else "获取"
    print(f"[+] {act}工位 {key}  owner={a.owner} ttl={a.ttl}s"
          f"{'  note=' + a.note if a.note else ''}")
    return 0


def cmd_refresh(a) -> int:
    now = datetime.datetime.now().timestamp()
    key = _norm_key(a.key)
    data, lf = _load_locked(a.dir)
    _gc(data, now)
    cur = data["leases"].get(key)
    if not cur or cur.get("owner") != a.owner:
        holder = (cur or {}).get("owner", "(无)")
        print(f"[3] 无法续租 {key}: 当前持有人 {holder}")
        _save_locked(a.dir, data, lf)
        return 3
    cur["expires"] = now + a.ttl
    _save_locked(a.dir, data, lf)
    print(f"[+] 已续租 {key} → ttl={a.ttl}s")
    return 0


def cmd_release(a) -> int:
    now = datetime.datetime.now().timestamp()
    key = _norm_key(a.key)
    data, lf = _load_locked(a.dir)
    cur = data["leases"].get(key)
    if not cur:
        print(f"[+] {key} 本来就无人持有")
        _save_locked(a.dir, data, lf)
        return 0
    if cur.get("owner") != a.owner:
        print(f"[3] {key} 持有人是 {cur.get('owner')}，不是你({a.owner})，拒绝释放")
        _save_locked(a.dir, data, lf)
        return 3
    del data["leases"][key]
    _save_locked(a.dir, data, lf)
    print(f"[+] 已释放 {key}")
    return 0


def cmd_list(a) -> int:
    now = datetime.datetime.now().timestamp()
    data, lf = _load_locked(a.dir)
    gone = _gc(data, now)
    if gone:
        _save_locked(a.dir, data, lf)
    items = sorted(data["leases"].items(), key=lambda kv: kv[1]["expires"])
    if not items:
        print("[i] 当前无活跃租约" + (f"（本轮清理 {len(gone)} 条过期）" if gone else ""))
        return 0
    print(f"{'工位':46} {'持有人':18} {'剩余':>7}  备注")
    for k, v in items:
        remain = int(float(v["expires"]) - now)
        print(f"{k:46} {str(v.get('owner'))[:18]:18} {remain:>6}s  {v.get('note') or ''}")
    if gone:
        print(f"[i] 已清理 {len(gone)} 条过期租约: {', '.join(gone)}")
    return 0


def selftest() -> int:
    fails = 0

    def ck(name, cond, extra=""):
        nonlocal fails
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        if not cond:
            fails += 1

    import tempfile
    with tempfile.TemporaryDirectory() as td:
        def ns(**kw):
            d = {"dir": td, "ttl": DEF_TTL, "note": ""}
            d.update(kw)
            return argparse.Namespace(**d)

        # 1. 正常获取
        ck("claim 首次成功", cmd_claim(ns(key="post|h|/p|f", owner="s1")) == 0)
        # 2. 他人被拒
        ck("他人 claim rc=3", cmd_claim(ns(key="POST|H|/P|F", owner="s2")) == 3)
        # 3. 同 owner 刷新（key 归一化）
        ck("同 owner 续租 rc=0", cmd_claim(ns(key="POST|h|/p|F", owner="s1")) == 0)
        # 4. release 权限校验
        ck("非持有人 release rc=3", cmd_release(ns(key="post|h|/p|f", owner="s2")) == 3)
        ck("持有人 release rc=0", cmd_release(ns(key="post|h|/p|f", owner="s1")) == 0)
        # 5. TTL 过期后他人可接管
        data, lf = _load_locked(td)
        data["leases"]["stale|k"] = {"owner": "dead", "ts": 0, "expires": 1, "note": ""}
        _save_locked(td, data, lf)
        ck("过期工位他人可接管", cmd_claim(ns(key="stale|k", owner="s2", ttl=10)) == 0)
        # 6. list 输出
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cmd_list(ns(all=False, ttl=DEF_TTL))
        ck("list rc=0 且显示条目", rc == 0 and "stale|k" in buf.getvalue())
        # 7. JSON 完整性（原子写不会留坏文件）
        ok = json.load(open(_lease_path(td), encoding="utf-8"))
        ck("租约表 JSON 完整", isinstance(ok.get("leases"), dict)
           and "stale|k" in ok["leases"])

    print()
    if fails:
        print(f"selftest FAILED ({len(fails)})")
        return 1
    print("selftest OK")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="跨会话工作租约（flock + TTL）")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")

    def add_common(p, with_ttl=False):
        p.add_argument("--key", required=True, help="工位：归一 sink/目标标识")
        p.add_argument("--owner", required=True, help="会话 id（编排器 session id）")
        p.add_argument("--dir", default=".", help="workspace 目录（默认当前目录）")
        if with_ttl:
            p.add_argument("--ttl", type=int, default=DEF_TTL)
            p.add_argument("--note", default="", help="在干什么，给其它会话看")

    p = sub.add_parser("claim", help="获取/续租工位")
    add_common(p, with_ttl=True)
    p.set_defaults(fn=cmd_claim)

    p = sub.add_parser("refresh", help="心跳续租")
    add_common(p, with_ttl=True)
    p.set_defaults(fn=cmd_refresh)

    p = sub.add_parser("release", help="释放工位")
    add_common(p)
    p.set_defaults(fn=cmd_release)

    p = sub.add_parser("list", help="列出活跃租约")
    p.add_argument("--dir", default=".")
    p.add_argument("--all", action="store_true")
    p.set_defaults(fn=cmd_list)

    a = ap.parse_args(argv)
    if a.cmd is None:
        return selftest()
    try:
        return a.fn(a)
    except OSError as e:
        if e.errno == errno.EACCES:
            print(f"[1] 无法写租约文件（权限）: {e}")
        else:
            print(f"[1] 文件操作失败: {e}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
