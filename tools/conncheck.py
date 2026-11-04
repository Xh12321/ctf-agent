#!/usr/bin/env python3
"""conncheck.py —— 出网/内网可达性判定器（"是我的网，还是靶机挂了？"）

动机（复盘）：打远程靶时"连不上"有三种完全不同的原因，人工排查常常混为一谈：
  (1) 本机彻底断网；
  (2) 本机只挂了一个「公网 SYN 代理」——任意公网 IP:任意端口都握手成功，
      但 RFC1918 私网（靶机所在 VPC）根本不通；
  (3) 私网路由正常，只是目标端口没在听 / 容器没起来。
本工具用**结构化属性**（目标清单 + 期望网络类型）自动区分这三种，并输出可引用的判定。

判定用的探针（都不依赖外部服务）：
  · targets        用户给的目标 host:port
  · catchall       192.0.2.1 / 198.51.100.1 / 203.0.113.7（TEST-NET，公网必不可达）
                   —— 若它们随机高端口都握手成功 ⇒ 存在公网 catch-all 代理
  · private        10.255.255.1 / 192.168.255.254（私网保留地址，必然超时）
                   —— 与 catchall 对照，判定私网是否被路由

用法:
  conncheck.py --targets 10.0.175.104:80,10.0.175.108:1337 --expect private
  conncheck.py --selftest
退出码: 0 = 目标可达 / 1 = 目标不可达（附判定）/ 2 = 参数错误
"""
from __future__ import annotations

import argparse
import asyncio
import socket
import sys

TESTNET = [("192.0.2.1", 65001), ("198.51.100.1", 65002), ("203.0.113.7", 65003)]
PRIVNET = [("10.255.255.1", 9), ("192.168.255.254", 9)]


async def probe(host: str, port: int, timeout: float = 2.5):
    """返回 ('ok'|'timeout'|'refused'|'dns'|'error', 细节)"""
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        w.close()
        return "ok", ""
    except asyncio.TimeoutError:
        return "timeout", "SYN 无回应（DROP/无路由）"
    except ConnectionRefusedError:
        return "refused", "有 RST（主机在，端口没听）"
    except socket.gaierror as e:
        return "dns", str(e)
    except Exception as e:  # noqa: BLE001
        return "error", type(e).__name__


def classify(targets: dict, catchall: dict, privnet: dict) -> tuple[str, str]:
    """纯函数：把三组探针结果压成 (verdict_code, 中文判定)。"""
    t_ok = [k for k, v in targets.items() if v[0] == "ok"]
    ca_ok = [k for k, v in catchall.items() if v[0] == "ok"]
    pv_ok = [k for k, v in privnet.items() if v[0] == "ok"]
    all_ca = len(catchall) > 0 and len(ca_ok) == len(catchall)
    all_pv_dead = len(privnet) > 0 and len(pv_ok) == 0

    if t_ok and len(t_ok) == len(targets):
        return "TARGET_OK", "全部目标可达，出网与靶机都正常"
    if t_ok:
        return "TARGET_PARTIAL", f"部分目标可达（{len(t_ok)}/{len(targets)}），逐条看下表"
    if all_ca and all_pv_dead:
        return "PROXY_ONLY", ("公网任意 IP:端口均可握手（catch-all 代理），但私网地址全部超时 "
                              "→ 沙箱到靶机 VPC 的路由已断，不是单题容器的问题")
    if not all_ca and all_pv_dead:
        return "NO_EGRESS", "连公网 TEST-NET 也不握手且私网超时 → 沙箱大概率整体断网"
    if any(v[0] == "refused" for v in targets.values()):
        return "REFUSED", "目标主机有 RST 回应 → 主机在但端口未监听"
    if all_ca and pv_ok:
        return "ROUTE_OK_NO_LISTEN", "私网可达但目标端口不应答 → 容器/服务没起来（平台侧）"
    return "UNKNOWN", "探针结果组合无法归类，看下表原始数据"


async def run(args):
    targets = {}
    for spec in args.targets.split(","):
        spec = spec.strip()
        if not spec:
            continue
        host, _, port = spec.rpartition(":")
        targets[spec] = await probe(host, int(port), args.timeout)
    catchall = {f"{h}:{p}": await probe(h, p, args.timeout) for h, p in TESTNET}
    privnet = {f"{h}:{p}": await probe(h, p, args.timeout) for h, p in PRIVNET}

    def table(title, d):
        print(f"-- {title}")
        for k, v in d.items():
            print(f"   {k:24s} {v[0]:8s} {v[1]}")
    table("目标", targets)
    table("公网 TEST-NET 对照（catch-all 代理探针）", catchall)
    table("私网保留地址对照", privnet)

    code, why = classify(targets, catchall, privnet)
    print(f"\n判定: [{code}] {why}")
    return 0 if code in ("TARGET_OK", "TARGET_PARTIAL") else 1


def selftest(_args=None) -> int:
    """纯逻辑自测：用合成探针结果验证判定表；不依赖任何外部网络。"""
    cases = [
        ("全通", {"t": ("ok", "")}, {"c": ("ok", "")}, {"p": ("ok", "")}, "TARGET_OK"),
        ("代理直通+私网死", {"t": ("timeout", "")}, {"c1": ("ok", ""), "c2": ("ok", "")},
         {"p1": ("timeout", "")}, "PROXY_ONLY"),
        ("公网也不通", {"t": ("timeout", "")}, {"c1": ("timeout", "")},
         {"p1": ("timeout", "")}, "NO_EGRESS"),
        ("私网通端口不听", {"t": ("timeout", "")}, {"c1": ("ok", "")},
         {"p1": ("ok", "")}, "ROUTE_OK_NO_LISTEN"),
        ("目标 RST", {"t": ("refused", "")}, {"c1": ("ok", "")}, {"p1": ("ok", "")}, "REFUSED"),
        ("部分可达", {"a": ("ok", ""), "b": ("timeout", "")}, {"c1": ("ok", "")},
         {"p1": ("ok", "")}, "TARGET_PARTIAL"),
    ]
    bad = 0
    for name, t, c, p, want in cases:
        got, why = classify(t, c, p)
        ok = got == want
        bad += 0 if ok else 1
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: want={want} got={got} ({why[:40]})")

    # 真实本地回环冒烟：监听端口应 ok，关闭端口应 refused
    async def loop():
        srv = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        r1 = await probe("127.0.0.1", port, 2.0)
        srv.close(); await srv.wait_closed()
        r2 = await probe("127.0.0.1", port, 2.0)
        return r1, r2
    r1, r2 = asyncio.run(loop())
    ok1 = r1[0] == "ok"
    ok2 = r2[0] in ("refused", "timeout")   # 部分内核不回 RST，两者都算"不可用"
    print(f"[{'PASS' if ok1 else 'FAIL'}] 回环监听 -> {r1[0]}")
    print(f"[{'PASS' if ok2 else 'FAIL'}] 回环关闭端口 -> {r2[0]}")
    bad += (0 if ok1 else 1) + (0 if ok2 else 1)
    print("SELFTEST", "OK" if bad == 0 else f"{bad} FAIL")
    return 0 if bad == 0 else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("--selftest",) and len(argv) == 1:
        return selftest()
    ap = argparse.ArgumentParser(description="出网/内网可达性判定")
    ap.add_argument("--targets", required=False, default="", help="host:port[,host:port]")
    ap.add_argument("--expect", choices=["private", "public", "any"], default="any")
    ap.add_argument("--timeout", type=float, default=2.5)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    if not a.targets:
        ap.error("需要 --targets 或 --selftest")
    return asyncio.run(run(a))


if __name__ == "__main__":
    sys.exit(main())
