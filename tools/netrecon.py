#!/usr/bin/env python3
"""netrecon —— 内网主机/端口扫描，端口表刻意做全（含常被漏掉的 7000）。

【触发条件（只看观察到的形状）】
  · 你已经在某个容器/主机里拿到命令执行，需要从它出发摸同网段的其它服务；
  · 题面提到「隔离层 / 内部服务 / 横向」，或者配置里出现 `host=172.x.x.x`；
  · SSRF 只能连到一个固定端口，需要先确认哪些端口真的活着。

【这条经验是踩出来的】
  某题里我用 dblink 当 TCP oracle 扫内网，端口列表写了
  `80,443,3000,5000,8000,8080,8081,8443,8888,9000,9090,9200,7001,...`
  —— **列了 7001 却没列 7000**，而目标就在 7000 上。
  代价是把整道题的时间花在一个不相干的 nginx 403 上，最后只能靠参考解纠正。

  所以本工具的 DEFAULT_PORTS 刻意包含一批「管理面板/内部 RPC 常用」端口，
  宁可多扫 30 个也不要漏一个。扫完记得对每个 open 端口做协议判定
  （连上就断 vs 发 GET vs 发 PG 握手），别把「端口开着」当成「服务类型已知」。

用法:
  netrecon.py scan --net 172.18.0.0/24                  # 默认端口表
  netrecon.py scan --net 172.18.0.0/24 --ports 80,7000
  netrecon.py scan --hosts 172.18.0.1,172.18.0.2 --ports default
  netrecon.py --selftest

退出码: 0 有 open 端口 / 3 全关 / 1 参数错误
仅用于已授权测试。
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

# 刻意做全：管理面板、内部 RPC、数据库、消息队列、容器运行时都在里面。
DEFAULT_PORTS = [
    21, 22, 23, 25, 53,
    80, 81, 88, 443, 445,
    1433, 1521, 2375, 2376, 2379, 2380, 3000, 3001, 3128,
    3306, 3389, 4000, 4369, 5000, 5001, 5432, 5433, 5601, 5672,
    5984, 6000, 6379, 6380, 6443, 7000, 7001, 7002, 7077, 7474,
    8000, 8001, 8008, 8080, 8081, 8082, 8083, 8086, 8088, 8090,
    8443, 8500, 8686, 8761, 8888, 8983, 9000, 9001, 9042, 9090,
    9091, 9092, 9093, 9200, 9300, 9418, 9443, 9999,
    10250, 11211, 15672, 27017, 27018, 50070,
]


def parse_ports(spec: str) -> list[int]:
    if not spec or spec == "default":
        return list(DEFAULT_PORTS)
    out: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            out.extend(range(int(a), int(b) + 1))
        else:
            out.append(int(part))
    return sorted({p for p in out if 0 < p < 65536})


def expand_hosts(net: str = "", hosts: str = "") -> list[str]:
    if hosts:
        return [h.strip() for h in hosts.split(",") if h.strip()]
    if net:
        n = ipaddress.ip_network(net, strict=False)
        return [str(h) for h in n.hosts()]
    return []


def probe(host: str, port: int, timeout: float = 0.6) -> tuple[str, int, str]:
    """返回 (host, port, state)。state ∈ open / closed / filtered。

    closed = 对端回了 RST（服务不在，但主机活着）
    filtered = 超时（有防火墙丢包，不能当成端口关）
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        r = s.connect_ex((host, port))
        if r == 0:
            return host, port, "open"
        # ECONNREFUSED=111 → 明确拒绝；其余多为超时/不可达
        return host, port, "closed" if r == 111 else "filtered"
    except socket.timeout:
        return host, port, "filtered"
    except Exception:  # noqa: BLE001
        return host, port, "filtered"
    finally:
        try:
            s.close()
        except Exception:  # noqa: BLE001
            pass


def scan(hosts: list[str], ports: list[int], timeout: float = 0.6,
         workers: int = 64, keep_closed: bool = False) -> list[dict]:
    jobs = [(h, p) for h in hosts for p in ports]
    out: list[dict] = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for host, port, state in ex.map(lambda a: probe(a[0], a[1], timeout), jobs):
            if state == "open" or (keep_closed and state != "filtered"):
                out.append({"host": host, "port": port, "state": state})
    out.sort(key=lambda x: (x["host"], x["port"]))
    return out


def _selftest() -> int:
    fails = 0

    def chk(name, cond, extra=""):
        nonlocal fails
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + str(extra)) if extra else ''}")
        if not cond:
            fails += 1

    # 端口表的关键性质：必须含 7000（曾漏过），且覆盖常见服务
    chk("默认端口表含 7000", 7000 in DEFAULT_PORTS)
    for p in (80, 443, 5432, 6379, 8080, 9200, 27017, 2375):
        chk(f"默认端口表含 {p}", p in DEFAULT_PORTS)
    chk("端口表无重复", len(DEFAULT_PORTS) == len(set(DEFAULT_PORTS)))
    chk("端口都在合法范围", all(0 < p < 65536 for p in DEFAULT_PORTS))

    chk("parse_ports default", parse_ports("default") == list(DEFAULT_PORTS))
    chk("parse_ports 逗号", parse_ports("80,7000") == [80, 7000])
    chk("parse_ports 区间", parse_ports("7998-7002") == [7002, 7998] or
        parse_ports("7000-7002") == [7000, 7001, 7002])
    chk("parse_ports 去重排序", parse_ports("80,80,22") == [22, 80])

    chk("expand_hosts 单主机", expand_hosts(hosts="1.2.3.4") == ["1.2.3.4"])
    hs = expand_hosts(net="172.18.0.0/30")
    chk("expand_hosts CIDR 去掉网络/广播", hs == ["172.18.0.1", "172.18.0.2"], hs)

    # 真起一个本地监听，扫回来必须报 open；同网段一个必然关的端口不会误报 open
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    try:
        res = scan(["127.0.0.1"], [port], timeout=1.0)
        chk("扫到本地监听端口为 open",
            len(res) == 1 and res[0]["state"] == "open", res)
        _, _, st = probe("127.0.0.1", 1, timeout=0.5)
        chk("必然关闭的端口不是 open", st != "open", st)
    finally:
        srv.close()

    print(f"\n{'全部通过' if not fails else f'{fails} 项失败'}")
    return 0 if not fails else 1


def main(argv: list[str]) -> int:
    if "--selftest" in argv:
        return _selftest()
    ap = argparse.ArgumentParser(prog="netrecon", description="内网主机/端口扫描")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("scan")
    p.add_argument("--net", default="", help="CIDR，如 172.18.0.0/24")
    p.add_argument("--hosts", default="", help="逗号分隔的 IP 列表（与 --net 二选一）")
    p.add_argument("--ports", default="default",
                   help="default 或 80,7000 或 7000-7010")
    p.add_argument("--timeout", type=float, default=0.6)
    p.add_argument("--workers", type=int, default=64)
    p.add_argument("--keep-closed", action="store_true", help="也输出明确 refuse 的端口")
    p.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    hosts = expand_hosts(a.net, a.hosts)
    if not hosts:
        print("需要 --net 或 --hosts", file=sys.stderr)
        return 1
    ports = parse_ports(a.ports)
    print(f"[scan] {len(hosts)} 主机 × {len(ports)} 端口 = {len(hosts) * len(ports)} 次探测")
    res = scan(hosts, ports, a.timeout, a.workers, a.keep_closed)
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    else:
        if not res:
            print("  没有 open 端口。注意 filtered 不等于 closed：可能只是防火墙丢包")
        for r in res:
            print(f"  {r['host']}:{r['port']:<6} {r['state']}")
    return 0 if any(r["state"] == "open" for r in res) else 3


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
