#!/usr/bin/env python3
"""内网测绘：fscan / nmap 包装与输出解析（P42-3、P42-5）。

## 为什么要这一层

内网题的时间几乎全花在"多目标 × 多端口 × 多协议"的组合上。实测（BCTF / 托管那轮）：
`com-1-005 三层内网-嵌套 SSRF` 四次尝试零 flag，`com-1-008 IPTV运维网络渗透`
拿到 1 个 flag 后空转 42 分钟 —— 前者缺"通道"，后者缺"服务枚举广度"。

fscan 一次扫描能把「存活 + 端口 + 服务指纹 + 弱口令」全给你，但**原始输出是几百行文本**，
直接灌进模型上下文会把窗口烧光。所以这里做两件事：

1. 调 fscan / nmap，**限速限时**；
2. 把输出解析成结构化记录，并**只回差异**（已知 host:port 不再重复报）。

## 输出结构

    {
      "alive":   ["10.0.0.5", ...],
      "services":[{"host","port","service","banner"}],
      "web":     [{"url","code","len","title"}],
      "creds":   [{"host","port","kind","user","password"}],
      "vulns":   [{"host","port","kind","detail"}],
      "raw_tail": "最后 N 行（解析失败时兜底看）"
    }
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
_DEFAULT_FSCAN = REPO / "tools" / "bin" / "fscan"

# fscan 2.2.2 的几类输出行
_RE_OPEN = re.compile(r"^(?P<host>\d{1,3}(?:\.\d{1,3}){3}):(?P<port>\d{1,5})\s+open", re.I)
_RE_SVC = re.compile(r"^\[\*\]\s+(?P<host>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<svc>\S+)\s+\d{1,3}(?:\.\d{1,3}){3}:(?P<port>\d{1,5})")
_RE_CRED = re.compile(
    r"^\[\+\]\s+(?P<host>\d{1,3}(?:\.\d{1,3}){3}):(?P<port>\d{1,5})\s+"
    r"(?P<kind>\S+)\s+(?P<user>\S+)\s+(?P<pw>.+)$")
_RE_WEB = re.compile(
    r"WebTitle:\s*(?P<url>https?://\S+)\s+code:(?P<code>\d+)\s+len:(?P<len>\d+)(?:\s+title:(?P<title>.*))?")
_RE_VULN = re.compile(r"^\[\+\]\s+(?P<host>\d{1,3}(?:\.\d{1,3}){3}):(?P<port>\d{1,5})\s+(?P<kind>MS17-\d+|CVE-\d{4}-\d+)", re.I)
_RE_ALIVE = re.compile(r"^(?:\[\+\])?\s*Alive:\s*(?P<host>\d{1,3}(?:\.\d{1,3}){3})", re.I)


def fscan_bin() -> str | None:
    env = (os.environ.get("CTF_AGENT_FSCAN_BIN") or "").strip()
    for cand in (env, str(_DEFAULT_FSCAN), shutil.which("fscan") or ""):
        if cand and Path(cand).is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def parse_fscan(text: str) -> dict:
    out = {"alive": [], "services": [], "web": [], "creds": [], "vulns": []}
    seen_svc: set[tuple[str, str]] = set()
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        m = _RE_ALIVE.search(line)
        if m:
            h = m.group("host")
            if h not in out["alive"]:
                out["alive"].append(h)
            continue
        m = _RE_CRED.match(line)
        if m:
            out["creds"].append({
                "host": m.group("host"), "port": m.group("port"), "kind": m.group("kind"),
                "user": m.group("user"), "password": m.group("pw").strip(),
            })
            continue
        m = _RE_WEB.search(line)
        if m:
            out["web"].append({
                "url": m.group("url"), "code": m.group("code"),
                "len": m.group("len"), "title": (m.group("title") or "").strip(),
            })
            continue
        m = _RE_VULN.match(line)
        if m:
            out["vulns"].append({"host": m.group("host"), "port": m.group("port"),
                                 "kind": m.group("kind"), "detail": line[:160]})
            continue
        m = _RE_OPEN.match(line)
        if m:
            key = (m.group("host"), m.group("port"))
            if key not in seen_svc:
                seen_svc.add(key)
                out["services"].append({"host": key[0], "port": key[1],
                                        "service": "", "banner": ""})
            continue
        m = _RE_SVC.match(line)
        if m:
            key = (m.group("host"), m.group("port"))
            dup = next((s for s in out["services"]
                        if s["host"] == key[0] and s["port"] == key[1]), None)
            if dup is not None:
                # 先出现 `host:port open`、后出现 `[*] host SSH host:port`：补服务名，不新增条目
                dup["service"] = dup.get("service") or m.group("svc")
                dup["banner"] = dup.get("banner") or line[:160]
            else:
                seen_svc.add(key)
                out["services"].append({"host": key[0], "port": key[1],
                                        "service": m.group("svc"), "banner": line[:160]})
            continue
    return out


def run_fscan(
    targets: str,
    *,
    ports: str = "",
    rate: int = 400,
    timeout: int = 240,
    modules: str = "",
    extra_args: list[str] | None = None,
) -> dict:
    """跑一次 fscan。默认关掉会拖时间的模块（暴破/目录爆破），需要时用 modules 显式开。"""
    exe = fscan_bin()
    if not exe:
        return {"error": "fscan 不可用", "missing": "fscan"}
    rate = max(50, min(int(rate or 400), 2000))
    timeout = max(30, min(int(timeout or 240), 900))
    cmd = [exe, "-h", str(targets), "-t", str(min(rate, 1000)), "-time", str(max(3, timeout // 60 or 3))]
    if ports:
        cmd += ["-p", str(ports)]
    if modules:
        cmd += ["-m", str(modules)]
    cmd += ["-nobr", "-nopoc", "-np"]           # 默认：不暴力破解、不打 PoC、不做存活 ICMP
    if extra_args:
        cmd += [str(a) for a in extra_args]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 30)
    except subprocess.TimeoutExpired as e:
        text = (e.stdout or "") + "\n[timeout]"
        res = parse_fscan(text)
        res["timeout"] = True
        res["raw_tail"] = text[-1500:]
        return res
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)[:200]}
    text = (p.stdout or "") + (("\n" + p.stderr) if p.stderr else "")
    res = parse_fscan(text)
    res["raw_tail"] = text[-1500:]
    return res


def parse_nmap_xml(xml_text: str) -> dict:
    out = {"alive": [], "services": [], "web": [], "creds": [], "vulns": []}
    try:
        root = ET.fromstring(xml_text)
    except Exception:  # noqa: BLE001
        return out
    for host in root.findall("host"):
        st = host.find("status")
        if st is not None and st.get("state") != "up":
            continue
        addr = ""
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr") or ""
        if not addr:
            continue
        if addr not in out["alive"]:
            out["alive"].append(addr)
        for port in host.findall("./ports/port"):
            stt = port.find("state")
            if stt is None or stt.get("state") != "open":
                continue
            svc = port.find("service")
            out["services"].append({
                "host": addr, "port": port.get("portid") or "",
                "service": (svc.get("name") if svc is not None else "") or "",
                "banner": " ".join(filter(None, [
                    (svc.get("product") if svc is not None else "") or "",
                    (svc.get("version") if svc is not None else "") or "",
                ]))[:120],
            })
    return out


def run_nmap_sweep(
    targets: str, *, ports: str = "21,22,23,25,80,88,139,443,445,1433,3306,3389,5432,6379,8080,8443,9000,9200,10250,11211,2375,27017",
    timeout: int = 240, rate: int = 800, service_detect: bool = True,
) -> dict:
    """nmap 兜底（fscan 不可用 / 目标只允许 TCP connect 时）。"""
    exe = shutil.which("nmap")
    if not exe:
        return {"error": "nmap 不可用"}
    timeout = max(30, min(int(timeout or 240), 900))
    cmd = [exe, "-sT", "-Pn", "--open", "-n", "-oX", "-",
           "--max-rate", str(max(100, min(int(rate or 800), 5000))),
           "-p", str(ports or "1-10000"), str(targets)]
    if service_detect:
        cmd += ["-sV", "--version-intensity", "2"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 20)
    except subprocess.TimeoutExpired as e:
        res = parse_nmap_xml(e.stdout or "")
        res["timeout"] = True
        return res
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)[:200]}
    res = parse_nmap_xml(p.stdout or "")
    if not res["services"] and (p.stderr or ""):
        res["raw_tail"] = (p.stderr or "")[-800:]
    return res


def compact(res: dict, *, known: set[tuple[str, str]] | None = None, limit: int = 40) -> dict:
    """只回差异：已经知道的 host:port 不再重复上报。"""
    known = known or set()
    svc = [s for s in res.get("services") or [] if (str(s.get("host")), str(s.get("port"))) not in known]
    creds = res.get("creds") or []
    web = res.get("web") or []
    vulns = res.get("vulns") or []
    return {
        "alive": res.get("alive") or [],
        "new_services": svc[:limit],
        "new_count": len(svc),
        "web": web[:12],
        "creds": creds[:12],
        "vulns": vulns[:12],
        "timeout": bool(res.get("timeout")),
        "error": res.get("error"),
        "raw_tail": (res.get("raw_tail") or "")[-600:],
    }


def main(argv: list[str]) -> int:
    mode = (argv[0] if argv else "").strip().lower()
    rest = argv[1:]
    opts: dict[str, str] = {}
    positional: list[str] = []
    i = 0
    while i < len(rest):
        a = rest[i]
        if a.startswith("--"):
            k = a[2:]
            v = rest[i + 1] if i + 1 < len(rest) else ""
            opts[k] = v
            i += 2
            continue
        positional.append(a)
        i += 1
    targets = (positional[0] if positional else opts.get("target") or "").strip()
    if not targets:
        print("用法: lanrecon.py fscan|nmap <targets> [--ports 80,443] [--rate 400] [--timeout 240] [--modules ssh,ms17010]")
        return 2
    if mode == "fscan":
        res = run_fscan(targets, ports=opts.get("ports", ""), rate=int(opts.get("rate") or 400),
                        timeout=int(opts.get("timeout") or 240), modules=opts.get("modules", ""))
    else:
        res = run_nmap_sweep(targets, ports=opts.get("ports") or
                             "21,22,23,25,80,88,139,443,445,1433,3306,3389,5432,6379,8080,8443,9000,9200,10250,11211,2375,27017",
                             timeout=int(opts.get("timeout") or 240), rate=int(opts.get("rate") or 800))
    print(json.dumps(compact(res), ensure_ascii=False, indent=1))
    return 0 if not res.get("error") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
