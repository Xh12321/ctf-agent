"""sweep（P91）：拿到立足点后，把"只读侦察 + 找旗"的 9 条命令一次跑完。

## 为什么

多阶段题（b-01/02/03、MIP_*、Attack-Full-Chain-*）第二跳的入口几乎全在"立足点之后的第一屏输出"里：
`/etc/hosts`、`ip route`、`ip neigh`、`ss -lntup`、`entrypoint.sh`、`.bash_history`、`env`。
模型经常只 `id` 一下就去猜下一步；rui-ctf-agent 把这件事做成代码角色（`rui/scout.py` 的 sweep）：
9 条只读命令、单条 14s 超时、结果直接进图并自动扫旗。

## 做法

`run_through(sess, ...)`：通过现有的 `interactive_session` 句柄逐条发命令、按游标读增量输出；
每条带 `=== 标题 ===` 分隔，返回结构化结果。工具层 `sweep_host(name=...)` 直接调用。
"""
from __future__ import annotations

import asyncio
from typing import Any

# (标题, 命令, 事实类别) —— 全部只读，来自 rui/scout.py:42-56
SWEEP_CMDS: list[tuple[str, str, str]] = [
    ("身份和系统", "id; hostname; uname -a; cat /etc/os-release 2>/dev/null | head -3", "behavior"),
    ("网卡和路由",
     "ip addr 2>/dev/null || ifconfig 2>/dev/null; ip route 2>/dev/null || route -n 2>/dev/null",
     "surface"),
    ("hosts 和邻居", "cat /etc/hosts; ip neigh 2>/dev/null || arp -a 2>/dev/null", "surface"),
    ("监听的端口", "ss -lntup 2>/dev/null || netstat -lntup 2>/dev/null", "surface"),
    ("用户和家目录", "ls -la /home /root 2>/dev/null; cut -d: -f1,3,7 /etc/passwd 2>/dev/null",
     "behavior"),
    ("环境变量", "env; cat /proc/self/environ 2>/dev/null | tr '\\0' '\\n'", "behavior"),
    ("定时任务",
     "crontab -l 2>/dev/null; ls -la /etc/cron* /var/spool/cron 2>/dev/null; cat /etc/crontab 2>/dev/null",
     "behavior"),
    ("名字带 flag 的文件",
     "find / -iname '*flag*' -not -path '/proc/*' -not -path '/sys/*' 2>/dev/null | head -40",
     "surface"),
    ("内容里有旗的文件",
     "grep -rIl 'flag{' / --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev 2>/dev/null | head -20",
     "surface"),
]

PER_CMD_TIMEOUT = 14
TOTAL_MAX_SEC = 120


async def run_through(sess: Any, *, per_cmd_wait: float = 1.6,
                      total_max: float = TOTAL_MAX_SEC) -> list[dict]:
    """通过一个 interactive session 逐条跑 SWEEP_CMDS，返回 [{title, kind, output}]。"""
    out: list[dict] = []
    loop = asyncio.get_event_loop()
    deadline = loop.time() + float(total_max or TOTAL_MAX_SEC)
    for title, cmd, kind in SWEEP_CMDS:
        left = deadline - loop.time()
        if left < 8:
            out.append({"title": "（剩余时间不够）", "kind": "note",
                        "output": "后面的命令没跑：本回合时间不够，下回合继续。"})
            break
        try:
            cursor = sess.read(since=None, limit=1)[1]
        except Exception:
            cursor = 0
        try:
            await sess.send(f"echo '=== {title} ==='; {cmd}")
        except Exception as e:  # noqa: BLE001
            out.append({"title": title, "kind": kind, "output": f"（发送失败：{e}）"})
            continue
        await asyncio.sleep(min(per_cmd_wait, max(1.0, left - 3)))
        try:
            text, _ = sess.read(since=cursor, limit=20000)
        except Exception:
            text = ""
        clean = _strip_ansi(text)
        if clean.strip():
            out.append({"title": title, "kind": kind, "output": clean.strip()[:4000]})
    return out


def _strip_ansi(s: str) -> str:
    import re

    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", str(s or ""))


def render(items: list[dict], *, max_chars: int = 6000) -> str:
    """渲染成给模型的文本（带标题分隔；旗会被工具包装层自动扫到并提交）。"""
    if not items:
        return "（没有输出：会话可能已退出，或命令还没回显）"
    lines: list[str] = ["【立足点只读侦察（代码跑的 9 条固定命令）】"]
    for it in items:
        lines.append(f"--- {it['title']} [{it['kind']}] ---")
        lines.append(str(it.get("output") or "")[:1800])
    return "\n".join(lines)[:max_chars]


def summarize(items: list[dict]) -> str:
    """给日志/黑板用的一句话摘要：抓到几张网、几个监听、几处旗线索。"""
    blob = "\n".join(str(i.get("output") or "") for i in items)
    import re

    nets = len(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", blob)))
    listens = len(re.findall(r"LISTEN", blob, re.I))
    flagfiles = len(re.findall(r"flag", blob, re.I))
    return f"扫到 {nets} 个地址、{listens} 个监听、{flagfiles} 处 flag 线索"
