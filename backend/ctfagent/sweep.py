"""sweep（P91）：拿到立足点后，把"只读侦察 + 找旗"的 9 条命令一次跑完。

## 为什么

多阶段题（b-01/02/03、MIP_*、Attack-Full-Chain-*）第二跳的入口几乎全在"立足点之后的第一屏输出"里：
`/etc/hosts`、`ip route`、`ip neigh`、`ss -lntup`、`entrypoint.sh`、`.bash_history`、`env`。
模型经常只 `id` 一下就去猜下一步；rui-ctf-agent 把这件事做成代码角色（`rui/scout.py` 的 sweep）：
9 条只读命令、单条 14s 超时、结果直接进图并自动扫旗。

## 做法

`run_through(sess, ...)`：通过现有的 `interactive_session` 句柄逐条发命令。
每条命令都带一个不可预测、带 rc 的完成 marker；读到 marker 才发下一条，不能用固定 sleep
猜命令已经结束。单条与总 deadline 都是真实墙钟，超时保留部分输出、尽力 Ctrl-C，然后停止
本次 sweep，避免慢命令的迟到输出被归给下一条命令。
"""
from __future__ import annotations

import asyncio
import inspect
import re
import uuid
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
_READ_LIMIT = 20000
_OUTPUT_LIMIT = 4000


def _cursor(sess: Any) -> int:
    """取当前输出末尾；status().buffered 不会额外消费交互会话的旧输出。"""
    try:
        status = sess.status()
        buffered = status.get("buffered")
        if isinstance(buffered, int):
            return max(0, buffered)
    except Exception:
        pass
    try:
        return max(0, int(sess.read(since=None, limit=1)[1]))
    except Exception:
        return 0


def _wrapped_command(title: str, cmd: str, token: str) -> str:
    # 回显里的格式串仍是 %%s（实际为 %s），不会误匹配下面的数字 rc marker。
    return (
        f"echo '=== {title} ==='; {{ {cmd}; }}; __ctf_sweep_rc=$?; "
        f"printf '\\n__CTF_SWEEP_DONE_{token}_RC=%s__\\n' \"$__ctf_sweep_rc\""
    )


async def _read_until_marker(
    sess: Any, *, cursor: int, token: str, deadline: float, poll_interval: float,
) -> tuple[str, int | None, bool]:
    """流式读到本命令 marker，返回 (marker 前的输出, rc, 是否超时)。

    每次按返回长度推进游标，而不是反复只读第一屏；保留一小段 tail，因而 marker
    横跨两个 read chunk 也能识别。读取异常不改变命令归属，最终由 deadline 收口。
    """
    loop = asyncio.get_running_loop()
    marker = re.compile(rf"__CTF_SWEEP_DONE_{re.escape(token)}_RC=(\d{{1,3}})__")
    pieces: list[str] = []
    tail = ""
    read_cursor = cursor
    while True:
        try:
            chunk, _ = sess.read(since=read_cursor, limit=_READ_LIMIT)
        except Exception:
            chunk = ""
        if chunk:
            # InteractiveSession 的返回值是 consumed；旧 fake 则可能返回总末尾。
            # 对已读 chunk 来说，旧游标 + 实际长度在两种实现里都正确且不会跳读。
            read_cursor += len(chunk)
            tail += chunk
            match = marker.search(tail)
            if match is not None:
                pieces.append(tail[:match.start()])
                return "".join(pieces), int(match.group(1)), False
            keep = len(token) + 64
            if len(tail) > keep:
                pieces.append(tail[:-keep])
                tail = tail[-keep:]
        left = deadline - loop.time()
        if left <= 0:
            return "".join(pieces) + tail, None, True
        await asyncio.sleep(min(max(0.0, poll_interval), left))


async def _try_interrupt(sess: Any) -> bool:
    """尽力中断当前前台命令；任何清理失败都不能诱发继续盲发。"""
    try:
        interrupt = getattr(sess, "interrupt", None)
        if callable(interrupt):
            result = interrupt()
            if inspect.isawaitable(result):
                await asyncio.wait_for(result, timeout=0.25)
            return True
    except Exception:
        pass
    try:
        await asyncio.wait_for(sess.send("\x03", newline=False), timeout=0.25)
        return True
    except TypeError:
        # 兼容没有 newline 参数的轻量会话包装；真实 InteractiveSession 支持原字节发送。
        try:
            await asyncio.wait_for(sess.send("\x03"), timeout=0.25)
            return True
        except Exception:
            return False
    except Exception:
        return False


def _item(title: str, kind: str, output: str, rc: int | None, **extra: Any) -> dict:
    clean = _strip_ansi(output).strip()
    item = {
        "title": title,
        "kind": kind,
        "output": clean[:_OUTPUT_LIMIT],
        "rc": rc,
    }
    if len(clean) > _OUTPUT_LIMIT:
        item["truncated"] = True
    item.update(extra)
    return item


async def run_through(
    sess: Any, *, per_cmd_wait: float | None = None,
    total_max: float = TOTAL_MAX_SEC,
    per_cmd_timeout: float = PER_CMD_TIMEOUT,
    poll_interval: float = 0.1,
) -> list[dict]:
    """逐条跑 SWEEP_CMDS，返回带 ``rc`` 的 ``[{title, kind, output, rc}]``。

    ``per_cmd_wait`` 仅为旧调用保留：正数现在表示单条超时，不再是固定 sleep；
    新代码应使用 ``per_cmd_timeout``。超时项带 ``timeout=True`` 和已捕获的部分输出，
    随后立即结束本轮，不会把后续命令写进仍在运行的前台进程。
    """
    out: list[dict] = []
    loop = asyncio.get_running_loop()
    try:
        total = float(total_max if total_max is not None else TOTAL_MAX_SEC)
    except (TypeError, ValueError):
        total = float(TOTAL_MAX_SEC)
    try:
        per = float(per_cmd_timeout)
    except (TypeError, ValueError):
        per = float(PER_CMD_TIMEOUT)
    if per_cmd_wait is not None:
        try:
            legacy = float(per_cmd_wait)
            if legacy > 0:
                per = legacy
        except (TypeError, ValueError):
            pass
    if per <= 0:
        per = float(PER_CMD_TIMEOUT)
    deadline = loop.time() + max(0.0, total)

    for title, cmd, kind in SWEEP_CMDS:
        left = deadline - loop.time()
        if left <= 0:
            out.append({"title": "（总预算耗尽）", "kind": "note", "rc": None,
                        "output": "后面的命令没跑：本回合时间不够，下回合继续。"})
            break
        command_deadline = min(deadline, loop.time() + per)
        token = uuid.uuid4().hex
        cursor = _cursor(sess)
        try:
            await asyncio.wait_for(
                sess.send(_wrapped_command(title, cmd, token)),
                timeout=max(0.001, command_deadline - loop.time()),
            )
        except asyncio.TimeoutError:
            interrupted = await _try_interrupt(sess)
            out.append(_item(
                title, kind, "", None, timeout=True, interrupted=interrupted,
                note="发送命令时超过 deadline；已停止后续命令，避免串台。",
            ))
            break
        except Exception as e:  # noqa: BLE001
            out.append(_item(title, kind, "", None, error=f"发送失败：{e}"))
            break

        text, rc, timed_out = await _read_until_marker(
            sess, cursor=cursor, token=token, deadline=command_deadline,
            poll_interval=poll_interval,
        )
        if timed_out:
            interrupted = await _try_interrupt(sess)
            out.append(_item(
                title, kind, text, None, timeout=True, interrupted=interrupted,
                note="命令超过单条或总 deadline；保留部分输出并尝试 Ctrl-C，后续命令未发送。",
            ))
            break
        out.append(_item(title, kind, text, rc))
    return out


def _strip_ansi(s: str) -> str:
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", str(s or ""))


def render(items: list[dict], *, max_chars: int = 6000) -> str:
    """渲染成给模型的文本（带标题分隔；旗会被工具包装层自动扫到并提交）。"""
    if not items:
        return "（没有输出：会话可能已退出，或命令还没回显）"
    lines: list[str] = ["【立足点只读侦察（代码跑的 9 条固定命令）】"]
    for it in items:
        state = ""
        if "rc" in it:
            state = f" rc={'timeout' if it.get('rc') is None else it['rc']}"
        lines.append(f"--- {it['title']} [{it['kind']}]{state} ---")
        lines.append(str(it.get("output") or "")[:1800])
        if it.get("note"):
            lines.append(str(it["note"]))
    return "\n".join(lines)[:max_chars]


def summarize(items: list[dict]) -> str:
    """给日志/黑板用的一句话摘要：抓到几张网、几个监听、几处旗线索。"""
    blob = "\n".join(str(i.get("output") or "") for i in items)
    nets = len(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", blob)))
    listens = len(re.findall(r"LISTEN", blob, re.I))
    flagfiles = len(re.findall(r"flag", blob, re.I))
    return f"扫到 {nets} 个地址、{listens} 个监听、{flagfiles} 处 flag 线索"
