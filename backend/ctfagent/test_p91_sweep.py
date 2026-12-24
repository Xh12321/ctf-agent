"""P91 sweep：marker、真实 deadline 和按命令归属的行为级测试。"""
from __future__ import annotations

import asyncio
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import sweep as W  # noqa: E402


class _FakeSession:
    """按脚本延迟吐分片；只有脚本末尾的 rc 才会生成本命令 marker。"""

    def __init__(self, scripts):
        self.scripts = list(scripts)
        self.sent: list[str] = []
        self.all_sent: list[str] = []
        self.interrupts = 0
        self.text = ""
        self.current: asyncio.Task | None = None

    async def send(self, data, *, newline=True):
        del newline
        self.all_sent.append(data)
        if data == "\x03":
            self.interrupts += 1
            if self.current is not None and not self.current.done():
                self.current.cancel()
            return
        index = len(self.sent)
        self.sent.append(data)
        match = re.search(r"__CTF_SWEEP_DONE_([0-9a-f]+)_RC=%s__", data)
        assert match, "每条命令必须带唯一 token 和 rc marker"
        token = match.group(1)
        script = self.scripts[index] if index < len(self.scripts) else [(0.0, "", 0)]
        self.current = asyncio.create_task(self._play(script, token))

    async def _play(self, script, token):
        for delay, text, rc in script:
            await asyncio.sleep(delay)
            self.text += text
            if rc is not None:
                self.text += f"\n__CTF_SWEEP_DONE_{token}_RC={rc}__\n"

    def read(self, *, since=None, limit=2000):
        start = len(self.text) if since is None else max(0, min(since, len(self.text)))
        out = self.text[start:start + limit]
        return out, start + len(out)

    def status(self):
        return {"buffered": len(self.text), "exited": False, "exit_code": None}


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def test_nine_commands_cover_recon_and_flags():
    cmds = [c[1] for c in W.SWEEP_CMDS]
    assert len(W.SWEEP_CMDS) == 9
    joined = " ".join(cmds)
    for must in ("cat /etc/hosts", "ip route", "ss -lntup", "env", "crontab -l",
                 "find / -iname '*flag*'", "grep -rIl 'flag{'"):
        assert must in joined, must
    for bad in ("rm -rf", "> /etc", "chmod", "useradd", "dd if="):
        assert bad not in joined, bad


def test_slow_output_waits_for_marker_and_keeps_rc_and_owner():
    sess = _FakeSession([
        [(0.03, "first-part\n", None), (0.03, "first-end\n", 23)],
        [(0.0, "second-only\n", 0)],
    ])
    items = _run(W.run_through(
        sess, per_cmd_wait=0.0, per_cmd_timeout=0.5, total_max=3, poll_interval=0.005,
    ))
    assert len(sess.sent) == 9, "其它八条在正常 marker 后仍应完成"
    assert len(items) == 9
    assert items[0]["output"] == "first-part\nfirst-end"
    assert items[0]["rc"] == 23
    assert items[1]["output"] == "second-only"
    assert items[1]["rc"] == 0
    assert "first-part" not in items[1]["output"], "慢命令迟到输出不能串给下一条"
    tokens = [re.search(r"DONE_([0-9a-f]+)_RC", cmd).group(1) for cmd in sess.sent]
    assert len(set(tokens)) == 9
    text = W.render(items)
    assert "立足点只读侦察" in text and "rc=23" in text


def test_timeout_preserves_partial_output_interrupts_and_stops():
    sess = _FakeSession([
        [(0.0, "partial find output\n", None), (0.5, "late output\n", 0)],
        [(0.0, "MUST_NOT_BE_SENT\n", 0)],
    ])
    items = _run(W.run_through(
        sess, per_cmd_timeout=0.04, total_max=1, poll_interval=0.005,
    ))
    assert len(items) == 1
    assert items[0]["timeout"] is True
    assert items[0]["interrupted"] is True
    assert items[0]["rc"] is None
    assert items[0]["output"] == "partial find output"
    assert "late output" not in items[0]["output"]
    assert len(sess.sent) == 1, "超时后绝不能发下一条命令"
    assert sess.interrupts == 1
    assert "后续命令未发送" in items[0]["note"]


def test_total_deadline_can_expire_before_per_command_deadline():
    sess = _FakeSession([
        [(0.2, "too late\n", 0)],
        [(0.0, "MUST_NOT_BE_SENT\n", 0)],
    ])
    items = _run(W.run_through(
        sess, per_cmd_timeout=1.0, total_max=0.03, poll_interval=0.005,
    ))
    assert len(items) == 1 and items[0]["timeout"] is True
    assert len(sess.sent) == 1


def test_summarize_counts_hosts_and_listens():
    items = [{"title": "x", "kind": "surface",
              "output": "172.20.0.2\n172.20.0.3\nLISTEN 0 80 0.0.0.0:80\nflag{abc}"}]
    s = W.summarize(items)
    assert "3 个地址" in s and "1 个监听" in s, s


def test_empty_session_message():
    assert "没有输出" in W.render([])
