"""P91 sweep：立足点只读侦察（9 条固定命令一次跑完）。

依据：多阶段题第二跳的入口几乎全在立足点后的第一屏：/etc/hosts、ip route、ip neigh、
ss -lntup、entrypoint.sh、.bash_history、env。模型常只 `id` 一下就猜下一步。
rui-ctf-agent 把这件事做成代码角色（9 条只读命令、单条超时、结果进图并自动扫旗）。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import sweep as W  # noqa: E402


class _FakeSession:
    """按发送顺序返回预置输出的假会话。"""

    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.sent: list[str] = []
        self.cursor = 0
        self.text = ""

    async def send(self, data, *, newline=True):
        self.sent.append(data)
        if self.chunks:
            self.text += self.chunks.pop(0)

    def read(self, *, since=None, limit=2000):
        start = since if since is not None else 0
        start = max(0, min(start, len(self.text)))
        out = self.text[start:start + limit]
        return out, len(self.text)


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_nine_commands_cover_recon_and_flags():
    cmds = [c[1] for c in W.SWEEP_CMDS]
    assert len(W.SWEEP_CMDS) == 9
    joined = " ".join(cmds)
    for must in ("cat /etc/hosts", "ip route", "ss -lntup", "env", "crontab -l",
                 "find / -iname '*flag*'", "grep -rIl 'flag{'"):
        assert must in joined, must
    # 全部只读：不允许出现写/删/改
    for bad in ("rm -rf", "> /etc", "chmod", "useradd", "dd if="):
        assert bad not in joined, bad


def test_run_through_returns_per_command_output():
    sess = _FakeSession(["uid=33(www-data)\n", "172.20.0.5\n", "172.20.0.2 oa\n"])
    items = _run(W.run_through(sess, per_cmd_wait=0.0))
    assert items and "www-data" in items[0]["output"]
    assert len(sess.sent) >= 3
    assert "=== " in sess.sent[0]
    text = W.render(items)
    assert "立足点只读侦察" in text and "身份和系统" in text


def test_summarize_counts_hosts_and_listens():
    items = [{"title": "x", "kind": "surface",
              "output": "172.20.0.2\n172.20.0.3\nLISTEN 0 80 0.0.0.0:80\nflag{abc}"}]
    s = W.summarize(items)
    assert "3 个地址" in s and "1 个监听" in s, s


def test_empty_session_message():
    assert "没有输出" in W.render([])
