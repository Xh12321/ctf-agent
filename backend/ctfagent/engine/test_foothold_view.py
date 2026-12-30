"""立足点内网视角的判据测试（engine/foothold_view.py）。

锚定的是"拿到了执行权却没看内网"这件事本身：远端 uid 迹象 + 全轮没有视角命令 → 提示一次。
"""
from __future__ import annotations

from pathlib import Path

import pytest

from ctfagent.engine import foothold_view as fv


@pytest.fixture(autouse=True)
def _clean():
    fv.reset()
    yield
    fv.reset()


REMOTE_BODY = (
    "SHELL_OK\n"
    "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n"
    "/var/www/html\n"
)


def test_remote_uid_triggers_once():
    note = fv.observe("p1", text=REMOTE_BODY, command="curl 'http://t/s.php?cmd=id'")
    assert note
    assert "立足点视角" in note
    assert "uid=33" in note
    assert "ip a; ip route; ss -lntp; cat /etc/hosts" in note
    # 同一项目只提示一次
    assert fv.observe("p1", text=REMOTE_BODY, command="curl 'http://t/s.php?cmd=ls /'") == ""


def test_local_id_is_not_a_foothold():
    # 本机 id：演示环境是 uid=1001(user)（带 sudo 组），容器里常见 uid=0(root)
    assert fv.observe("p1", text="uid=0(root) gid=0(root) groups=0(root)", command="id") == ""
    assert fv.observe(
        "p1",
        text="uid=1001(user) gid=1001(user) groups=1001(user),27(sudo),100(users)\n1001",
        command="id; id -u",
    ) == ""


def test_remote_root_counts_when_call_goes_through_url():
    note = fv.observe("p1", text="uid=0(root) gid=0(root)", command="http GET http://t/x.php?cmd=id")
    assert "uid=0" in note


def test_view_before_foothold_suppresses():
    assert fv.observe("p1", text="", command="curl -s http://t/s.php?cmd=ip route") == ""
    assert fv.observe("p1", text=REMOTE_BODY, command="curl 'http://t/s.php?cmd=id'") == ""


def test_view_after_foothold_suppresses_but_keeps_state():
    assert fv.observe("p2", text="", command="ss -lntp") == ""
    assert fv.observe("p2", text=REMOTE_BODY, command="curl http://t/s.php?cmd=id") == ""
    assert fv.stats()["p2"]["viewed"] is True


def test_is_view_variants():
    for cmd in (
        "ip a",
        "ip -4 addr show",
        "ip route",
        "ip neigh",
        "/sbin/route -n",
        "ss -lntp",
        "ss -tlnp",
        "netstat -lnt",
        "cat /etc/hosts",
        "arp -a",
        "ifconfig -a",
    ):
        assert fv.is_view(cmd), cmd
    for cmd in ("ls -la /var/www", "cat /etc/passwd", "curl http://t/?cmd=id", "sshd -T"):
        assert not fv.is_view(cmd), cmd


def test_foot_uid_only_from_uid_line():
    assert fv.foot_uid("uid=33(www-data)") == "33"
    assert fv.foot_uid("nothing here") == ""
    assert fv.foot_uid("uuid=33") == ""
    assert fv.foot_uid("uid=0(root)", "curl http://t/s.php?cmd=id") == "0"
    assert fv.foot_uid("uid=0(root)", "id") == ""
    assert fv.foot_uid("uid=1001(user) gid=1001(user)", "id; id -u") == ""
    assert fv.foot_uid("uid=1001(user)", "http GET http://t/x.php?cmd=id") == "1001"
    assert fv.foot_uid("uid=48(apache)", "ls") == "48"


def test_projects_are_independent():
    assert fv.observe("p1", text="", command="ip a") == ""
    note = fv.observe("p2", text=REMOTE_BODY, command="curl http://t/s.php?cmd=id")
    assert note
    assert fv.stats()["p1"]["nudged"] is False
    assert fv.stats()["p2"]["nudged"] is True


def test_stats_shape_and_reset():
    assert fv.stats() == {}
    fv.observe("p1", text=REMOTE_BODY, command="curl http://t/s.php?cmd=id")
    st = fv.stats()["p1"]
    assert st == {"foothold": True, "uid": "33", "viewed": False, "nudged": True}
    fv.reset()
    assert fv.stats() == {}


def test_nudge_text_is_plain_string():
    txt = fv.nudge_text("0")
    assert isinstance(txt, str)
    assert "不要从攻机直连" in txt


def test_wired_into_three_tool_paths():
    """接线锚定：run_cmd / http_request / interactive_session 三条路径各挂一次。

    第三条（2026-12-24 补）：webshell 与 ssh/nc 的 shell 多半走交互式会话。
    """
    src = (
        Path(__file__).resolve().parents[1] / "agents" / "tools.py"
    ).read_text(encoding="utf-8")
    assert src.count('_tool_hint(ctx, "foothold-view", _fv_note)') == 2
    assert src.count("from ..engine import foothold_view as _fv") == 3
    assert src.count('_tool_hint(ctx, "foothold-view", note)') == 1
