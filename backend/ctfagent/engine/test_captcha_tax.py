"""图形码三段读数：出现 / 照做 / 手搓。"""
import pathlib

import pytest

from ctfagent.engine import captcha_tax as ct

REPO = pathlib.Path(__file__).resolve().parents[3]


@pytest.fixture(autouse=True)
def _clean():
    ct.reset()
    yield
    ct.reset()


def test_counts_seen_used_hand():
    ct.note_seen("p")
    ct.note_seen("p")
    ct.note_command("p", "python3 tools/captcha.py solve --file cap.png --ascii")
    ct.note_command("p", "python3 webprobe/authloop.py run --url x")
    ct.note_command("p", "python3 -c \"from PIL import Image; Image.open('a.png').convert('L')\"")
    st = ct.stats("p")
    assert st == {"seen": 2, "used": 2, "hand": 1}
    line = ct.line(["p"])
    assert "出现 2 次" in line and "用了现成工具 2 次（100%）" in line and "手搓线索 1 次" in line


def test_one_command_counts_once_tool_wins():
    # 同一条命令里既提到 captcha.py 又带 PIL：只记"照做"，不重复记手搓
    ct.note_seen("p")
    ct.note_command("p", "python3 -c \"from PIL import Image\" ; python3 tools/captcha.py --help")
    assert ct.stats("p") == {"seen": 1, "used": 1, "hand": 0}


def test_no_captcha_silent_and_aggregates_children():
    assert ct.line(["p"]) == ""
    ct.note_seen("sub1")
    ct.note_command("sub1", "python3 tools/captcha.py solve --file a.png")
    parent_view = ct.stats_many(["parent", "sub1"])
    assert parent_view == {"seen": 1, "used": 1, "hand": 0}
    assert "出现 1 次" in ct.line(["parent", "sub1"])


def test_unrelated_commands_do_not_count():
    ct.note_seen("p")
    ct.note_command("p", "ls -la; cat /etc/passwd; sqlmap -u http://t/x")
    assert ct.stats("p") == {"seen": 1, "used": 0, "hand": 0}
    assert "手搓" not in ct.line(["p"])


def test_wiring_anchors():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "_ct.note_seen(ctx.project_id)" in src
    assert "_ct2.note_command(ctx.project_id, command)" in src
    bm = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    assert "from .engine.captcha_tax import line as _cap_line" in bm
