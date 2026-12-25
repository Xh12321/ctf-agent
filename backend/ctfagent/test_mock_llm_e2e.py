"""整轮闭环的回归闸：mock LLM 驱动真 `pi` CLI，跑完 autopilot→起题→解题→交旗→收口。

为什么单独一条用例：它比别的用例慢（约 5–10 秒，要起后端子进程 + pi 进程），但它验的是
**别的东西验不了的那一段**——工具清单下发、工具回执、`report_flag` 的闸门、平台判题、
落库、收口写状态、复盘读数，全在一条真链路上串起来。桩和假仓库只能各验一段。

没有 `pi` CLI 时跳过（它不在仓库里）：`npm install -g @earendil-works/pi-coding-agent`。
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import shutil
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]
DEMO = REPO / "tools" / "local_range" / "e2e_demo.py"


def _pi_bin() -> str:
    explicit = (os.environ.get("CTF_AGENT_PI_BIN") or "").strip()
    if explicit and pathlib.Path(explicit).exists():
        return explicit
    found = shutil.which("pi") or shutil.which("pi", path=str(pathlib.Path.home() / ".local" / "bin"))
    if found:
        return found
    cand = pathlib.Path.home() / ".local" / "bin" / "pi"
    return str(cand) if cand.exists() else ""


pytestmark = pytest.mark.skipif(
    not _pi_bin(), reason="没装 pi CLI（npm install -g @earendil-works/pi-coding-agent）",
)


def _demo(tmp_path, *extra):
    spec = importlib.util.spec_from_file_location("ctfagent_e2e_demo", DEMO)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)          # type: ignore[union-attr]
    return mod.main(["--workdir", str(tmp_path / "demo"), *extra])


def test_mock_llm_drives_one_full_round(tmp_path, capsys):
    rc = _demo(tmp_path)
    out = capsys.readouterr().out
    if rc != 0:                     # 失败时把整份核对表打出来；别塞进 assert 消息
        print(out)                  # （超长 assertion payload 会让 pytest 自己崩在 longrepr 上）
    assert rc == 0
    # 断言的是"闭环"，不是"模型聪明"：每一环都得有回执
    assert "✅ 闭环跑通" in out
    for mark in ("autopilot 从平台拉到题", "autopilot 起题成功", "平台判对 flag",
                 "收口：容器已 close", "flag 落库且判对", "题收口", "run 正常结束",
                 "usage（调用数/token）真落库", "复盘表难度/旗数不是 unknown/0"):
        assert f"✅ {mark}" in out, f"{mark} 没过：\n{out}"


def test_demo_reports_failure_when_flag_never_arrives(tmp_path):
    """反证：换一份"只看一眼、永不交旗"的剧本，闭环必须判失败（别让自检永远绿）。"""
    script = tmp_path / "script.json"
    script.write_text(
        '[{"note": "只看一眼", "tool": "http_request",'
        ' "args": {"url": "{target}/login", "method": "GET"}}]',
        encoding="utf-8",
    )
    rc = _demo(tmp_path, "--script", str(script), "--timeout", "15")
    assert rc == 1, "没交旗却判通过 = 自检形同虚设"
