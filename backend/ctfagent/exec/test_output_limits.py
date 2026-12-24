"""P1：run_shell 命令输出的内存/磁盘资源保护回归。"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import shlex
import stat
import sys
import time

import pytest

from .guard import GuardDecision
from .runner import run_shell


_MEMORY_ENV = "CTF_AGENT_CMD_MAX_BUFFER_BYTES"
_OUTPUT_ENV = "CTF_AGENT_CMD_MAX_OUTPUT_BYTES"


class _AllowGuard:
    objective = "flag"

    def check_command(self, command):  # noqa: ANN001, ARG002
        return GuardDecision(True, "", "ok")


def _python(code: str) -> str:
    return f"{shlex.quote(sys.executable)} -u -c {shlex.quote(code)}"


def _set_limits(monkeypatch, memory: int, output: int) -> None:
    monkeypatch.setenv(_MEMORY_ENV, str(memory))
    monkeypatch.setenv(_OUTPUT_ENV, str(output))


def _assert_group_gone(pgid: int) -> None:
    """进程组中的孤儿可能短暂处于 zombie，给系统 reaper 一个短窗口。"""
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)
    pytest.fail(f"process group {pgid} still exists after output_limit kill")


def test_ordinary_output_is_unchanged_and_never_spills(monkeypatch, tmp_path: Path):
    _set_limits(monkeypatch, memory=4096, output=16384)
    result = asyncio.run(run_shell(
        _python("import os; os.write(1, b'stdout:ok\\n'); os.write(2, b'stderr:ok\\n')"),
        cwd=str(tmp_path), guard=_AllowGuard(), timeout=5,
    ))

    assert result.exit_code == 0
    assert result.stdout == "stdout:ok\n"
    assert result.stderr == "stderr:ok\n"
    assert result.partial_output == ""
    assert result.raw_stdout_path == ""
    assert result.raw_stderr_path == ""
    assert result.output_limit == {}
    assert not (tmp_path / "raw").exists()


def test_soft_limit_keeps_bounded_head_tail_and_complete_raw_streams(
    monkeypatch, tmp_path: Path,
):
    memory = 8192
    _set_limits(monkeypatch, memory=memory, output=1024 * 1024)
    code = """
import os
out = b'OUT-BEGIN|' + bytes(range(256)) * 1024 + b'|OUT-END'
err = b'ERR-BEGIN|' + bytes(reversed(range(256))) * 1024 + b'|ERR-END'
os.write(1, out)
os.write(2, err)
"""
    result = asyncio.run(run_shell(
        _python(code), cwd=str(tmp_path), guard=_AllowGuard(), timeout=10,
    ))

    expected_out = b"OUT-BEGIN|" + bytes(range(256)) * 1024 + b"|OUT-END"
    expected_err = b"ERR-BEGIN|" + bytes(reversed(range(256))) * 1024 + b"|ERR-END"
    assert result.exit_code == 0
    assert result.stdout.startswith("OUT-BEGIN|")
    assert result.stdout.endswith("|OUT-END")
    assert result.stderr.startswith("ERR-BEGIN|")
    assert result.stderr.endswith("|ERR-END")
    assert "bounded head/tail preview" in result.stdout
    assert "raw file complete" in result.stdout

    # 结果正文只有有界 head/tail 和一条短标记，不再随原始输出线性增长。
    # 非 UTF-8 字节会以 U+FFFD 替换，按字符数检查预览，原始字节由上方文件断言验证。
    assert len(result.stdout) <= memory + 1024
    assert len(result.stderr) <= memory + 1024
    assert Path(result.raw_stdout_path).read_bytes() == expected_out
    assert Path(result.raw_stderr_path).read_bytes() == expected_err
    assert Path(result.raw_stdout_path).parent == tmp_path / "raw"
    assert Path(result.raw_stderr_path).parent == tmp_path / "raw"
    assert result.raw_stdout_path != result.raw_stderr_path
    assert stat.S_IMODE(os.stat(result.raw_stdout_path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(result.raw_stderr_path).st_mode) == 0o600

    assert result.output_limit["kind"] == "memory"
    assert result.output_limit["terminated"] is False
    for name, raw_path in (
        ("stdout", result.raw_stdout_path),
        ("stderr", result.raw_stderr_path),
    ):
        stream = result.output_limit["streams"][name]
        assert stream["preview_bytes"] <= memory
        assert stream["memory_truncated"] is True
        assert stream["hard_truncated"] is False
        assert stream["raw_complete"] is True
        assert stream["raw_path"] == raw_path


def test_hard_limit_truncates_raw_with_evidence_and_reaps_process_group(
    monkeypatch, tmp_path: Path,
):
    memory = 2048
    hard = 16384
    _set_limits(monkeypatch, memory=memory, output=hard)
    result = asyncio.run(run_shell(
        _python(
            "import os; os.write(1, b'HARD-BEGIN\\n'); "
            "exec('while True:\\n os.write(1, b\\\"x\\\" * 65536)')"
        ),
        cwd=str(tmp_path), guard=_AllowGuard(), timeout=10,
    ))

    info = result.output_limit
    assert result.exit_code == -1
    assert result.failure_class == "output_limit"
    assert result.category == "output_limit"
    assert result.reason.startswith("output_limit:")
    assert result.partial_output == result.stdout
    assert "output_limit:" in result.stderr
    assert info["kind"] == "hard"
    assert info["stream"] == "stdout"
    assert info["terminated"] is True
    assert info["hard_limit_bytes"] == hard
    assert info["process_group_id"] > 0

    stdout_info = info["streams"]["stdout"]
    assert stdout_info["captured_bytes"] == hard
    assert stdout_info["preview_bytes"] <= memory
    assert stdout_info["hard_truncated"] is True
    assert stdout_info["raw_complete"] is False
    raw = Path(result.raw_stdout_path).read_bytes()
    assert len(raw) == hard
    assert raw.startswith(b"HARD-BEGIN\n")
    assert "HARD LIMIT" in result.stdout
    assert "raw file truncated" in result.stdout
    assert len(result.stdout.encode("utf-8")) <= memory + 1024
    _assert_group_gone(int(info["process_group_id"]))


def test_hard_limit_below_memory_limit_still_leaves_partial_raw_file(
    monkeypatch, tmp_path: Path,
):
    _set_limits(monkeypatch, memory=65536, output=4096)
    result = asyncio.run(run_shell(
        _python(
            "import os; os.write(1, b'BEGIN|'); "
            "exec('while True:\\n os.write(1, b\\\"z\\\" * 65536)')"
        ),
        cwd=str(tmp_path), guard=_AllowGuard(), timeout=10,
    ))

    assert result.exit_code == -1
    assert result.output_limit["kind"] == "hard"
    assert result.output_limit["streams"]["stdout"]["preview_bytes"] <= 4096
    raw = Path(result.raw_stdout_path).read_bytes()
    assert len(raw) == 4096
    assert raw.startswith(b"BEGIN|")
    _assert_group_gone(int(result.output_limit["process_group_id"]))


def test_timeout_partial_output_semantics_are_preserved(monkeypatch, tmp_path: Path):
    _set_limits(monkeypatch, memory=4096, output=16384)
    result = asyncio.run(run_shell(
        _python("import os, time; os.write(1, b'partial banner\\n'); time.sleep(30)"),
        cwd=str(tmp_path), guard=_AllowGuard(), timeout=1,
    ))

    assert result.exit_code == -1
    assert result.stdout == "partial banner\n"
    assert result.partial_output == "partial banner\n"
    # 2026-12-07 起显式 timeout 是总墙钟上限：静默到点走总墙钟分支，
    # 但既有 "timeout after Ns" 前缀与 failure_class 保持不变。
    assert result.stderr.startswith("timeout after 1s"), result.stderr
    assert "wall-clock hard limit" in result.stderr, result.stderr
    assert result.failure_class == "infra"
    assert result.raw_stdout_path == ""
    assert result.raw_stderr_path == ""
    assert result.output_limit == {}
    assert not (tmp_path / "raw").exists()
