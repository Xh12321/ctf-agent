"""交互式会话环境隔离与 1MB ring-buffer 全局偏移回归。"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.interactive import InteractiveSession  # noqa: E402


def test_subprocess_environment_does_not_leak_platform_secrets(monkeypatch, tmp_path):
    secret_names = (
        "DEEPSEEK_API_KEY", "API_KEY", "BENCHMARK_TOKEN", "BENCHMARK_BASE_URL",
        "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY", "UNRELATED_PRIVATE_TOKEN",
    )
    for key in secret_names:
        monkeypatch.setenv(key, "SECRET-VALUE-" + key)

    async def scenario():
        sess = InteractiveSession("env-check", "env", cwd=str(tmp_path))
        await sess.start()
        try:
            for _ in range(100):
                if sess.exited:
                    break
                await asyncio.sleep(0.02)
            output, _ = sess.read(since=0, limit=20000)
            assert sess.exited, "env 子进程应已退出"
            for key in secret_names:
                assert key not in output
                assert "SECRET-VALUE-" + key not in output
            assert "PATH=" in output
        finally:
            await sess.close()

    asyncio.run(scenario())


def test_ring_buffer_offsets_and_sequential_reads_after_one_megabyte():
    sess = InteractiveSession("offset-check", "unused")
    sess._append_output("a" * 600_000)
    sess._append_output("b" * 600_000)

    assert sess.base_offset == 200_000
    assert sess.total_written == 1_200_000
    assert sess.buf_len == 1_000_000
    retained = "a" * 400_000 + "b" * 600_000

    # 自动续读必须从 consumed 接着走，不能因首块被部分裁剪而跳过一个字符。
    pieces = []
    offsets = []
    while True:
        out, offset = sess.read(limit=173_211)
        pieces.append(out)
        offsets.append(offset)
        if offset == sess.total_written:
            break
        assert out
    assert "".join(pieces) == retained
    assert offsets[-1] == 1_200_000
    assert len(set(offsets)) == len(offsets)

    # 旧偏移被裁剪时钳到 base_offset；仍保留的任意全局偏移则可精确回读。
    out, offset = sess.read(since=0, limit=250)
    assert out == retained[:250]
    assert offset == sess.base_offset + 250
    out, offset = sess.read(since=599_995, limit=210)
    assert out[:5] == "a" * 5
    assert out[5:15] == "b" * 10
    assert offset == 599_995 + 210
