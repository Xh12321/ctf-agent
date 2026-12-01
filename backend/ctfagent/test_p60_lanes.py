"""P60：附件分诊 + 双车道/自检的静态回归。"""
from __future__ import annotations

import sys
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_write_triage_zip(tmp_path):
    from backend.ctfagent.benchmark import _write_triage

    zpath = tmp_path / "a.zip"
    with zipfile.ZipFile(zpath, "w") as z:
        z.writestr("src/readme.txt", "hello")
        z.writestr("../evil.txt", "nope")
    (tmp_path / "raw.bin").write_bytes(b"\x7fELF" + b"\x00" * 16)

    _write_triage(tmp_path, ["a.zip", "raw.bin"])
    triage = (tmp_path / "TRIAGE.txt").read_text(encoding="utf-8")
    assert "a.zip" in triage and "raw.bin" in triage
    assert "ELF" in triage
    assert (tmp_path / "a.zip_extracted" / "src" / "readme.txt").is_file()
    # zip-slip 路径不得落盘
    assert not (tmp_path / "evil.txt").exists()


def test_dual_lane_wired():
    src = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    assert "benchmark_scene_slots" in src
    assert "benchmark_attach_slots" in src
    assert "lane_scene_cap" in src
    assert "platform_self_check" in src
    assert "db.ensure_alive()" in src


def test_db_ensure_alive(tmp_path, monkeypatch):
    import asyncio

    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "data_dir", str(tmp_path), raising=False)
    from backend.ctfagent import db as db_mod

    async def scenario():
        d = db_mod.Database(str(tmp_path / "t.db"))
        await d.connect()
        await d.close()
        rebuilt = await d.ensure_alive()
        assert rebuilt is True
        rows = await d.fetchall("SELECT 1 AS x")
        assert rows
        await d.close()

    asyncio.run(scenario())
