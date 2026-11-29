"""2026-11-10 第六轮：图像验证码识别（captcha.py）的回归测试。

## 这道题卡在哪（Rusty Bank，300 分）

参考解流程：读 `/captcha.bmp` → `/verify?code=` → `/challenge` → 解 PoW
→ 并发 `/redeem` 复用 nonce 刷余额 → `/buy?item=flag`。

日志显示 agent 把前面全部搞清了（`/account`、`/b`、`/challenge`、`/redeem`
语义、竞态点都识别对了），**唯一卡住的是 captcha 识别**：
它连续 10+ 轮用纯 Python 手写 BMP 解析 + ASCII 渲染，
字能看见但读不准，最后整题放弃。

## 本工具的定位（诚实的能力边界）

- **强项：切分 + 逐块 ASCII 渲染**。实测始终正确，模型/人眼直接读即可。
- **弱项：通用自动识别**。模板匹配依赖"目标字体 == 模板字体"，
  字体未知时泛化准确率很低（手写 5x7 模板 25%，系统字体渲染模板 0%）。
- **解法：`--learn` 自举**。字体固定时用目标自身的 3~5 个样本学模板，
  实测准确率 0% → 75%（6/8）。

测试因此重点锁"切分质量"与"学习闭环"，而不是"通用识别准确率"。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TOOL = REPO / "tools" / "captcha.py"
sys.path.insert(0, str(REPO / "tools"))


def _run(*args: str, timeout: int = 90) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(TOOL), *args],
                          capture_output=True, text=True, timeout=timeout)


def _font():
    import captcha as C

    for p in C._FONT_CANDIDATES:
        if os.path.exists(p):
            return p
    return None


def _make_captcha(code: str, seed: int = 1):
    """合成一张与 Rusty Bank 同规格（272x66 24bit）的带噪验证码。"""
    import random

    from PIL import Image, ImageDraw, ImageFont

    fp = _font()
    W, H = 272, 66
    random.seed(seed)
    im = Image.new("RGB", (W, H), (240, 240, 235))
    d = ImageDraw.Draw(im)
    if fp:
        font = ImageFont.truetype(fp, 44)
        n = len(code)
        step = W // (n + 1)
        for i, ch in enumerate(code):
            d.text((step * (i + 1) - 14, 8 + random.randint(-3, 3)),
                   ch, fill=(30, 30, 40), font=font)
    for _ in range(1400):
        d.point((random.randrange(W), random.randrange(H)),
                fill=random.choice([(112, 123, 148), (145, 180, 110),
                                    (200, 120, 120), (150, 150, 160)]))
    for _ in range(14):
        d.line((random.randrange(W), random.randrange(H),
                random.randrange(W), random.randrange(H)),
               fill=(170, 175, 185), width=1)
    return im


class TestSelftest:
    def test_selftest_passes(self):
        r = _run("--selftest")
        assert r.returncode == 0, r.stdout + r.stderr
        assert "全部通过" in r.stdout


class TestSegmentation:
    """切分是本工具的主要价值，必须稳。"""

    def test_segments_correct_count(self):
        pytest = __import__("pytest")
        if not _font():
            pytest.skip("无字体")
        import captcha as C

        img = _make_captcha("K7M2")
        res = C.solve(img)
        assert res["n_blocks"] == 4, f"切出 {res['n_blocks']} 块（应为 4）"

    def test_each_block_has_ascii(self):
        pytest = __import__("pytest")
        if not _font():
            pytest.skip("无字体")
        import captcha as C

        img = _make_captcha("K7M2")
        res = C.solve(img)
        assert len(res["blocks"]) == 4
        for b in res["blocks"]:
            assert isinstance(b["ascii"], str) and len(b["ascii"]) > 10
            assert b["w"] > 0 and b["h"] > 0

    def test_block_widths_are_reasonable(self):
        """不能切出整图那么宽的块（说明没分开）或过窄的碎块。"""
        pytest = __import__("pytest")
        if not _font():
            pytest.skip("无字体")
        import captcha as C

        img = _make_captcha("A3B8")
        res = C.solve(img)
        for b in res["blocks"]:
            assert 6 <= b["w"] <= 80, f"块宽异常: {b['w']}"


class TestForeground:
    def test_colored_noise_filtered(self):
        """彩色散点不应把整个图像染成前景。"""
        pytest = __import__("pytest")
        if not _font():
            pytest.skip("无字体")
        import captcha as C

        img = _make_captcha("K7M2")
        w, h = img.size
        mask, _note = C.foreground_mask(img)
        on = sum(mask[y][x] for y in range(h) for x in range(w))
        ratio = on / (w * h)
        # 文字面积应远小于整图，也不能为 0
        assert 0.02 < ratio < 0.45, f"前景占比异常: {ratio:.2f}"

    def test_median_filter_removes_isolated_dots(self):
        import captcha as C

        mask = [[0] * 20 for _ in range(16)]
        mask[8][10] = 1          # 孤立点
        mask[8][11] = 1
        mask[8][12] = 1
        out = C.median_filter(mask, 20, 16, passes=1)
        # 3 连点不足 5 邻域阈值，会被清掉
        assert out[8][11] == 0


class TestOtsu:
    def test_threshold_between_bimodal_peaks(self):
        import captcha as C

        hist = [0] * 256
        hist[40] = 1000
        hist[200] = 1000
        thr = C.otsu_threshold(hist, 2000)
        assert 40 < thr < 200, f"Otsu={thr} 落在双峰之外"

    def test_all_zero_hist_safe(self):
        import captcha as C

        assert isinstance(C.otsu_threshold([0] * 256, 0), int)


class TestNormalization:
    def test_aspect_ratio_preserved(self):
        """归一化必须保持宽高比 —— 直接拉伸会让模板永远匹配不上。

        实测踩过的坑：早先版本把包围盒硬拉成 TW x TH，
        宽字符压扁、窄字符拉宽，泛化准确率恒为 0%。
        这里用**与目标框比例不同**的源块来验证（否则填满也是对的）。
        """
        import captcha as C

        w, h = 60, 40
        # 造一个 30x10 的横条（3:1），与 20x24 的框比例差很大
        mask = [[0] * w for _ in range(h)]
        for y in range(10, 20):
            for x in range(5, 35):
                mask[y][x] = 1
        block = C.crop_and_resize(mask, w, h, 5, 35)
        assert block is not None
        cols = sum(1 for x in range(C.TW) if any(block[y][x] for y in range(C.TH)))
        rows = sum(1 for y in range(C.TH) if any(block[y][x] for x in range(C.TW)))
        # 3:1 的横条放进 20x24 的框：宽撑满(20)，高只占约 20/3≈7
        assert cols == C.TW, f"宽应撑满, 实际 {cols}"
        assert rows < C.TH * 0.6, f"高应被压缩留白, 实际 {rows}（未保持宽高比）"


class TestLearn:
    """`--learn` 是让自动识别真正可用的唯一可靠路径。"""

    def test_learn_and_readback(self, tmp_path):
        pytest = __import__("pytest")
        if not _font():
            pytest.skip("无字体")
        import captcha as C

        img = _make_captcha("K7M2")
        p = str(tmp_path / "tpl.json")
        got = C.learn_templates(img, "K7M2", path=p)
        assert got.get("ok") is True, got
        store = C.load_learned(p)
        assert len(store) >= 2
        assert all(isinstance(v, list) and v for v in store.values())

    def test_learn_rejects_length_mismatch(self, tmp_path):
        """切块数与给定字符串长度不符时必须报错，不能静默写坏模板。"""
        pytest = __import__("pytest")
        if not _font():
            pytest.skip("无字体")
        import captcha as C

        img = _make_captcha("K7M2")
        got = C.learn_templates(img, "K7M2Q9", path=str(tmp_path / "t.json"))
        assert got.get("ok") is False

    def test_learned_templates_beat_generic(self, tmp_path):
        """核心价值断言：学过的样本再用同一张图应能读回。"""
        pytest = __import__("pytest")
        if not _font():
            pytest.skip("无字体")
        import captcha as C

        img = _make_captcha("K7M2")
        p = str(tmp_path / "tpl.json")
        C.learn_templates(img, "K7M2", path=p)
        store = C.load_learned(p)

        def to_grid(art):
            rows = [r for r in art.split("\n") if r]
            if not rows:
                return None
            hh, ww = len(rows), max(len(r) for r in rows)
            scale = min(C.TW / ww, C.TH / hh)
            nw, nh = max(1, int(ww * scale)), max(1, int(hh * scale))
            ox, oy = (C.TW - nw) // 2, (C.TH - nh) // 2
            out = [[0] * C.TW for _ in range(C.TH)]
            for ty in range(nh):
                for tx in range(nw):
                    sx = min(ww - 1, int((tx + 0.5) * ww / nw))
                    sy = min(hh - 1, int((ty + 0.5) * hh / nh))
                    out[oy + ty][ox + tx] = 1 if rows[sy][sx] == "#" else 0
            return out

        res = C.solve(img)
        picked = []
        for b in res["blocks"]:
            g = to_grid(b["ascii"])
            best, bscore = "?", -1.0
            for ch, arts in store.items():
                for a in arts:
                    gg = to_grid(a)
                    if not gg:
                        continue
                    s = C.similarity(g, gg)
                    if s > bscore:
                        bscore, best = s, ch
            picked.append(best)
        assert "".join(picked) == "K7M2", f"读回失败: {''.join(picked)}"


class TestCli:
    def test_cli_prints_block_ascii_by_default(self, tmp_path):
        pytest = __import__("pytest")
        if not _font():
            pytest.skip("无字体")
        img = _make_captcha("K7M2")
        f = tmp_path / "c.bmp"
        img.save(f, "BMP")
        r = _run("solve", "--file", str(f))
        assert "逐块 ASCII" in r.stdout
        assert r.stdout.count("--- 第") == 4

    def test_cli_no_blocks_suppresses(self, tmp_path):
        pytest = __import__("pytest")
        if not _font():
            pytest.skip("无字体")
        img = _make_captcha("K7M2")
        f = tmp_path / "c.bmp"
        img.save(f, "BMP")
        r = _run("solve", "--file", str(f), "--no-blocks")
        # 不打印分块图（提示语里提到"逐块 ASCII"是正常的，只断言没打印块分隔符）
        assert "--- 第" not in r.stdout


class TestRouteRegistered:
    def test_tool_in_capability_index(self):
        sys.path.insert(0, str(REPO / "backend"))
        from ctfagent.agents.capability_index import capability_index

        assert "tools/captcha.py" in capability_index()

    def test_workers_see_tool(self):
        sys.path.insert(0, str(REPO / "backend"))
        from ctfagent.agents.prompts import build_subagents

        j = "\n".join((c.get("prompt") or "") for c in build_subagents("flag").values())
        assert "captcha.py" in j
