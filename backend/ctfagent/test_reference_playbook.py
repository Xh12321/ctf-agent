"""参照解的两条打法：版本/方法差分（孤儿路由）与图形码登录循环（2026-12-24）。

对照 `解题思路.md` 之后，缺的三面旗里有两面的入口形状是明确的：

1. **历史版本接口**：`PUT /api/user/profile/v2` 接受批量赋值并回 `adminToken`，
   而 `GET /v2` 404、`PUT /v1` 405 —— "只写不读的孤儿路由"。只做方法矩阵不够，
   必须按「路径形态 × 方法」分别比对（`method_matrix.py versions`）。
2. **图形码把登录注入挡在门外**：参照解是 `cap_solve2.py` + 每枪一码的循环，
   我们这边每次都重写 OCR，最后被自己的假设劝退（同题 43 分钟零增量）。

这里钉住三件事：
- 版本变体的路径形态（后缀 + 中置）、差分判定（ORPHAN/DIFF/SAME）、结论话术；
- 两个工具的本地自检真能跑通（不是静态检查）；
- 提示词里两条纪律在（含 worker 那份）。
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

MM_PATH = REPO / "tools/webprobe/method_matrix.py"
AL_PATH = REPO / "tools/webprobe/authloop.py"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MM = _load(MM_PATH, "method_matrix_under_test")


# ---------------------------------------------------------------- 1) 版本变体

def test_version_variants_cover_suffix_and_infix():
    got = [label for label, _ in MM.version_variants("/api/user/profile", ["v1", "v2"])]
    assert got == [
        "suffix:/api/user/profile/v1", "infix:/api/user/v1/profile",
        "suffix:/api/user/profile/v2", "infix:/api/user/v2/profile",
    ]


def test_version_variants_normalizes_slashes_and_skips_blank():
    got = MM.version_variants("api/user/profile/", ["", "v2", "/v3/"])
    assert ("suffix:/api/user/profile/v2", "/api/user/profile/v2") in got
    assert all("v3" in path for label, path in got if "v3" in label)
    assert not any(label.startswith("suffix:/api/user/profile//") for label, _ in got)


def test_classify_orphan_is_write_only_route():
    """参照解的形状：基线 PUT 405，历史版本 PUT 200 有正文。"""
    assert MM.classify(405, 18, 200, 56) == "ORPHAN"
    # 基线本来就 200，历史版本也 200 → 不是孤儿
    assert MM.classify(200, 100, 200, 100) == "SAME"
    # 历史版本 404 → 只是不存在
    assert MM.classify(405, 18, 404, 9) == "DIFF"


def test_classify_ignores_empty_2xx():
    """204/空正文的 2xx 不算"拿到内容"，否则每个 CORS 预检都成孤儿。"""
    assert MM.classify(405, 18, 200, 0) == "DIFF"


def test_summarize_mentions_orphan_and_next_step():
    rows = [{"label": "suffix:/api/user/profile/v2", "method": "PUT", "status": 200,
             "length": 56, "base_status": 405, "base_length": 18, "verdict": "ORPHAN"}]
    text = "\n".join(MM.summarize_versions(rows))
    assert "ORPHAN" in text and "写方法" in text


def test_summarize_says_what_to_do_when_nothing_found():
    text = "\n".join(MM.summarize_versions(
        [{"label": "suffix:/x/v2", "method": "GET", "status": 404, "length": 9,
          "base_status": 404, "base_length": 9, "verdict": "SAME"}]))
    assert "全部 SAME" in text and "换功能名" in text


# ---------------------------------------------------------------- 2) 自检真跑

def test_method_matrix_versions_selftest_passes():
    proc = subprocess.run([sys.executable, str(MM_PATH), "--selftest-versions"],
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-800:]
    assert "PASS" in proc.stdout and "ORPHAN" in proc.stdout


def test_authloop_selftest_passes():
    proc = subprocess.run([sys.executable, str(AL_PATH), "--selftest"],
                          capture_output=True, text=True, timeout=120)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out[-800:]
    assert "selftest OK" in proc.stdout
    # 重试路径必须真的走到（第一次必拒）
    assert "真的重试过" in proc.stdout and "✅" in proc.stdout


# ---------------------------------------------------------------- 3) 图形码循环的纯逻辑

def test_authloop_picks_code_from_solver_output():
    AL = _load(AL_PATH, "authloop_under_test")
    assert AL.pick_code("noise\nAB12\n") == "AB12"
    assert AL.pick_code("  [4YJQ]  \n") == "4YJQ"
    assert AL.pick_code("") == ""
    assert AL.pick_code("汉字一堆\n") == ""


def test_authloop_renders_placeholders():
    AL = _load(AL_PATH, "authloop_render")
    body = AL.render('{"c":"{code}","id":"{captcha_id}"}', code="AB12", captcha_id="cid-1")
    assert body == '{"c":"AB12","id":"cid-1"}'


def test_authloop_decodes_dataurl_and_raw_base64():
    AL = _load(AL_PATH, "authloop_decode")
    import base64
    raw = base64.b64encode(b"\x89PNG-box").decode()
    assert AL.decode_image({"image": f"data:image/png;base64,{raw}"}) == b"\x89PNG-box"
    assert AL.decode_image({"image": raw}) == b"\x89PNG-box"
    assert AL.decode_image({"image": ""}) == b""


# ---------------------------------------------------------------- 4) 提示词纪律

def _prompts_src() -> str:
    return (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")


def test_version_matrix_discipline_in_both_prompts():
    src = _prompts_src()
    assert "method_matrix.py versions" in src
    assert "只写不读的孤儿路由" in src
    # lead 与 worker 两份都要有，只加一份等于没加
    assert src.count("端点表拿到后先做一次版本/方法差分") == 2


def test_captcha_loop_discipline_present():
    src = _prompts_src()
    assert "webprobe/authloop.py run" in src
    assert "每发一枪解一个新码" in src
    assert "认证入口带图形码 ≠ 不能打注入" in src
