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


# ---------------------------------------------------------------- 5) 覆盖证明（死路必须带数）

CP_PATH = REPO / "tools/webprobe/coverproof.py"
CP = _load(CP_PATH, "coverproof_under_test")


def test_coverproof_preset_is_the_reference_39():
    """参照解写的是「39 条 actuator 全 404」——预设必须真是 39 条且去重。"""
    assert len(CP.ACTUATOR_PRESET) == 39
    assert len(set(CP.ACTUATOR_PRESET)) == 39
    assert "/actuator/env" in CP.ACTUATOR_PRESET


def test_coverproof_classify():
    absent = CP.parse_absent("404")
    assert CP.classify_item(404, 9, absent) == "absent"
    assert CP.classify_item(200, 4, absent) == "present"
    assert CP.classify_item(302, 0, absent) == "present"
    assert CP.classify_item(0, 0, absent) == "error"      # 没测到 ≠ 缺席


def test_coverproof_only_promotes_to_rejected_with_enough_absent_rows():
    absent = CP.parse_absent("404")
    rows = [{"item": f"/p{i}", "status": 404, "length": 9, "kind": "absent", "error": ""}
            for i in range(39)]
    s = CP.summarize(rows, label="actuator", absent=absent, proof_path="proof.json")
    assert s["complete"] and s["all_absent"]
    assert s["claim"] == "- [REJECTED] actuator×39 全 404（proof: proof.json）"

    # 只有 3 条 → 低置信，且话说清楚"覆盖不足≠打不通"
    s3 = CP.summarize(rows[:3], label="actuator", absent=absent)
    assert not s3["complete"] and s3["claim"].startswith("- [LOW-CONF]")
    assert "覆盖不足" in s3["claim"] and "不能判死" in s3["claim"]

    # 有超时条目 → 不算覆盖完整
    rows_to = rows[:7] + [{"item": "/x", "status": 0, "length": 0, "kind": "error", "error": "timed out"}]
    s_to = CP.summarize(rows_to, label="actuator", absent=absent)
    assert not s_to["complete"] and "未测到" in s_to["claim"]

    # 出现 2xx → 这面多半没死
    rows_live = rows + [{"item": "/actuator/env", "status": 200, "length": 40, "kind": "present", "error": ""}]
    s_live = CP.summarize(rows_live, label="actuator", absent=absent)
    assert s_live["complete"] and not s_live["all_absent"]
    assert "很可能没死" in s_live["claim"]


def test_coverproof_check_gate():
    absent = CP.parse_absent("404")
    rows = [{"item": f"/p{i}", "status": 404, "length": 9, "kind": "absent", "error": ""}
            for i in range(39)]
    ok, why = CP.check_proof({"label": "actuator", "absent": [404], "min_items": 8, "rows": rows})
    assert ok and "[REJECTED]" in why
    bad, why2 = CP.check_proof({"label": "actuator", "absent": [404], "min_items": 100, "rows": rows})
    assert not bad and "覆盖" in why2


def test_coverproof_selftest_passes():
    proc = subprocess.run([sys.executable, str(CP_PATH), "--selftest"],
                          capture_output=True, text=True, timeout=180)
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-800:]
    assert "selftest OK" in proc.stdout


# ---------------------------------------------------------------- 6) 台账侧的覆盖门

def test_ledger_reads_coverage_count_from_line():
    from backend.ctfagent.agents.findings_ledger import coverage_count, has_coverage

    assert coverage_count("actuator×39 全 404") == 39
    assert coverage_count("1890 个键名全 401") == 1890
    assert coverage_count("900 个邮箱候选全未注册") == 900
    assert coverage_count("试了一次 404") == 0
    assert has_coverage("actuator×39 全 404") is True
    assert has_coverage("x9 全 404") is True           # 9 条 ≥ 阈值 8
    assert has_coverage("覆盖: 未证明（<8 条 → 低置信）") is False   # 标注不给自己凑数
    assert has_coverage("x7 全 404") is False


def test_ledger_tags_rejected_without_coverage(tmp_path):
    """一次请求的否证必须被标成低置信，否则整面会被冻掉（第 4、6 面原样重演）。"""
    from backend.ctfagent.agents.findings_ledger import append_finding

    ws = str(tmp_path)
    append_finding(ws, kind="REJECTED", fact="备份面 export-verify-key 是诱饵",
                   evidence="平台判错 1 次")
    append_finding(ws, kind="REJECTED", fact="actuator 面已否证", evidence="39 条路径全 404")
    text = (tmp_path / "FINDINGS.md").read_text(encoding="utf-8")
    tagged = [ln for ln in text.splitlines() if "备份面" in ln][0]
    clean = [ln for ln in text.splitlines() if "actuator 面已否证" in ln][0]
    assert "低置信" in tagged and "不得据此冻结整面" in tagged
    assert "低置信" not in clean


def test_digest_counts_low_confidence_rejections(tmp_path):
    from backend.ctfagent.agents.findings_ledger import append_finding
    from backend.ctfagent.agents.prompts import findings_digest

    ws = str(tmp_path)
    append_finding(ws, kind="REJECTED", fact="备份面 export-verify-key 是诱饵")
    append_finding(ws, kind="REJECTED", fact="actuator 面已否证", evidence="×39 全 404")
    digest = findings_digest(ws)
    assert "没有覆盖面数字" in digest and "1 条" in digest
    assert "coverproof.py run" in digest


def test_digest_reads_low_conf_lines(tmp_path):
    from backend.ctfagent.agents.prompts import findings_digest

    ws = str(tmp_path)
    (tmp_path / "FINDINGS.md").write_text(
        "- [LOW-CONF] key 只试了 3 条 | 时刻: 01:01\n"
        "- [CONFIRMED] 登录忽略密码 | 时刻: 01:02\n", encoding="utf-8")
    out = findings_digest(ws)
    assert "key 只试了 3 条" in out
    assert "不冻结任何面" in out


def test_xxe_surface_discipline_present():
    src = _prompts_src()
    assert "XXE 先把生效面钉死再谈变体" in src
    assert "21 种全负" in src
