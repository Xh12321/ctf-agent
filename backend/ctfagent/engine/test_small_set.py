"""小集合先扫完再否证：固定验证码/重置码这类 ≤20 条的集合，不许用两三个值判死。

出处（CourseCrack 第二轮）：找回密码用固定码，参照解一次过；那一轮打了 42 次
`forgot/reset`，用的都是随机码，拿到"统一 400"就写成"这面已否证"，固定码一个没试。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import small_set as ss  # noqa: E402


def test_extract_codes_from_common_key_shapes():
    blob = ('{"code":"1234","captcha":"ab12","otp":"999999"} '
            'data=code%3D8888&smsCode=4321')
    got = ss.extract_codes(blob)
    assert "1234" in got and "ab12" in got and "999999" in got
    # 去重且保持顺序
    assert len(got) == len(set(got))


def test_extract_ignores_text_without_code_keys():
    assert ss.extract_codes("GET /api/user/profile/v2") == []
    assert ss.extract_codes("") == []


def test_two_failures_with_random_codes_triggers_the_note():
    ss.reset()
    first = ss.observe("p1", '{"code":"aaaa11"}', failed=True, now=1000.0)
    assert first == ""                      # 一次失败还不够
    second = ss.observe("p1", '{"code":"bbbb22"}', failed=True, now=1010.0)
    assert "小集合没扫完" in second
    assert "111111" in second and "123456" in second
    assert "2 个值" in second


def test_trying_a_fixed_code_stops_the_nagging():
    ss.reset()
    ss.observe("p1", '{"code":"aaaa11"}', failed=True, now=1000.0)
    assert ss.observe("p1", '{"code":"111111"}', failed=True, now=1010.0) == ""


def test_five_distinct_values_stops_the_nagging():
    ss.reset()
    codes = ["aaaa11", "bbbb22", "cccc33", "dddd44", "eeee55"]
    for i, code in enumerate(codes):
        ss.observe("p1", f'{{"code":"{code}"}}', failed=True, now=1000.0 + i)
    # 前两次会提醒一次；试够 5 个不同值之后（说明确实在扫），第 6 次不再提醒
    assert ss.observe("p1", '{"code":"ffff66"}', failed=True, now=2000.0) == ""


def test_note_is_emitted_once_per_gap():
    ss.reset()
    ss.observe("p1", '{"code":"aaaa11"}', failed=True, now=1000.0)
    assert "小集合" in ss.observe("p1", '{"code":"bbbb22"}', failed=True, now=1010.0)
    assert ss.observe("p1", '{"code":"cccc33"}', failed=True, now=1020.0) == ""
    later = 1010.0 + ss.GAP_SEC + 1
    assert "小集合" in ss.observe("p1", '{"code":"dddd44"}', failed=True, now=later)


def test_projects_do_not_share_state():
    ss.reset()
    ss.observe("p1", '{"code":"aaaa11"}', failed=True, now=1000.0)
    assert ss.observe("p2", '{"code":"bbbb22"}', failed=True, now=1000.0) == ""


def test_http_request_wires_the_note():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    i = src.index("from ..engine import small_set as _ss")
    assert "failed=int(res.get(\"status\") or 0) >= 400" in src[i:i + 600]
    assert 'body = body + "\\n" + _tool_hint(ctx, "small-set", _ss_note)' in src[i:i + 900]
