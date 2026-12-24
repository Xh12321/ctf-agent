"""T3：云凭据链 / 诱饵假旗 / 限速锁定 三类题面的战术卡路由。

对应补丁 ``01-patches/T3_card_routing.patch``（TECH_MAP 增 21 词条、CARD_RULES 增 5 键）
与 ``02-playbooks/cards/`` 里新增的 CD-229 / CD-230。

验收口径（README 第 4 条）：
    pick_cards(["k8s"])  → 含 CD-208 或 CD-229
    pick_cards(["蜜罐"]) → 含 CD-230
    pick_cards(["imds"]) → 含 CD-229
且普通 Web 题（上传 / SQLi / 弱口令）**不能**被误注入 CD-230。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "backend"))

from ctfagent import knowledge as K  # noqa: E402

CARDS_DIR = REPO / "playbooks" / "cards"
CD208 = "CD-208-container-escape.md"
CD229 = "CD-229-cloud-credchain-imds-oss-oauth-etcd.md"
CD230 = "CD-230-decoy-fakeflag-ratelimit-lockout.md"


def _picked(techs: list[str], **kw) -> list[str]:
    return [Path(c["path"]).name for c in K.pick_cards(techs, **kw)]


def _techs(text: str) -> list[str]:
    return K.techs_of(text)


def test_new_cards_exist_and_are_indexed():
    assert (CARDS_DIR / CD229).is_file(), "CD-229 没复制进 playbooks/cards/"
    assert (CARDS_DIR / CD230).is_file(), "CD-230 没复制进 playbooks/cards/"
    slugs = {c["slug"] for c in K.card_index()}
    assert CD229.rsplit(".", 1)[0].lower() in slugs
    assert CD230.rsplit(".", 1)[0].lower() in slugs


def test_pick_cards_k8s_hits_container_or_cloud_card():
    names = _picked(["k8s"])
    assert CD208 in names or CD229 in names, names


def test_pick_cards_honeypot_hits_decoy_card():
    names = _picked(["蜜罐"])
    assert CD230 in names, names


def test_pick_cards_imds_hits_cloud_credchain_card():
    names = _picked(["imds"])
    assert CD229 in names, names


def test_explicit_card_rules_path_scores_new_cards():
    """CARD_RULES 显式打分（score≥3）也要能独立命中，不能只靠 kb_search 兜底。"""
    for term, expected in (
        ("kubernetes 容器", CD208),
        ("云 凭据链", CD229),
        ("诱饵 假旗", CD230),
        ("限速 锁定", CD230),
    ):
        cards = K.pick_cards([term])
        hit = [c for c in cards if Path(c["path"]).name == expected]
        assert hit, f"{term} 未命中 {expected}：{[c['path'] for c in cards]}"
        assert hit[0]["score"] >= 3, f"{term} 命中 {expected} 但分数过低：{hit[0]['score']}"


def test_techs_of_maps_new_keywords_to_card_terms():
    assert "诱饵 假旗" in _techs("页面里放了蜜罐和 decoy")
    assert "诱饵 假旗" in _techs("honeypot 假旗 fake-flag")
    assert "限速 锁定" in _techs("触发 rate limit 后账号 lockout")
    assert "云 凭据链" in _techs("请求 169.254.169.254 的 imds 拿 iam 凭据")
    assert "kubernetes 容器" in _techs("k8s pod 里挂着 serviceaccount token")
    assert "kubernetes 容器" in _techs("访问 kubelet 10250")


def test_bare_429_is_deliberately_not_mapped():
    """T3 明确不收裸 429（会误命中 CVE 编号）。"""
    assert "限速 锁定" not in _techs("CVE-2024-4291 error 429")


def test_normal_web_challenge_does_not_get_decoy_card():
    normal = [
        "这是一个 php 文件上传题，存在 sql 注入，请拿 flag",
        "普通 web 登录页，尝试弱口令爆破 admin/admin",
        "LFI 任意文件读取 + SSTI 模板注入",
    ]
    for text in normal:
        techs = _techs(text)
        assert "诱饵 假旗" not in techs, (text, techs)
        names = _picked(techs)
        assert CD230 not in names, (text, names)


def test_normal_web_challenge_does_not_get_cloud_credchain_card():
    names = _picked(_techs("普通 web 登录页，弱口令爆破"))
    assert CD229 not in names, names
