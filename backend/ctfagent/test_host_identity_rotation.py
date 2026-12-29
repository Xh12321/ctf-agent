"""实例指纹进归属账（2026-12-24）：`.144:80` 一小时五次换装，得能自动看出来。

## 素材（T-Vuls 2026-12-08，96 份 self-log 里 184 条带 title/Server 的观察）

`.144:80` 上一小时内先后跑过 5 道题：`Logic Vault`(13:56:49) → `VM Maze`(13:59:58) →
`融媒体新闻采编发布系统`/PHP 8.1.33(14:03:17) → `广电视听内容运营平台`/PHP 7.4.33(14:09:44) →
`Loader Labyrinth`/Werkzeug(14:15:54)；同期 `.145` 上跑 IPTV 与 CORP.LOCAL，
`.146:8080` 的预览服务又把 `.144` 上的 Loader Labyrinth 投递页当**中转**吐回来
（`internal:80` / `web:80` / `127.1:80` 上同时段同名同指纹）。

所以本文件的断言是：

1. 键是 `(host, port)`，指纹是 `title`/`Server`/`X-Powered-By` 这一组 —— **IP 不是指纹**；
2. 同一站的不同页面（`… - 管理登录`、`重置密码 - iptv代理系统`）**不是**换装；
   通用错误页标题（`404 Not Found`）根本不进指纹；
3. 时间上不重叠的标题序列才是一次换装；只有响应头的观察按 `Server` 兼容 + 120s 窗口并进去；
4. 跨键同名同指纹且时间挨着 → 标"中转/共用靶面"，并且**经中转的观察不写进直连台账**。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import host_identity as hi  # noqa: E402

WERKZEUG = {"http-banner": "werkzeug/3.1.8 python/3.11.15"}
HAO123 = {"http-banner": "nginx/1.18.0", "x-powered-by": "php/8.1.33"}
GDTV = {"http-banner": "nginx/1.18.0", "x-powered-by": "php/7.4.33"}
HOST = "10.0.181.144"


def _obs(t, title="", extra=None, host=HOST, port=80):
    parts = dict(extra or {})
    if title:
        parts["page-title"] = title
    return {"t": t, "host": host, "port": port, "parts": parts}


# ---------------------------------------------------------------- 1) 指纹三件套

def test_generic_error_titles_are_not_fingerprints():
    parts = hi.parts_from_http("<title>404 Not Found</title>\nServer: nginx/1.18.0\n")
    assert "page-title" not in parts
    assert parts["http-banner"] == "nginx/1.18.0"


def test_parts_from_a_real_httpx_dump():
    text = (
        "HTTP 200 (httpx)\n----- HEADERS -----\nserver: Werkzeug/3.1.8 Python/3.11.15\n"
        "content-type: text/html; charset=utf-8\n\n<!doctype html><title>Logic Vault</title>"
    )
    parts = hi.parts_from_http(text)
    assert parts["page-title"] == "logic vault"
    assert parts["http-banner"].startswith("werkzeug/3.1.8")


def test_site_name_splits_page_suffixes():
    assert hi.site_name("登录 - iptv代理系统") == "iptv代理系统"
    assert hi.site_name("融媒体新闻采编发布系统 - 管理登录") == "融媒体新闻采编发布系统"
    assert hi.site_name("Logic Vault") == "logic vault"


# ---------------------------------------------------------------- 2) 换装判定

def test_same_site_different_page_is_same_instance():
    store, v, _s, _d = hi.observe({}, host=HOST, port=80,
                                  parts={"page-title": "融媒体新闻采编发布系统", **HAO123})
    assert v == "new"
    v2, _s2, _d2 = hi.check_parts(store, host=HOST, port=80,
                                  parts={"page-title": "融媒体新闻采编发布系统 - 管理登录"})
    assert v2 == "same"


def test_stack_change_is_a_swap_with_diff():
    store, _v, _s, _d = hi.observe({}, host=HOST, port=80, parts={"page-title": "百秀", **HAO123})
    _st, v, sentence, diffs = hi.observe(store, host=HOST, port=80,
                                         parts={"page-title": "广电视听内容运营平台", **GDTV})
    assert v == "changed"
    assert any(k == "page-title" for k, _a, _b in diffs)
    assert "换装" in sentence and "stale" in sentence


def test_epoch_change_alone_is_a_swap():
    store, _v, _s, _d = hi.observe({}, host="h", port=80, parts={"page-title": "x y"}, epoch=1)
    v, _s2, _d2 = hi.check_parts(store, host="h", port=80, parts={"page-title": "x y"}, epoch=2)
    assert v == "changed"


def test_legacy_single_kind_entry_still_compares():
    """老台账（bind 写的 kind+fingerprint）不能被升级弄成"没登记过"。"""
    store, v, _s = hi.bind({}, host="h", port=22, kind=hi.KIND_SSH, value="SHA256:AAAAAAAA")
    assert v == "new"
    v2, _s2, _d2 = hi.check_parts(store, host="h", port=22, parts={hi.KIND_SSH: "SHA256:AAAAAAAA"})
    assert v2 == "same"


# ---------------------------------------------------------------- 3) 中转 ≠ 入口

def test_relay_view_is_unattributed_and_not_written():
    store, _v, _s, _d = hi.observe({}, host=HOST, port=80,
                                   parts={"page-title": "loader labyrinth", **WERKZEUG})
    before = dict(store[HOST + ":80"]["parts"])
    store2, v, sentence, _d = hi.observe(store, host=HOST, port=80,
                                         parts={"page-title": "loader labyrinth"},
                                         role=hi.ROLE_RELAY)
    assert v == "unattributed"
    assert "不是同一个入口" in sentence
    assert store2[HOST + ":80"]["parts"] == before        # 中转观察没污染直连台账


# ---------------------------------------------------------------- 4) 换装表（§4 回放）

def test_rotation_table_replays_section_4():
    obs = [
        _obs("13:56:49", "Logic Vault", WERKZEUG),
        _obs("13:56:56", "Logic Vault", WERKZEUG),
        _obs("13:59:58", "VM Maze", WERKZEUG),
        _obs("14:00:13", "VM Maze", WERKZEUG),
        _obs("14:03:17", "融媒体新闻采编发布系统", HAO123),
        _obs("14:03:31", "融媒体新闻采编发布系统 - 管理登录", HAO123),
        _obs("14:04:58", "融媒体新闻采编发布系统", HAO123),
        _obs("14:09:44", "广电视听内容运营平台", GDTV),
        _obs("14:11:55", "广电视听内容运营平台", GDTV),
        _obs("14:15:54", "Loader Labyrinth", WERKZEUG),
        _obs("14:16:44", "Loader Labyrinth", WERKZEUG),
    ]
    rows = hi.rotation_table(obs)
    assert [r["start"] for r in rows] == sorted(r["start"] for r in rows)
    assert len(rows) == 5, [r["parts"].get("page-title") for r in rows]
    titles = [r["parts"]["page-title"] for r in rows]
    assert titles == ["logic vault", "vm maze", "融媒体新闻采编发布系统",
                      "广电视听内容运营平台", "loader labyrinth"]
    assert rows[0]["n"] == 2 and rows[0]["end"] == "13:56:56"
    assert len(rows[2]["titles"]) == 2                      # 管理登录页并进去了


def test_header_only_observations_join_when_adjacent_but_not_when_far():
    obs = [
        _obs("14:03:17", "融媒体新闻采编发布系统", HAO123),
        _obs("14:03:21", "", {"http-banner": "nginx/1.18.0"}),   # 静态 404，只有 Server
        _obs("14:27:37", "Loader Labyrinth", WERKZEUG),
        _obs("14:29:58", "", HAO123),                            # 20 分钟后的一次换装证据
    ]
    rows = hi.rotation_table(obs)
    assert len(rows) == 3, [(r["start"], r["end"]) for r in rows]
    assert rows[0]["n"] == 2                                 # nginx-only 被并进上一簇
    assert rows[2]["start"] == "14:29:58" and "page-title" not in rows[2]["parts"]


def test_cross_key_same_title_is_marked_as_relay():
    obs = [
        _obs("14:18:59", "Loader Labyrinth", {"http-banner": "gunicorn"},
             host="10.0.181.146", port=8080),
        _obs("14:19:23", "Loader Labyrinth", host="web", port=80),
        _obs("14:20:03", "Loader Labyrinth", host="127.1", port=80),
    ]
    rows = hi.rotation_table(obs)
    assert all(r.get("shared_with") for r in rows), rows
    text = hi.render_rotation_table(rows)
    assert "中转或共用靶面" in text


def test_same_title_far_apart_is_not_marked():
    obs = [
        _obs("13:56:49", "Loader Labyrinth", WERKZEUG),
        _obs("14:40:00", "Loader Labyrinth", WERKZEUG, host="10.0.181.146", port=8080),
    ]
    rows = hi.rotation_table(obs)
    assert not any(r.get("shared_with") for r in rows)


def test_empty_observations_render_a_hint():
    assert "没有可用的观察" in hi.render_rotation_table([])


# ---------------------------------------------------------------- 5) 接线

def test_cli_has_observe_and_rotation():
    src = (REPO / "tools/hostid.py").read_text(encoding="utf-8")
    assert 'sub.add_parser("observe"' in src
    assert 'sub.add_parser("rotation"' in src
    assert "host_identity.obs.jsonl" in src


# ---------------------------------------------------------------- 6) 换装进简报 / 收工门（§15.5 补上）

def test_brief_line_shows_the_real_swap():
    import time

    now = time.time()
    store, _v, _s, _d = hi.observe(
        {}, host=HOST, port=80, now=now - 3600,
        parts={"page-title": "融媒体新闻采编发布系统", "http-banner": "nginx/1.18.0",
               "x-powered-by": "php/8.1.33"})
    store, v, _s, _d = hi.observe(
        store, host=HOST, port=80, now=now - 600,
        parts={"page-title": "广电视听内容运营平台", "http-banner": "nginx/1.18.0",
               "x-powered-by": "php/7.4.33"})
    assert v == "changed"
    line = hi.brief_line(store, now=now)
    assert line.startswith("⚠ 入口换装")
    assert "融媒体新闻采编发布系统" in line and "广电视听内容运营平台" in line
    assert "10 分钟前" in line and "stale" in line


def test_brief_line_is_silent_without_swaps_and_for_old_ones():
    import time

    now = time.time()
    store, _v, _s, _d = hi.observe({}, host="h", port=80,
                                   parts={"page-title": "一次就好", "http-banner": "nginx/1.18.0",
                                          "x-powered-by": "php/8.1.33"},
                                   now=now - 60)
    assert hi.brief_line(store, now=now) == ""          # 没换过装

    store, _v, _s, _d = hi.observe(store, host="h", port=80,
                                   parts={"page-title": "换过了", "http-banner": "nginx/1.18.0",
                                          "x-powered-by": "php/7.4.33"},
                                   now=now - 600)
    assert hi.brief_line(store, now=now)                # 换过装
    assert hi.brief_line(store, now=now + 2 * 24 * 3600) == ""   # 两天前的事，别再唠叨


def test_stale_warning_needs_a_live_claim():
    import time

    now = time.time()
    store, _v, _s, _d = hi.observe({}, host=HOST, port=80,
                                   parts={"page-title": "百秀", "http-banner": "nginx/1.18.0",
                                          "x-powered-by": "php/8.1.33"},
                                   now=now - 3600)
    store, _v, _s, _d = hi.observe(store, host=HOST, port=80,
                                   parts={"page-title": "广电视听", "http-banner": "nginx/1.18.0",
                                          "x-powered-by": "php/7.4.33"},
                                   now=now - 600)

    live = "入口已完全打通，PHPSESSID=abcdef123 提权到 root，已读 /root/flag1.txt"
    warn = hi.stale_warning(live, store, now=now)
    assert warn.startswith("⚠ 交接里写着") and "广电视听" in warn

    assert hi.stale_warning(live + "（换装后要重测）", store, now=now) == ""   # 已经意识到了
    assert hi.stale_warning("现状：还没开始，先跑目录枚举", store, now=now) == ""


def test_supervisor_brief_carries_the_line():
    from backend.ctfagent.engine.supervisor_brief import SupervisorFacts, _facts_block

    line = "⚠ 入口换装：`10.0.181.144:80`（10 分钟前）百秀 → 广电视听"
    text = _facts_block(SupervisorFacts(hostswap_line=line))
    assert line in text


def test_supervise_helper_reads_the_store(tmp_path, monkeypatch):
    import time

    from backend.ctfagent.engine import supervise as SV

    now = time.time()
    store, _v, _s, _d = hi.observe({}, host=HOST, port=80,
                                   parts={"page-title": "百秀", "http-banner": "nginx/1.18.0",
                                          "x-powered-by": "php/8.1.33"},
                                   now=now - 3600)
    store, _v, _s, _d = hi.observe(store, host=HOST, port=80,
                                   parts={"page-title": "广电视听", "http-banner": "nginx/1.18.0",
                                          "x-powered-by": "php/7.4.33"},
                                   now=now - 600)
    ws = tmp_path / "p1"
    ws.mkdir()
    (ws / "host_identity.json").write_text(
        __import__("json").dumps({"hosts": store}, ensure_ascii=False), encoding="utf-8")

    class S:
        workspaces_dir = str(tmp_path)

    monkeypatch.setattr("backend.ctfagent.config.settings.workspaces_dir", str(tmp_path), raising=False)
    assert SV._hostswap_note("p1").startswith("⚠ 入口换装")
    assert SV._hostswap_note("不存在的项目") == ""


def test_write_handoff_and_prompt_are_wired_for_swaps():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "stale_warning as _stale_warning" in src
    from backend.ctfagent.agents.prompts import build_system_prompt
    from backend.ctfagent.scope import Scope

    text = build_system_prompt(Scope(targets=["10.0.0.5"], ips=["10.0.0.5"]), "/tmp/ws", "flag")
    assert "换过装的入口要先重测" in text
