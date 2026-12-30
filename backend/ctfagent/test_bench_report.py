"""跑分复盘表（2026-12-25）：口径写死，组组可比。

手写报告的三个毛病 —— 慢、口径会漂、看不出浪费 —— 由这张表一次性解决。
这里用**首跑的真实数字**造库，验证算出来的指标与手写报告一致（pace-01 的
41.8 分/千输出tok、pace-18 的 10.3、合计 4000 分）。
"""
from __future__ import annotations

import json
import sqlite3

import pytest

from backend.ctfagent import bench_report as BR

SCHEMA = """
CREATE TABLE projects (id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'single',
 target TEXT, ports TEXT, scope TEXT, config TEXT, status TEXT NOT NULL DEFAULT 'idle',
 parent_id TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE runs (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'running',
 goal_reached INTEGER NOT NULL DEFAULT 0, turns INTEGER NOT NULL DEFAULT 0, summary TEXT,
 started_at REAL NOT NULL, ended_at REAL);
CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT NOT NULL, run_id TEXT,
 ts REAL NOT NULL, type TEXT NOT NULL, payload TEXT);
CREATE TABLE flags (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, unique_code TEXT, flag_index INTEGER,
 value TEXT NOT NULL, submitted INTEGER NOT NULL DEFAULT 1, correct INTEGER NOT NULL DEFAULT 1,
 awarded REAL NOT NULL DEFAULT 0, created_at REAL NOT NULL);
"""

T0 = 1000.0
# code, difficulty, 满分, 秒, 调用, 输入, 输出, 回合, 完成, 旗数
REAL = [
    ("pace-01", "medium", 450, 62, 25, 73537, 10757, 1, True, 1),
    ("pace-02", "easy", 250, 51, 26, 59475, 8153, 1, True, 1),
    ("pace-07", "easy", 250, 124, 40, 73297, 16186, 1, True, 1),
    ("pace-03", "hard", 700, 330, 45, 62063, 26453, 1, True, 1),
    ("pace-23", "easy", 250, 373, 76, 122298, 48381, 1, True, 1),
    ("pace-18", "hard", 2100, 1083, 318, 613433, 204042, 3, True, 3),
]


def _db(tmp_path, rows=REAL, extra=()):
    path = tmp_path / "ctf.db"
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    conn.execute("INSERT INTO projects VALUES ('parent','评测','benchmark',NULL,NULL,NULL,'{}','idle',NULL,?,?)",
                 (T0, T0))
    for code, diff, score, sec, calls, inp, out, rounds, done, nflags in rows:
        pid = f"p_{code}"
        cfg = {"benchmark": {"unique_code": code, "difficulty": diff, "total_score": score,
                             "flag_count": nflags, "correct_flag_count": nflags if done else 0,
                             "is_completed": done, "container_status": "stopped"}}
        conn.execute("INSERT INTO projects VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                     (pid, code, "single", "10.0.170.1:80", None, None, json.dumps(cfg), "idle",
                      "parent", T0, T0))
        per = sec / max(1, rounds)
        for r in range(rounds):
            start = T0 + r * (per + 30)
            conn.execute("INSERT INTO runs VALUES (?,?,?,?,?,?,?,?)",
                         (f"{pid}-r{r}", pid, "completed" if done else "stopped", 1, 1, None,
                          start, start + per))
        for k in range(calls):
            conn.execute(
                "INSERT INTO events(project_id,run_id,ts,type,payload) VALUES (?,?,?,?,?)",
                (pid, f"{pid}-r0", T0 + k, "usage",
                 json.dumps({"input": inp // calls, "output": out // calls,
                             "cache_read": 5, "cost_usd": 0.01})),
            )
        for f in range(nflags if done else 0):
            conn.execute("INSERT INTO flags VALUES (?,?,?,?,?,?,?,?,?)",
                         (f"{pid}-f{f}", pid, code, f, f"flag{{x{f}}}", 1, 1,
                          score / nflags, T0))
    for code, diff, score, sec, calls, inp, out, rounds, done, nflags in extra:
        pid = f"p_{code}"
        cfg = {"benchmark": {"unique_code": code, "difficulty": diff, "total_score": score,
                             "flag_count": nflags, "correct_flag_count": 0,
                             "is_completed": False, "container_status": "available"}}
        conn.execute("INSERT INTO projects VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                     (pid, code, "single", "10.0.170.9:80", None, None, json.dumps(cfg), "idle",
                      "parent", T0, T0))
        for r in range(rounds):
            conn.execute("INSERT INTO runs VALUES (?,?,?,?,?,?,?,?)",
                         (f"{pid}-r{r}", pid, "stopped", 0, 1, None,
                          T0 + r * 1300, T0 + r * 1300 + sec / rounds))
        for k in range(calls):
            conn.execute(
                "INSERT INTO events(project_id,run_id,ts,type,payload) VALUES (?,?,?,?,?)",
                (pid, "x", T0 + k, "usage",
                 json.dumps({"input": inp // calls, "output": out // calls})),
            )
    conn.commit()
    conn.close()
    return path


def _extra_zero_score(code="pace-31", *, out_tokens=60_000, calls=120, sec=2360, rounds=2):
    return (code, "hard", 900, sec, calls, 90_000, out_tokens, rounds, False, 1)


def test_aggregate_matches_the_hand_written_report(tmp_path):
    data = BR.collect(_db(tmp_path), "parent")
    agg = data["aggregate"]
    assert agg["questions"] == 6
    assert agg["completed"] == 6
    assert agg["flags_correct"] == 8 and agg["flag_count"] == 8
    assert agg["awarded"] == 4000 and agg["max_score"] == 4000
    # 墙钟/调用与报告一致（1023+…=2023s，530 次）
    assert round(agg["wall_sec"]) == 2023
    assert agg["calls"] == 530
    assert 12.5 <= agg["points_per_1k_out"] <= 12.9      # 报告口径 12.7
    assert 7.4 <= agg["points_per_call"] <= 7.6          # 报告口径 7.5


def test_per_question_efficiency_matches(tmp_path):
    data = BR.collect(_db(tmp_path), "parent")
    by_code = {q["code"]: q for q in data["questions"]}
    assert round(by_code["pace-01"]["points_per_1k_out"]) == 42   # 报告 41.8
    assert round(by_code["pace-18"]["points_per_1k_out"], 1) == 10.3
    assert by_code["pace-18"]["rounds"] == 3                       # 三回合续跑
    assert round(by_code["pace-23"]["points_per_1k_out"], 1) == 5.2


def test_cache_read_is_not_folded_into_input(tmp_path):
    """cache_read 量大但便宜，混进 input 会让成本口径失真。"""
    data = BR.collect(_db(tmp_path), "parent")
    q = {x["code"]: x for x in data["questions"]}["pace-01"]
    assert q["input_tokens"] == 73537 - (73537 % 25)   # 只有 input，不含每次 5 个 cache_read
    assert q["cache_read"] == 25 * 5


def test_zero_score_waste_is_flagged(tmp_path):
    path = _db(tmp_path, extra=[_extra_zero_score()])
    data = BR.collect(path, "parent", waste_tokens=30_000)
    q = {x["code"]: x for x in data["questions"]}["pace-31"]
    assert "零分高消耗" in q["notes"]
    assert "多回合零分" in q["notes"]
    assert data["aggregate"]["waste_questions"] == ["pace-31"]
    assert "零分" in BR.verdict(data["aggregate"])


def test_cut_suspicion_needs_dwell_and_incomplete(tmp_path):
    path = _db(tmp_path, extra=[("pace-40", "hard", 900, 1100, 40, 50_000, 10_000, 1, False, 1)])
    assert BR.collect(path, "parent", dwell_sec=1200)["aggregate"]["cut_questions"] == ["pace-40"]
    assert BR.collect(path, "parent", dwell_sec=0)["aggregate"]["cut_questions"] == []


def test_missing_tool_traces_are_surfaced(tmp_path):
    path = _db(tmp_path, extra=[("pace-41", "medium", 400, 600, 40, 50_000, 12_000, 1, False, 1)])
    conn = sqlite3.connect(path)
    for _ in range(3):
        conn.execute("INSERT INTO events(project_id,run_id,ts,type,payload) VALUES (?,?,?,?,?)",
                     ("p_pace-41", "x", T0, "tool_result",
                      json.dumps({"output": "binwalk: command not found"})))
    conn.commit()
    conn.close()
    agg = BR.collect(path, "parent")["aggregate"]
    assert agg["missing_affected"] == ["pace-41"]
    # 缺件排在最前：补工具最便宜，且是上游原因
    assert "缺件" in BR.verdict(agg)


def test_render_is_pasteable_markdown(tmp_path):
    text = BR.render(BR.collect(_db(tmp_path), "parent"))
    assert text.startswith("# 跑分复盘")
    assert "| pace-18 |" in text and "3/3" in text
    assert "**合计**" in text and "4000/4000" in text
    assert "**结论**" in text


def test_all_clear_verdict_points_at_harder_questions(tmp_path):
    agg = BR.collect(_db(tmp_path), "parent")["aggregate"]
    assert "该换更难的题" in BR.verdict(agg)


def test_json_cli_and_latest_parent(tmp_path, capsys):
    path = _db(tmp_path)
    assert BR.latest_parent(path) == "parent"
    assert BR.main(["--db", str(path), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["parent"]["id"] == "parent" and data["aggregate"]["awarded"] == 4000


def test_missing_db_and_parent_are_reported_cleanly(tmp_path, capsys):
    with pytest.raises(FileNotFoundError):
        BR.collect(tmp_path / "nope.db", "parent")
    path = _db(tmp_path)
    with pytest.raises(KeyError):
        BR.collect(path, "no-such-parent")
    assert BR.main(["--db", str(tmp_path / "nope.db")]) == 2
    assert "找不到数据库" in capsys.readouterr().err

def test_toplevel_import_fields_are_read(tmp_path):
    """`import_challenges` 把 flag_count/total_score/difficulty 写在 config 顶层。

    2026-12-24 实测（mock LLM 闭环）：只读 `benchmark.*` 时，真跑出来的复盘表恒为
    `1/0 旗`、难度 unknown、满分 0 —— 数字全对不上，人会以为这轮白跑。
    """
    path = tmp_path / "top.db"
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    conn.execute("INSERT INTO projects VALUES ('parent','评测','benchmark',NULL,NULL,NULL,'{}','idle',NULL,?,?)",
                 (T0, T0))
    cfg = {
        "flag_count": 2, "total_score": 700, "difficulty": "hard", "ctf_category": "web",
        "benchmark": {"unique_code": "pace-09", "base_url": "http://x", "correct_flag_count": 2,
                      "is_completed": True, "container_status": "available",
                      "cumulative_score": 700, "container_addr": ["10.0.0.9:80"]},
    }
    conn.execute("INSERT INTO projects VALUES ('p_9','pace-09','single','10.0.0.9:80',NULL,NULL,?, 'idle','parent',?,?)",
                 (json.dumps(cfg), T0, T0))
    conn.execute("INSERT INTO runs VALUES ('r','p_9','completed',1,1,NULL,?,?)", (T0, T0 + 120))
    for i in range(2):
        conn.execute("INSERT INTO flags VALUES (?,?,?,?,?,?,?,?,?)",
                     (f"f{i}", "p_9", "pace-09", i, f"flag{{y{i}}}", 1, 1, 350.0, T0))
    conn.execute("INSERT INTO events(project_id,run_id,ts,type,payload) VALUES (?,?,?,?,?)",
                 ("p_9", "r", T0, "usage", json.dumps({"input": 1000, "output": 500})))
    conn.commit()
    conn.close()

    data = BR.collect(path, "parent")
    q = data["questions"][0]
    assert q["difficulty"] == "hard"
    assert q["flag_count"] == 2 and q["flags_correct"] == 2
    assert q["total_score"] == 700 and q["awarded"] == 700
    assert data["aggregate"]["flag_count"] == 2
    # 已通关的题对外一律按关闭算，哪怕 config 里留着 available
    assert q["container_status"] == "stopped"
    table = BR.render(data)
    assert "| hard |" in table and "2/2" in table


def test_calls_per_flag_and_cache_hit_are_reported(tmp_path):
    """速度的两个读数：每旗调用数（能力/效率）与缓存命中率（上下文有没有打穿）。

    2026-12-25 那份手写报告里，这两项只能靠人从原始数字里推（530/8≈66 次调用/旗）；
    漏了它们就看不出"是模型笨还是上下文白付钱"。
    """
    data = BR.collect(_db(tmp_path), "parent")
    agg = data["aggregate"]
    assert agg["calls"] == 530 and agg["flags_correct"] == 8
    assert agg["calls_per_flag"] == round(530 / 8, 1)
    assert 0.0 < agg["cache_hit_ratio"] < 1.0
    table = BR.render(data)
    assert "调用/旗" in table and "缓存命中" in table
    assert "次调用/旗" in table and "缓存命中" in table
    # pace-18 是最贵的一题（318 次调用拿 3 面旗）
    row = next(line for line in table.splitlines() if "pace-18" in line)
    assert "| 318 | 106 |" in row


def test_rotation_line_appears_when_sessions_were_reopened(tmp_path):
    """轮换是"我们自己造成的慢"，且只在复盘表里看不出来（调用/token 都正常）。

    所以复盘表必须主动报一行：轮换几次、冷启动多付多少输入 tok。
    """
    path = _db(tmp_path)
    conn = sqlite3.connect(path)
    pid = "p_pace-01"
    for i in range(3):
        conn.execute(
            "INSERT INTO events(project_id,run_id,ts,type,payload) VALUES (?,?,?,?,?)",
            (pid, f"{pid}-r0", T0 + i, "usage",
             json.dumps({"role": "lead", "input": 200, "cache_read": 5000, "output": 10})),
        )
    conn.execute(
        "INSERT INTO events(project_id,run_id,ts,type,payload) VALUES (?,?,?,?,?)",
        (pid, f"{pid}-r0", T0 + 3, "session_rotation",
         json.dumps({"role": "lead", "reason": "token_budget", "handoff_chars": 800})),
    )
    for i in range(3):
        conn.execute(
            "INSERT INTO events(project_id,run_id,ts,type,payload) VALUES (?,?,?,?,?)",
            (pid, f"{pid}-r0", T0 + 4 + i, "usage",
             json.dumps({"role": "lead", "input": 6000, "cache_read": 0, "output": 10})),
        )
    conn.commit()
    conn.close()

    data = BR.collect(path, "parent")
    assert data["aggregate"]["rotations"] == 1
    assert data["aggregate"]["rotation_cold_tokens"] == 6000 - 200
    assert "**轮换**：1 次会话重开" in BR.render(data)


def test_no_rotation_no_line(tmp_path):
    assert "**轮换**" not in BR.render(BR.collect(_db(tmp_path), "parent"))


def test_missing_tool_section_and_precise_hits(tmp_path):
    """粗信号换精信号：404 页面的 `Not Found` 不该再被算成缺件。"""
    path = _db(tmp_path)
    conn = sqlite3.connect(path)
    pid = "p_pace-01"
    body_404 = json.dumps({"tool": "http_request", "body": "<title>404 Not Found</title>"})
    body_miss = json.dumps({"tool": "run", "body": "bash: nmap: command not found"})
    for i, body in enumerate([body_404, body_miss, body_miss]):
        conn.execute(
            "INSERT INTO events(project_id,run_id,ts,type,payload) VALUES (?,?,?,?,?)",
            (pid, f"{pid}-r0", T0 + i, "tool_result", body),
        )
    conn.commit()
    conn.close()

    data = BR.collect(path, "parent")
    q = next(x for x in data["questions"] if x["code"] == "pace-01")
    assert q["missing_hits"] == 2                     # 只有两次真缺件
    assert "缺件拖累" in BR.render(data)
    text = BR.render(data)
    assert "## 缺件拖累（环境账，不是能力账）" in text
    assert "`nmap`" in text


def test_env_snapshot_line_comes_from_the_start_all_event(tmp_path):
    """开跑快照 × 本轮缺件：报告里要能同时看到"开跑缺了什么"和"真绊到什么"。"""
    path = _db(tmp_path)
    conn = sqlite3.connect(path)
    pid = "p_pace-01"
    conn.execute(
        "INSERT INTO events(project_id,run_id,ts,type,payload) VALUES (?,?,?,?,?)",
        ("parent", None, T0 - 5, "env",
         json.dumps({"total": 115, "missing_count": 2, "broken_count": 0,
                     "missing": ["nmap", "radare2"], "broken": {}, "clean": False})),
    )
    conn.execute(
        "INSERT INTO events(project_id,run_id,ts,type,payload) VALUES (?,?,?,?,?)",
        (pid, f"{pid}-r0", T0 + 1, "tool_result",
         json.dumps({"tool": "run", "body": "bash: nmap: command not found"})),
    )
    conn.commit()
    conn.close()

    data = BR.collect(path, "parent")
    assert data["aggregate"]["env_snapshot"]["missing_count"] == 2
    text = BR.render(data)
    assert "开跑环境：115 项里缺 2 件" in text
    assert "真被本题绊到的是 `nmap`" in text


def test_no_snapshot_no_line(tmp_path):
    text = BR.render(BR.collect(_db(tmp_path), "parent"))
    assert "开跑环境" not in text


def test_env_blocked_question_leaves_the_capability_denominator(tmp_path):
    """环境受限的题不进能力评估 —— 但也不是"算它满分"，只是**换分母**。

    pace-41 满分 400、没做出来；它真被 binwalk 缺件绊到。所以能力口径是
    "其余 6 题"，不是 "pace-41 本该得分"。
    """
    path = _db(tmp_path, extra=[("pace-41", "medium", 400, 600, 40, 50_000, 12_000, 1, False, 1)])
    conn = sqlite3.connect(path)
    pid = "p_pace-41"
    conn.execute(
        "INSERT INTO events(project_id,run_id,ts,type,payload) VALUES (?,?,?,?,?)",
        ("parent", None, T0 - 9, "env",
         json.dumps({"total": 115, "missing_count": 1, "broken_count": 0,
                     "missing": ["binwalk"], "broken": {}, "clean": False})),
    )
    conn.execute(
        "INSERT INTO events(project_id,run_id,ts,type,payload) VALUES (?,?,?,?,?)",
        (pid, "x", T0 + 1, "tool_result",
         json.dumps({"tool": "run", "body": "binwalk: command not found"})),
    )
    conn.commit()
    conn.close()

    data = BR.collect(path, "parent")
    agg = data["aggregate"]
    q = next(x for x in data["questions"] if x["code"] == "pace-41")
    assert q["env_blocked"] is True and q["env_hit_names"] == ["binwalk"]
    assert any("环境受限" in n for n in (q["notes"] or []))

    assert agg["env_blocked"] == ["pace-41"]
    assert agg["graded"]["questions"] == agg["questions"] - 1
    assert agg["graded"]["max_score"] == agg["max_score"] - 400
    assert agg["graded"]["awarded"] == agg["awarded"]          # 它本来就没得分
    assert "环境受限" in BR.verdict(agg)

    text = BR.render(data)
    assert "**能力口径**" in text and "扣除 1 道环境受限题（pace-41）" in text
    assert "环境账不进能力评估" in text


def test_dirty_environment_without_hits_does_not_excuse_failures(tmp_path):
    """开跑缺件清单不干净，但这一轮压根没被绊到 → 失败照样算能力账。"""
    path = _db(tmp_path, extra=[("pace-42", "medium", 400, 600, 40, 50_000, 12_000, 1, False, 1)])
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO events(project_id,run_id,ts,type,payload) VALUES (?,?,?,?,?)",
        ("parent", None, T0 - 9, "env",
         json.dumps({"total": 115, "missing_count": 1, "broken_count": 0,
                     "missing": ["binwalk"], "broken": {}, "clean": False})),
    )
    conn.commit()
    conn.close()

    agg = BR.collect(path, "parent")["aggregate"]
    assert agg["env_blocked"] == []
    assert agg["graded"]["questions"] == agg["questions"]
    assert "能力口径" not in BR.render(BR.collect(path, "parent"))


# ------------------------------------------------------ 机制读数（2026-12-31）
def _log(conn, pid, msg, *, ts=T0, typ="log"):
    conn.execute(
        "INSERT INTO events(project_id,run_id,ts,type,payload) VALUES (?,?,?,?,?)",
        (pid, f"{pid}-r0", ts, typ, json.dumps({"level": "info", "message": msg},
                                               ensure_ascii=False)),
    )


def test_mech_section_counts_every_new_signal(tmp_path):
    """这几轮加的机制，各自数得出来 —— 否则"接线了"和"跑起来了"永远分不清。"""
    path = _db(tmp_path)
    conn = sqlite3.connect(path)
    pid = "p_pace-01"
    _log(conn, pid, "🛈 本回合提示：tail-resume、must-act（合计 512 字）")
    _log(conn, pid, "🛈 本回合提示：must-act（合计 111 字）")
    _log(conn, pid, "🛈 回合中提示（run_cmd）：deadline-clamp（合计 73 字）")
    _log(conn, pid, "🛈 回合中提示（turn）：turn-budget（合计 125 字）")
    _log(conn, pid, "⏱ 动作被时间盒闸挡回（run_cmd，本跑第 3 次）：只允许收尾。")
    _log(conn, pid, "⏱ 动作被时间盒闸挡回（http_request，本跑第 7 次）：只允许收尾。")
    _log(conn, pid, "⏱ 本回合只剩 29 秒，已把这条命令的超时从 不限时 压到 27 秒。")
    _log(conn, pid, "连续 6 个回合没有任何工具调用（只有文字），结束本遍，交由自动重试的新会话。")
    conn.execute(
        "INSERT INTO events(project_id,run_id,ts,type,payload) VALUES (?,?,?,?,?)",
        (pid, f"{pid}-r0", T0, "status", json.dumps({"status": "queued", "reason": "concurrency"})),
    )
    conn.commit()
    conn.close()

    mech = BR.collect(path, "parent")["aggregate"]["mech"]
    assert mech["turn_hint_lines"] == 2
    assert mech["hints"] == {"tail-resume": 1, "must-act": 2}      # 同 key 累加
    assert mech["side_hint_lines"] == 2
    assert mech["side_hints"]["run_cmd"] == {"deadline-clamp": 1}
    assert mech["side_hints"]["turn"] == {"turn-budget": 1}
    assert mech["blocked_total"] == 2
    assert mech["blocked_by_tool"] == {"run_cmd": 1, "http_request": 1}
    assert mech["blocked_max"] == 7            # "本跑第 N 次"里最大的那个
    assert mech["clamped"] == 1
    assert mech["zero_action_stops"] == 1
    assert mech["queued"] == 1

    text = BR.render(BR.collect(path, "parent"))
    assert "**机制读数**" in text
    assert "must-act×2" in text and "deadline-clamp×1" in text
    assert "挡回 2 次" in text and "第 7 次" in text


def test_mech_section_is_silent_when_nothing_fired(tmp_path):
    """一条都没触发就不占版面 —— 免得把"没跑起来"读成"跑了但没数"。"""
    data = BR.collect(_db(tmp_path), "parent")
    assert data["aggregate"]["mech"]["blocked_total"] == 0
    assert "**机制读数**" not in BR.render(data)


def test_hint_line_parsers_are_pinned():
    """两种日志行的格式是 `hint_trace` 定死的；解析按它写，别的地方改格式这里要跟着红。"""
    assert BR._hint_keys("🛈 本回合提示：tail-resume、entry-drift（合计 512 字）") == [
        "tail-resume", "entry-drift"]
    assert BR._hint_keys("🛈 回合中提示（run_cmd）：deadline-clamp（合计 73 字）") == [
        "deadline-clamp"]
    # "等 N 条" 是截断标记，不是 key
    assert BR._hint_keys("🛈 本回合提示：a、b、等 13 条（合计 91 字）") == ["a", "b"]
    assert BR._side_source("🛈 回合中提示（run_cmd）：deadline-clamp") == "run_cmd"
    assert BR._side_source("⏱ 动作被时间盒闸挡回（http_request，本跑第 3 次）") == "http_request"
    assert BR._side_source("🛈 本回合提示：a") == ""
