"""复盘表里的「对账读数」：四行读数照抄最后一次，不重算、不互相替代。"""
from __future__ import annotations

import json
import sqlite3

from backend.ctfagent import bench_report as BR
from backend.ctfagent.test_bench_report import SCHEMA, T0


def _db(tmp_path, logs):
    path = tmp_path / "ctf.db"
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    conn.execute("INSERT INTO projects VALUES ('parent','评测','benchmark',NULL,NULL,NULL,'{}','idle',NULL,?,?)",
                 (T0, T0))
    cfg = json.dumps({"benchmark": {"unique_code": "q1", "difficulty": "easy", "total_score": 250,
                                   "flag_count": 1, "correct_flag_count": 1,
                                   "is_completed": True, "container_status": "stopped"}})
    conn.execute("INSERT INTO projects VALUES ('p1','q1','single','10.0.0.1:80',NULL,NULL,?,'idle','parent',?,?)",
                 (cfg, T0, T0))
    conn.execute("INSERT INTO runs VALUES ('r1','p1','completed',1,1,NULL,?,?)", (T0, T0 + 10))
    conn.execute("INSERT INTO flags VALUES ('f1','p1','q1',0,'flag{a}',1,1,250.0,?)", (T0,))
    for i, msg in enumerate(logs):
        conn.execute("INSERT INTO events(project_id,run_id,ts,type,payload) VALUES ('p1','r1',?,'log',?)",
                     (T0 + 100 + i, json.dumps({"level": "info", "message": msg}, ensure_ascii=False)))
    conn.commit()
    conn.close()
    return path


def test_readings_section_renders_last_of_each(tmp_path):
    logs = [
        "🛈 拒绝读数：自家闸 3 发（越界 3、待确认 0）；目标侧拒绝 0 发（401/403 0、限流 0）",
        "🛈 图形码读数：出现 2 次；之后用了现成工具 1 次（50%）",
        "🛈 拒绝读数：自家闸 8 发（越界 8、待确认 0）；目标侧拒绝 1 发（401/403 1、限流 0）",
        "🛈 lead 读数：lead 调用 33 发（同参重复 27 发、≈80%）",
        "🛈 状态读数：读到过 4 个文件，其中 **2 个后来不见了**（丢的时间跨度 30 秒）",
        "无关日志不该进来",
    ]
    path = _db(tmp_path, logs)
    md = BR.render(BR.collect(path, "parent"))
    assert "**对账读数**" in md
    assert "自家闸 8 发" in md and "自家闸 3 发" not in md          # 取最后一次
    assert "图形码：出现 2 次；之后用了现成工具 1 次（50%）" in md
    assert "状态：读到过 4 个文件" in md
    assert "lead：lead 调用 33 发" in md
    assert "无关日志" not in md


def test_readings_are_found_on_parent_project_too(tmp_path):
    # benchmark 的读数打在父项目上；只查子题会让整节静默消失（本地踩过）
    path = _db(tmp_path, [])
    conn = sqlite3.connect(path)
    conn.execute("INSERT INTO events(project_id,run_id,ts,type,payload) VALUES ('parent',NULL,?, 'log', ?)",
                 (T0 + 999, json.dumps({"message": "🛈 拒绝读数：自家闸 8 发（越界 8、待确认 0）"},
                                       ensure_ascii=False)))
    conn.commit()
    conn.close()
    md = BR.render(BR.collect(path, "parent"))
    assert "拒绝：自家闸 8 发" in md


def test_section_absent_without_readings(tmp_path):
    path = _db(tmp_path, ["本遍候选：没有候选", "普通日志"])
    md = BR.render(BR.collect(path, "parent"))
    assert "**对账读数**" not in md


def test_prefixes_are_the_shipped_ones():
    # 前缀必须与实际打点的模块一致（改名会让报告静默少一行）
    from backend.ctfagent.engine import captcha_tax, deny_tax, lead_tax, state_loss

    assert deny_tax.line(["x"]).startswith("🛈 拒绝读数：") or deny_tax.line(["x"]) == ""
    assert state_loss.line(["x"]) == ""
    assert captcha_tax.line(["x"]) == ""
    # lead 读数没有数据时不打行（同一约定），有数据时的前缀在 lead_tax 的测试里钉着
    assert lead_tax.lead_line_many(["x"]) == ""
    for label, prefix in BR.READING_PREFIXES:
        assert prefix.startswith("🛈 ") and label


def test_post_score_row_counts_action_tools_after_full_score(tmp_path):
    """满分之后还剩几发有动作调用：只数满分日志之后的 `tool` 事件。"""
    path = _db(tmp_path, ["🛈 拒绝读数：自家闸 1 发（越界 1、待确认 0）"])
    conn = sqlite3.connect(path)
    conn.execute("INSERT INTO events(project_id,run_id,ts,type,payload) VALUES ('p1','r1',?,'tool',?)",
                 (T0 + 500, json.dumps({"tool": "http_request", "role": "lead"})))
    conn.execute("INSERT INTO events(project_id,run_id,ts,type,payload) VALUES ('p1','r1',?,'log',?)",
                 (T0 + 600, json.dumps({"message": "本题满分，立即收工并释放靶场槽位，切换下一题。"},
                                       ensure_ascii=False)))
    for i, (tool, role) in enumerate([("http_request", "lead"), ("payload_probe", "lead"),
                                      ("run_cmd", "recon")]):
        conn.execute("INSERT INTO events(project_id,run_id,ts,type,payload) VALUES ('p1','r1',?, 'tool', ?)",
                     (T0 + 700 + i, json.dumps({"tool": tool, "role": role})))
    conn.commit()
    conn.close()
    md = BR.render(BR.collect(path, "parent"))
    assert "满分后：满分之后仍有 **3 发**有动作调用" in md
    assert "http_request 1" in md and "lead 2" in md      # 满分前那一发不算；lead 两发、recon 一发
