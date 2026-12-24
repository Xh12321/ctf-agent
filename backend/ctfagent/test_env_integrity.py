"""环境完整性分类、模型输出门控与独立证据停止条件回归。"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.env_integrity import (  # noqa: E402
    classify_observation,
    model_instruction,
    should_stop_repeated,
)
from backend.ctfagent.agents import tools as tools_mod  # noqa: E402


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        (
            "redis-web holds flag{real-flag}; redis-service provides command execution "
            "on an independent filesystem",
            "redis_flag_container_mismatch",
        ),
        (
            "PHP Fatal error: PDOException: SQLSTATE[HY000] [2002] Connection refused",
            "database_init_failed",
        ),
        ("bash: unzip: command not found", "missing_dependency"),
        ("getaddrinfo ENOTFOUND redis-service", "dns_or_alias_mismatch"),
        ("platform: challenge instance resource unavailable", "platform_resource_unavailable"),
    ],
)
def test_classify_five_environment_issue_kinds(text, kind):
    issue = classify_observation(text)
    assert issue is not None
    assert issue["kind"] == kind
    assert issue["action"]
    assert 0.0 < issue["confidence"] <= 1.0
    assert issue["evidence"]
    assert str(issue["evidence_key"]).startswith(kind + ":")


def test_database_missing_sql_and_required_dependencies():
    sql_issue = classify_observation(
        "docker-entrypoint-initdb.d: /docker-entrypoint-initdb.d/01-init.sql: "
        "No such file or directory"
    )
    assert sql_issue["kind"] == "database_init_failed"
    assert classify_observation("ModuleNotFoundError: No module named 'tarlib'")["kind"] == "missing_dependency"
    assert classify_observation('Fatal error: Class "ZipArchive" not found')["kind"] == "missing_dependency"
    assert classify_observation(
        "PHP Fatal error: Failed opening required '/var/www/html/tarlib.class.php'"
    )["kind"] == "missing_dependency"
    assert classify_observation(
        "PHP Warning: require_once(/var/www/html/unzip.class.php): "
        "Failed to open stream: No such file or directory"
    )["kind"] == "missing_dependency"


def test_redis_instruction_forbids_backend_full_disk_flag_search():
    issue = classify_observation(
        "redis-web: /flag contains flag{one}\n"
        "redis-service: uid=999(redis) command execution; different containers"
    )
    instruction = model_instruction(issue)
    assert "禁止继续" in instruction
    assert "全盘找旗" in instruction
    assert "redis-service" in instruction
    assert "不得自动标记完成" in instruction
    assert "不得虚构 flag" in instruction


def test_database_init_instruction_checks_environment_before_payload():
    issue = classify_observation("db connection failed: could not connect to database")
    instruction = model_instruction(issue)
    assert "先核环境" in instruction
    assert "不要先换 payload" in instruction
    assert ".sql" in instruction


def test_knowledge_documentation_is_not_dependency_failure():
    doc = (
        "CD-142 include/require 型 sink：参数被拼进 include / require / require_once；"
        "给了不存在的路径会报错并打印实际打开路径。"
    )
    assert classify_observation(doc) is None


@pytest.mark.parametrize(
    "text",
    [
        "HTTP/1.1 404 Not Found",
        "GET /init.sql HTTP/1.1 404 Not Found",
        "GET /unzip.class.php HTTP/1.1 404 Not Found",
        "GET /tarlib.class.php HTTP/1.1 404 Not Found",
        "SQLSTATE[42000]: You have an error in your SQL syntax near 'WHERE'",
        "ordinary target response: no vulnerability found",
        "redis-web and redis-service are both healthy; no flag or execution evidence",
    ],
)
def test_normal_failures_are_not_environment_blockers(text):
    assert classify_observation(text) is None


def test_stop_requires_two_independent_evidence_items():
    issue = classify_observation("getaddrinfo ENOTFOUND db")
    assert should_stop_repeated(issue, 0) is False
    assert should_stop_repeated(issue, 1) is False
    assert should_stop_repeated(issue, 2) is True
    assert should_stop_repeated(issue, 3) is True
    assert should_stop_repeated(None, 2) is False
    assert should_stop_repeated({}, 2) is False


def test_identical_replay_is_not_independent_evidence(monkeypatch):
    ctx = SimpleNamespace(project_id="env-repeat", run_id="run-env-repeat")
    events = []

    async def fake_emit(project_id, kind, payload=None, run_id=None, **_kwargs):
        events.append((kind, dict(payload or {})))

    monkeypatch.setattr(tools_mod, "emit", fake_emit)

    async def observe(text):
        return await tools_mod._observe_environment_integrity(ctx, text, tool="run_cmd")

    first = asyncio.run(observe("getaddrinfo ENOTFOUND db"))
    replay = asyncio.run(observe("getaddrinfo ENOTFOUND db"))
    assert "仅 1 次独立证据" in first
    assert "仅 1 次独立证据" in replay
    assert [p["independent_evidence"] for k, p in events if k == "environment_integrity"] == [1, 1]
    assert not any(p["stop_recommended"] for k, p in events if k == "environment_integrity")

    second = asyncio.run(observe("Could not resolve host: mysql"))
    assert "已有 2 次独立证据" in second
    last = [p for k, p in events if k == "environment_integrity"][-1]
    assert last["independent_evidence"] == 2
    assert last["stop_recommended"] is True


def _wrapped_run_cmd(ctx, text):
    async def fake_tool(_args):
        return {"content": [{"type": "text", "text": text}]}

    fake_tool._ctfagent_name = "run_cmd"
    fake_tool._ctfagent_description = "test"
    fake_tool._ctfagent_schema = {}
    return tools_mod._with_evidence_record(ctx, fake_tool)


def test_tool_output_emits_event_and_appends_model_instruction(tmp_path, monkeypatch):
    ctx = SimpleNamespace(
        project_id="env-tool", run_id="run-env-tool", workspace_dir=str(tmp_path),
        goal_reached=False,
    )
    events = []

    async def fake_emit(project_id, kind, payload=None, run_id=None, **_kwargs):
        events.append((kind, dict(payload or {})))

    monkeypatch.setattr(tools_mod, "emit", fake_emit)
    tool = _wrapped_run_cmd(ctx, "bash: unzip: command not found")
    result = asyncio.run(tool({}))
    body = result["content"][0]["text"]
    assert body.startswith("bash: unzip: command not found")
    assert "【环境完整性·missing_dependency】" in body
    event = next(p for k, p in events if k == "environment_integrity")
    assert event["kind"] == "missing_dependency"
    assert event["tool"] == "run_cmd"
    assert event["stop_recommended"] is False
    assert ctx.goal_reached is False

    # 第二次相同原文会走证据折叠，但环境提示不能被折叠掉。
    repeated = asyncio.run(tool({}))
    assert "【环境完整性·missing_dependency】" in repeated["content"][0]["text"]


def test_environment_event_failure_does_not_block_tool_result(tmp_path, monkeypatch):
    ctx = SimpleNamespace(
        project_id="env-event-failure", run_id="run-env-event-failure",
        workspace_dir=str(tmp_path), goal_reached=False,
    )

    async def broken_emit(*_args, **_kwargs):
        raise RuntimeError("event backend unavailable")

    monkeypatch.setattr(tools_mod, "emit", broken_emit)
    tool = _wrapped_run_cmd(ctx, "getaddrinfo ENOTFOUND db")
    result = asyncio.run(tool({}))
    body = result["content"][0]["text"]
    assert body.startswith("getaddrinfo ENOTFOUND db")
    assert "【环境完整性·dns_or_alias_mismatch】" in body
    assert not result.get("is_error")
    assert ctx.goal_reached is False
