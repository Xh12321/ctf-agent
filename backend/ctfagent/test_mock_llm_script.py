"""mock 模型的剧本逻辑（纯函数，不依赖 pi、不起进程）。

这一层值得单独钉住：`e2e_demo` 的自检要是被"模型自己走错"污染，绿了也说明不了链路。

## 口径（2026-12-31 起）

剧本游标是**服务端状态**（`state` 字典），推进规则三条：

- 最后一发是成功的工具结果 → 游标 +1；
- 最后一发被编排器挡回 → 原地重放（连续超过 `max_retry` 次就跳过这一步）；
- 其它（回合刚开头，最后一条是 user）→ 交付当前步，不推进。

交付 `{"text": …}` 步时游标立刻 +1（那种步不会有工具结果）。以前按"数消息里的成功
结果"推进，跨回合必然错位 —— 实测每个回合都从第 1 步重来，白跑 4 分钟。
"""
from __future__ import annotations

import importlib.util
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

MOCK_PATH = REPO / "tools" / "local_range" / "mock_llm.py"


def _load():
    spec = importlib.util.spec_from_file_location("mock_llm_under_test", MOCK_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)          # type: ignore[union-attr]
    return mod


MOCK = _load()
FLAG = "flag{unit_test}"
SCRIPT = MOCK.DEFAULT_SCRIPT


def _results(*texts):
    return [{"role": "tool", "content": t} for t in texts]


def _step(state, messages, script=None, flag=FLAG):
    return MOCK.decide(messages, flag=flag, target="http://range",
                       script=SCRIPT if script is None else script, state=state)


def test_first_turn_runs_the_entry_probe():
    """开局第一发是 entry_probe：1 次调用收齐主页/robots/sitemap/链接表单。

    这条必须钉住 —— 剧本的第一步就是"开局怎么打"的样例，它退了就等于新工具没接上。
    """
    plan = _step({}, [])
    assert plan["tool"] == "entry_probe"
    assert plan["args"]["url"] == "http://range"


def test_second_call_probes_the_login_page():
    st = {}
    _step(st, [])
    probe = "入口探针 http://range（3 发请求，1 次工具调用）\n  链接: http://range/login"
    plan = _step(st, _results(probe))
    assert plan["tool"] == "http_request"
    assert "'--" in plan["args"]["url"] and plan["args"]["url"].startswith("http://range/login")


def test_flag_is_read_out_of_the_tool_output_not_supplied_blindly():
    st = {}
    _step(st, [])
    _step(st, _results("入口探针：没有 flag"))
    plan = _step(st, _results("入口探针：没有 flag", 'HTTP 200\n{"flag": "flag{from_range}"}'))
    assert plan["tool"] == "report_flag"
    assert plan["args"]["flag"] == "flag{from_range}", "必须用工具输出里的那个值"


def test_falls_back_to_its_own_flag_only_when_no_flag_was_seen():
    st = {}
    _step(st, [])
    _step(st, _results("入口探针：没扫到 flag"))
    plan = _step(st, _results("入口探针：没扫到 flag", "HTTP 200\n<html>login</html>"))
    assert plan["tool"] == "report_flag"
    assert plan["args"]["flag"] == FLAG


def test_refused_probe_is_retried_instead_of_counting_as_a_step():
    # 编排器进入收尾阶段会把工具挡回来；这不算"已经打过题"，要重试
    st = {}
    _step(st, [])
    plan = _step(st, _results("wrap_up 只读收尾：本地拒绝攻击/非记录工具 entry_probe"))
    assert plan["tool"] == "entry_probe"


def test_gives_up_after_too_many_refusals():
    st = {}
    for _ in range(MOCK.__dict__.get("MAX_RETRY_DEFAULT", 5) + 2):
        plan = _step(st, _results("【系统】挡回"))
    # 一直挡回来 → 要么跳过这一步，要么直接收手；不许死在同一发上
    assert plan.get("tool") != "entry_probe" or "text" in plan


def test_after_the_script_is_done_it_just_wraps_up():
    plan = _step({"i": len(SCRIPT)}, _results("已提交，本题满分"))
    assert "text" in plan and "tool" not in plan


def test_a_one_step_script_never_submits():
    """反证用例用的就是这种剧本：探一下就走，永远不交旗。"""
    script = [{"tool": "http_request", "args": {"url": "{target}/login", "method": "GET"}}]
    plan = _step({"i": 1}, [], script=script)
    assert "tool" not in plan


def test_text_steps_end_a_turn_and_move_the_cursor():
    """`{"text": …}` 步：说完就结束回合，所以游标必须自己往前走（它等不到工具结果）。"""
    script = [{"text": "先想一想。"}, {"tool": "entry_probe", "args": {"url": "{target}"}}]
    st = {}
    plan = _step(st, [], script=script)
    assert plan == {"text": "先想一想。"}
    assert st["i"] == 1
    plan = _step(st, [{"role": "user", "content": "下一回合"}], script=script)
    assert plan["tool"] == "entry_probe"


def test_usage_is_reported_so_token_accounting_is_not_zero():
    body = {"messages": [{"role": "user", "content": "hi " * 40}]}
    usage = MOCK._usage(body, {"tool": "http_request", "args": {"url": "http://x/login"}})
    assert usage["prompt_tokens"] > 0 and usage["completion_tokens"] > 0
    assert usage["total_tokens"] == usage["prompt_tokens"] + usage["completion_tokens"]
