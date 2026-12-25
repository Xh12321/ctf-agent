"""mock 模型的剧本逻辑（纯函数，不依赖 pi、不起进程）。

这一层值得单独钉住：`e2e_demo` 的自检要是被"模型自己走错"污染，绿了也说明不了链路。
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


def test_first_turn_runs_the_entry_probe():
    """开局第一发是 entry_probe：1 次调用收齐主页/robots/sitemap/链接表单。

    这条必须钉住 —— 剧本的第一步就是"开局怎么打"的样例，它退了就等于新工具没接上。
    """
    plan = MOCK.decide([], flag=FLAG, target="http://range", script=SCRIPT)
    assert plan["tool"] == "entry_probe"
    assert plan["args"]["url"] == "http://range"


def test_second_turn_probes_the_login_page():
    probe = "入口探针 http://range（3 发请求，1 次工具调用）\n  链接: http://range/login"
    plan = MOCK.decide(_results(probe), flag=FLAG, target="http://range", script=SCRIPT)
    assert plan["tool"] == "http_request"
    assert "'--" in plan["args"]["url"] and plan["args"]["url"].startswith("http://range/login")


def test_flag_is_read_out_of_the_tool_output_not_supplied_blindly():
    plan = MOCK.decide(_results("入口探针：没有 flag", 'HTTP 200\n{"flag": "flag{from_range}"}'),
                       flag=FLAG, target="http://range", script=SCRIPT)
    assert plan["tool"] == "report_flag"
    assert plan["args"]["flag"] == "flag{from_range}", "必须用工具输出里的那个值"


def test_falls_back_to_its_own_flag_only_when_no_flag_was_seen():
    plan = MOCK.decide(_results("入口探针：没扫到 flag", "HTTP 200\n<html>login</html>"),
                       flag=FLAG, target="http://range", script=SCRIPT)
    assert plan["tool"] == "report_flag"
    assert plan["args"]["flag"] == FLAG


def test_refused_probe_is_retried_instead_of_counting_as_a_step():
    # 编排器进入收尾阶段会把工具挡回来；这不算"已经打过题"，要重试
    plan = MOCK.decide(_results("wrap_up 只读收尾：本地拒绝攻击/非记录工具 entry_probe"),
                       flag=FLAG, target="http://range", script=SCRIPT)
    assert plan["tool"] == "entry_probe"


def test_gives_up_after_too_many_refusals():
    plan = MOCK.decide(_results(*["【系统】挡回"] * 7), flag=FLAG,
                       target="http://range", script=SCRIPT)
    assert "text" in plan and "tool" not in plan


def test_after_the_script_is_done_it_just_wraps_up():
    plan = MOCK.decide(_results("入口探针：没有 flag", "HTTP 200 flag{from_range}", "已提交，本题满分"),
                       flag=FLAG, target="http://range", script=SCRIPT)
    assert "text" in plan and "tool" not in plan


def test_a_one_step_script_never_submits():
    """反证用例用的就是这种剧本：探一下就走，永远不交旗。"""
    script = [{"tool": "http_request", "args": {"url": "{target}/login", "method": "GET"}}]
    plan = MOCK.decide(_results("HTTP 200 flag{from_range}"), flag=FLAG,
                       target="http://range", script=script)
    assert "tool" not in plan


def test_usage_is_reported_so_token_accounting_is_not_zero():
    body = {"messages": [{"role": "user", "content": "hi " * 40}]}
    usage = MOCK._usage(body, {"tool": "http_request", "args": {"url": "http://x/login"}})
    assert usage["prompt_tokens"] > 0 and usage["completion_tokens"] > 0
    assert usage["total_tokens"] == usage["prompt_tokens"] + usage["completion_tokens"]
