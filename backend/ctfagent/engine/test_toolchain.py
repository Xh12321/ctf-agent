"""工具链体检（2026-12-24）：把「apt 静默缺件」变成开跑前就知道的事实。

测试全部注入探针（`which` / `find_spec`），不依赖本机装了什么 —— 否则同一份代码
在开发机（工具齐）和 CI（工具缺）上会给出不同结论，测试本身就变成了"环境探测器"。
"""
from __future__ import annotations

import copy
import json
import pathlib
import re

import pytest

from backend.ctfagent.engine import toolchain as TC

DOCKERFILE = pathlib.Path(__file__).resolve().parents[3] / "Dockerfile"


def _probe(present: set[str]):
    """造一对注入探针：present 里的算有，其余算没有。"""
    def which(name: str):
        return f"/usr/bin/{name}" if name in present else None

    def find_spec(name: str):
        return object() if name in present else None

    return which, find_spec


ALL_NAMES = [n.name for n in TC.EXPECTED]


@pytest.fixture(autouse=True)
def _isolate_process_caches():
    """`_VERIFY` / `_CACHE` 是**模块级进程状态**：verify 的测试会把"坏件"留在里面，
    于是后面 `inventory()` 看见了不属于自己的 `gdb`，`brief()` 就不空了 ——
    顺序一变就红，看起来像产品 bug。隔离的是测试，产品行为一点没改。
    """
    saved_verify = copy.deepcopy(dict(TC._VERIFY))
    saved_cache = copy.deepcopy(dict(TC._CACHE))
    yield
    TC._VERIFY.clear()
    TC._VERIFY.update(saved_verify)
    TC._CACHE.clear()
    TC._CACHE.update(saved_cache)


def test_inventory_splits_present_and_missing_without_touching_skips():
    which, find_spec = _probe({"gdb", "nmap", "pwn"})
    inv = TC.inventory(which=which, find_spec=find_spec, skips=set())
    assert "gdb" in inv["ok"] and "nmap" in inv["ok"] and "pwn" in inv["ok"]
    assert "sqlmap" in inv["missing"]
    assert inv["build_skipped"] == []
    assert inv["missing_count"] == len(ALL_NAMES) - 3
    assert inv["total"] == len(ALL_NAMES)


def test_build_skipped_is_separate_from_missing():
    """构建期被源跳过 ≠ 装了但探不到：前者重装没意义，模型该知道区别。"""
    which, find_spec = _probe(set())
    inv = TC.inventory(which=which, find_spec=find_spec, skips={"sqlmap", "nikto"})
    assert set(inv["build_skipped"]) == {"sqlmap", "nikto"}
    assert "sqlmap" not in inv["missing"] and "nikto" not in inv["missing"]
    assert "gdb" in inv["missing"]


def test_missing_is_grouped_by_surface():
    which, find_spec = _probe(set())
    inv = TC.inventory(which=which, find_spec=find_spec, skips=set())
    assert "sqlmap" in inv["by_group"]["Web"]
    assert "tshark" in inv["by_group"]["密码/取证"]


def test_brief_is_empty_when_everything_is_present():
    which, find_spec = _probe(set(ALL_NAMES))
    inv = TC.inventory(which=which, find_spec=find_spec, skips=set())
    assert TC.brief(data=inv) == ""


def test_brief_caps_names_and_mentions_groups_and_discipline():
    which, find_spec = _probe(set())
    inv = TC.inventory(which=which, find_spec=find_spec, skips={"nikto"})
    text = TC.brief(limit=3, data=inv)
    assert "## 本机缺件" in text
    assert "构建期就被源跳过" in text and "`nikto`" in text
    assert "等 " in text                      # 被截断时给出总数
    assert "受影响的面" in text
    assert "command not found" in text        # 最要紧的一句：别把它当题目线索


def test_install_hint_only_lists_known_packages_and_skips_pure_binaries():
    which, find_spec = _probe(set())
    inv = TC.inventory(which=which, find_spec=find_spec, skips=set())
    hint = TC.install_hint(inv)
    apt_line = next(ln for ln in hint.splitlines() if ln.startswith("apt-get install"))
    assert "sqlmap" in apt_line
    assert "netcat-traditional" in apt_line   # 包名 ≠ 命令名的那些，必须按包名装
    assert " nc " not in apt_line and not apt_line.endswith(" nc")
    pip_line = next((ln for ln in hint.splitlines() if "pip install" in ln), "")
    # import 名 ≠ 发行名：pip install Crypto/pwn/z3 都会失败，必须是 pycryptodome/pwntools/z3-solver
    assert "pwntools" in pip_line and "pycryptodome" in pip_line and "z3-solver" in pip_line
    assert " Crypto " not in pip_line and " pwn " not in pip_line


def test_read_build_skips_ignores_comments_and_missing_file(tmp_path):
    f = tmp_path / "skips.txt"
    f.write_text("# 构建期跳过\n\nsqlmap\n  nikto  \n", encoding="utf-8")
    assert TC.read_build_skips(f) == {"sqlmap", "nikto"}
    assert TC.read_build_skips(tmp_path / "nope.txt") == set()


def test_cached_inventory_probes_once_and_refresh_forces_reprobe(monkeypatch):
    calls: list[int] = []

    def fake_inventory(**_kw):
        calls.append(1)
        return {"total": 1, "ok": [], "missing": ["x"], "build_skipped": [],
                "missing_count": 1, "by_group": {}, "detail": []}

    monkeypatch.setattr(TC, "inventory", fake_inventory)
    TC.refresh()                 # 清缓存并探一次
    TC.cached_inventory()
    TC.cached_inventory()
    assert len(calls) == 1       # 每轮 build_system_prompt 不该每轮扫 PATH
    TC.refresh()
    assert len(calls) == 2


def test_log_line_says_all_present_when_nothing_missing(monkeypatch):
    """全齐也要打一行："缺 0 件"本身是信息（否则分不清"体检没过"和"没缺件"）。"""
    monkeypatch.setattr(TC, "cached_inventory", lambda: {"total": 5, "missing": [], "build_skipped": []})
    assert "全齐" in TC.log_line()

    monkeypatch.setattr(
        TC, "cached_inventory",
        lambda: {"total": 9, "missing": ["a", "b"], "build_skipped": []},
    )
    line = TC.log_line()
    assert "缺件 2/9" in line and "a、b" in line


def test_cli_json_and_exit_code(monkeypatch, capsys):
    inv = {"total": 1, "ok": [], "missing": ["x"], "build_skipped": [],
           "missing_count": 1, "by_group": {}, "detail": [
               {"name": "x", "group": "基础", "package": "", "kind": "bin",
                "state": "missing", "why": "", "alt": ""}]}
    monkeypatch.setattr(TC, "inventory", lambda **_kw: inv)
    assert TC.main(["--json"]) == 0
    assert json.loads(capsys.readouterr().out)["missing"] == ["x"]
    assert TC.main([]) == 1       # 有缺件 → rc=1，脚本能当闸用


# ---------------------------------------------------------------- Dockerfile 契约


def _dockerfile_apt_packages() -> set[str]:
    raw = DOCKERFILE.read_text(encoding="utf-8")
    pkgs: set[str] = set()
    # 形如 `for p in \n a b c \n; do` 和单行 `for p in openvpn adb afl++; do`
    for block in re.finditer(r"for p in(.*?);\s*do", raw, re.S):
        for token in block.group(1).replace("\\", " ").split():
            if token and not token.startswith("#"):
                pkgs.add(token)
    return pkgs


def test_every_apt_package_in_dockerfile_is_covered():
    """漂移闸：Dockerfile 加了包而体检表没跟上，这条会红。"""
    packages = _dockerfile_apt_packages()
    assert packages, "Dockerfile 解析失败（格式变了？）"
    known = {n.package for n in TC.EXPECTED if n.package} | set(TC.PKG_NO_BINARY)
    unknown = sorted(packages - known)
    assert not unknown, f"这些包既没进体检表也没进 PKG_NO_BINARY：{unknown}"


def test_dockerfile_records_build_skips_for_runtime():
    """构建期跳过必须落盘，否则运行时只能看到"探不到"，分不清是源里没有还是没装。"""
    raw = DOCKERFILE.read_text(encoding="utf-8")
    assert "toolchain_skips.txt" in raw
    assert TC.DEFAULT_SKIP_FILE in raw


# ---------------------------------------------------------------- 接进系统提示


def _sys_prompt():
    from backend.ctfagent.agents.prompts import build_system_prompt
    from backend.ctfagent.scope import Scope

    return build_system_prompt(Scope(targets=["10.0.0.5"], ips=["10.0.0.5"]), "/tmp/ws", "getshell")


def _force_inventory(monkeypatch, missing: list[str], skipped: list[str] | None = None):
    inv = {
        "total": 10, "ok": [], "missing": missing, "build_skipped": skipped or [],
        "missing_count": len(missing) + len(skipped or []),
        "by_group": {"Web": missing} if missing else {}, "detail": [],
    }
    monkeypatch.setattr(TC, "cached_inventory", lambda: inv)
    return inv


def test_system_prompt_carries_the_missing_list(monkeypatch):
    _force_inventory(monkeypatch, ["sqlmap", "gdb"], ["nikto"])
    text = _sys_prompt()
    assert "## 本机缺件" in text
    assert "`sqlmap`" in text and "`gdb`" in text
    assert "`nikto`" in text and "构建期就被源跳过" in text
    # 缺件段落必须在最后：前面的模板一个字不动，A/B 才好比对
    assert text.rstrip().endswith("`python3 -m backend.ctfagent.engine.toolchain`。")


def test_system_prompt_unchanged_when_toolchain_is_complete(monkeypatch):
    _force_inventory(monkeypatch, [])
    assert "## 本机缺件" not in _sys_prompt()


def test_system_prompt_brief_can_be_switched_off(monkeypatch):
    _force_inventory(monkeypatch, ["sqlmap"])
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "toolchain_brief_enabled", False, raising=False)
    assert "## 本机缺件" not in _sys_prompt()


# ---------------------------------------------------------------- 「能不能用」（探版）


class _R:
    def __init__(self, rc=0, out="", err=""):
        self.returncode = rc
        self.stdout = out
        self.stderr = err


def _runner(table):
    """table: name → _R 或 Exception 实例。"""
    def run(argv, _timeout):
        name = pathlib.Path(argv[0]).name
        value = table.get(name, _R())
        if isinstance(value, BaseException):
            raise value
        return value

    return run


def _which_all(names):
    return lambda n: f"/usr/bin/{n}" if n in names else None


def test_verify_flags_nonzero_exit_as_broken():
    which = _which_all({"gdb", "nmap"})
    broken = TC.verify(which=which, runner=_runner({"nmap": _R(rc=2, err="usage")}))
    assert broken == {"nmap": "探版退出码 2"}
    assert "gdb" not in broken


def test_verify_flags_shared_library_failure_even_with_rc_zero():
    """最阴的一种：命令存在、退出码 0，但实际是动态库缺失时打印的错误。"""
    which = _which_all({"r2"})
    broken = TC.verify(
        which=which,
        runner=_runner({"r2": _R(rc=0, err="r2: error while loading shared libraries: libr2.so")}),
    )
    assert "启动失败" in broken["r2"]
    assert "shared libraries" in broken["r2"]


def test_verify_skips_tools_that_are_not_installed():
    which = _which_all(set())
    broken = TC.verify(which=which, runner=_runner({}))
    assert broken == {}            # 没装的由 inventory 报，这里不重复
    assert TC._VERIFY["checked"] == []


def test_verify_treats_timeout_as_broken():
    which = _which_all({"gdb"})
    broken = TC.verify(which=which, runner=_runner({"gdb": TimeoutError("slow")}))
    assert "探版失败" in broken["gdb"]


def test_verify_only_checks_the_curated_set():
    """没进 VERIFY_ARGS 的探针只做存在性检查 —— 不因为某个工具 --version 非 0 就误报。"""
    which = _which_all({"sqlmap", "this-is-not-in-verify-table"})
    TC.verify(which=which, runner=_runner({"sqlmap": _R(rc=0, out="1.7")}))
    assert "this-is-not-in-verify-table" not in TC.VERIFY_ARGS
    assert TC._VERIFY["checked"] == ["sqlmap"]


def test_broken_tools_show_up_in_brief_and_log_line(monkeypatch):
    inv = {
        "total": 10, "ok": [], "missing": [], "build_skipped": [],
        "broken": {"nmap": "启动失败：error while loading shared libraries"},
        "missing_count": 0, "by_group": {}, "detail": [],
    }
    text = TC.brief(data=inv)
    assert "装了但跑不起来" in text and "`nmap`" in text
    assert "别当工具出错" in text
    monkeypatch.setattr(TC, "cached_inventory", lambda: inv)
    line = TC.log_line()
    assert "1 件装了却跑不起来" in line and "nmap" in line


def test_verify_line_distinguishes_verified_clean_from_not_verified(monkeypatch):
    monkeypatch.setattr(TC, "_VERIFY", {"at": 0.0, "data": {}, "checked": ["gdb"], "sec": 0.2})
    line = TC.verify_line()
    assert "验过 1 项" in line and "全部正常" in line
    assert "没装" in line                      # 还有没验的，别谎报"全好"

    monkeypatch.setattr(TC, "_VERIFY", {"at": 0.0, "data": {"nmap": "x"}, "checked": ["nmap"]})
    assert "跑不起来 1 件" in TC.verify_line()


# ------------------------------------------------- 「跑不起来」要带证词（2026-12-25）


def test_probe_report_keeps_the_evidence_for_each_tool():
    """只报名字不报原因，用户没法在真机上复现 —— 现场必须留 argv/rc/首行输出。"""
    which = _which_all({"nmap", "gdb"})
    TC.verify(which=which, runner=_runner({
        "nmap": _R(rc=2, err="nmap: unrecognized option '--version'"),
        "gdb": _R(rc=0, out="GNU gdb (Ubuntu) 15.0\nmore"),
    }))
    lines = TC.probe_report()
    assert any("✗ nmap --version  rc=2" in x for x in lines)
    assert any("unrecognized option" in x for x in lines)
    assert any(x.endswith("→ 探版退出码 2") for x in lines)     # 判定与证词同处
    assert any("✓ gdb --version  rc=0" in x for x in lines)
    # 多行输出压成一行，否则一条证词就把终端表格撑破
    gdb_line = next(x for x in lines if "gdb" in x)
    assert "GNU gdb (Ubuntu) 15.0 more" in gdb_line and "\n" not in gdb_line


def test_probe_report_only_broken_hides_the_fine_ones():
    which = _which_all({"nmap", "gdb"})
    TC.verify(which=which, runner=_runner({"nmap": _R(rc=2)}))
    only = TC.probe_report(only_broken=True)
    assert len(only) == 1 and "nmap" in only[0]


def test_probe_report_records_timeouts_without_a_fake_rc():
    TC.verify(which=_which_all({"gdb"}), runner=_runner({"gdb": TimeoutError("slow")}))
    line = TC.probe_report()[0]
    assert "rc=—" in line and "TimeoutError" in line


def test_verify_verbose_cli_prints_evidence(monkeypatch, capsys):
    """`--verify -v` 之前只打一行汇总，坏件原因无从得知。"""
    monkeypatch.setattr(TC, "_CACHE", {"data": None, "at": 0.0, "ttl": 300.0})
    monkeypatch.setattr(TC, "inventory", lambda **kw: {
        "total": 1, "ok": ["nmap"], "missing": [], "build_skipped": [], "broken": {},
        "missing_count": 0, "by_group": {}, "detail": [
            {"name": "nmap", "group": "Web", "package": "nmap", "kind": "bin",
             "state": "ok", "why": "", "alt": ""},
        ], "skips_file": "x",
    })
    monkeypatch.setattr(TC, "verify", lambda **kw: {"nmap": "探版退出码 2"})
    monkeypatch.setattr(TC, "_VERIFY", {
        "at": 0.0, "data": {"nmap": "探版退出码 2"}, "checked": ["nmap"],
        "probes": {"nmap": {"argv": ["nmap", "--version"], "rc": 2, "out": "usage: nmap"}},
    })
    assert TC.main(["--verify", "-v"]) == 0
    out = capsys.readouterr().out
    assert "探针现场" in out and "usage: nmap" in out and "rc=2" in out
    assert TC.main(["--verify"]) == 0
    assert "探针现场" not in capsys.readouterr().out     # 不加 -v 不多话
