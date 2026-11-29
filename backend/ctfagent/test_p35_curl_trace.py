"""P35-1 回归：curl 观测 shim（2026-11-25）。

## 缺陷（三大试题集实测）

`run_cmd` 10718 次里 **2740 次（26%）含 curl**，而 `http_request` 只有 3013 次
—— 约一半 HTTP 流量是裸 curl：不进 `http_exchanges`、不触发 `http_graph_land`。
图因此长期稀疏、信号为空，lesson 注入随之落空（实测 42 道题注入 0 条手法）。

现存的 `parse_curl_http` 只能从 stdout 的 `HTTP/1.1 200` 反推状态码，而
**只有 19% 的 curl 命令带 `-i`**；**43% 的命令一条里打了多个 URL**，只解析第一个。

## 本文件锁死的行为

1. shim 转发真实 curl：stdout 原样、退出码原样；
2. shim 给 curl 附 `-D <临时文件>`，据状态行把 `{method,url,status,exit}` 写进 trace；
3. 方法推断：`-d/-F/--data*` → POST，`-X/--request` 优先；
4. 用户自己带 `-D` 时不注入（不覆盖他的 header 文件）；
5. 没有 `CTF_AGENT_HTTP_TRACE` 时纯转发，零副作用；
6. `http_trace.mark/read_new` 按偏移读增量，坏行跳过；
7. runner 把 shim 前置进 PATH；run_cmd 消费增量并落图 + 记库。
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

SHIM_SRC = REPO / "scripts" / "curl-trace.sh"

_FAKE_CURL = """#!/usr/bin/env bash
dump=""
prev=""
urls=()
for a in "$@"; do
  if [ "$prev" = "-D" ]; then dump="$a"; fi
  case "$a" in
    -D|--dump-header) ;;
    http://*|https://*) urls+=("$a") ;;
  esac
  prev="$a"
done
if [ -n "${FAKE_ARGLOG:-}" ]; then printf '%s\\n' "$*" >> "$FAKE_ARGLOG"; fi
if [ -n "$dump" ]; then
  if [ "${#urls[@]}" -gt 1 ]; then
    printf 'HTTP/1.1 200 OK\\r\\n\\r\\nHTTP/1.1 404 Not Found\\r\\n\\r\\n' > "$dump"
  else
    printf 'HTTP/1.1 200 OK\\r\\ncontent-type: text/plain\\r\\n\\r\\n' > "$dump"
  fi
fi
echo "BODY"
exit ${FAKE_EXIT:-0}
"""


def _setup(tmp_path: Path) -> tuple[Path, Path, Path]:
    binp = tmp_path / "bin"
    binp.mkdir()
    fake = binp / "curl"
    fake.write_text(_FAKE_CURL, encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)

    shim_dir = tmp_path / "shim"
    shim_dir.mkdir()
    shim = shim_dir / "curl"
    shim.write_bytes(SHIM_SRC.read_bytes())
    shim.chmod(shim.stat().st_mode | stat.S_IEXEC)

    return shim, binp, tmp_path / "trace.jsonl"


def _run(shim: Path, args: list[str], env_extra: dict) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env.pop("CTF_AGENT_HTTP_TRACE", None)
    env.update(env_extra)
    # 与 runner 真实接线一致：shim 目录前置，其余 PATH 原样保留
    if "PATH" in env_extra:
        env["PATH"] = str(env_extra["PATH"]) + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin")
    return subprocess.run([str(shim), *args], capture_output=True, text=True, env=env, timeout=60)


def _records(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("{"):
            out.append(json.loads(line))
    return out


def test_shim_forwards_stdout_and_exit_code(tmp_path):
    shim, binp, trace = _setup(tmp_path)
    r = _run(shim, ["-s", "http://t.test/a"], {
        "PATH": str(binp), "CTF_AGENT_SHIM_DIR": str(shim.parent),
        "CTF_AGENT_HTTP_TRACE": str(trace), "FAKE_EXIT": "7",
    })
    assert r.stdout.strip() == "BODY"
    assert r.returncode == 7, "shim 改了 curl 的退出码"


def test_shim_records_get_with_status(tmp_path):
    shim, binp, trace = _setup(tmp_path)
    r = _run(shim, ["-s", "http://t.test/a?b=1"], {
        "PATH": str(binp), "CTF_AGENT_SHIM_DIR": str(shim.parent),
        "CTF_AGENT_HTTP_TRACE": str(trace),
    })
    assert r.returncode == 0
    recs = _records(trace)
    assert len(recs) == 1, recs
    assert recs[0]["method"] == "GET"
    assert recs[0]["url"] == "http://t.test/a?b=1"
    assert recs[0]["status"] == 200


def test_shim_infers_post_from_data(tmp_path):
    shim, binp, trace = _setup(tmp_path)
    _run(shim, ["-s", "-d", "x=1", "http://t.test/login"], {
        "PATH": str(binp), "CTF_AGENT_SHIM_DIR": str(shim.parent),
        "CTF_AGENT_HTTP_TRACE": str(trace),
    })
    recs = _records(trace)
    assert recs and recs[0]["method"] == "POST", recs


def test_shim_honours_explicit_request_method(tmp_path):
    shim, binp, trace = _setup(tmp_path)
    _run(shim, ["-s", "-X", "PUT", "http://t.test/item"], {
        "PATH": str(binp), "CTF_AGENT_SHIM_DIR": str(shim.parent),
        "CTF_AGENT_HTTP_TRACE": str(trace),
    })
    recs = _records(trace)
    assert recs and recs[0]["method"] == "PUT", recs


def test_shim_does_not_clobber_user_dump_header(tmp_path):
    shim, binp, trace = _setup(tmp_path)
    arglog = tmp_path / "args.log"
    user_hdr = tmp_path / "user.hdr"
    _run(shim, ["-s", "-D", str(user_hdr), "http://t.test/x"], {
        "PATH": str(binp), "CTF_AGENT_SHIM_DIR": str(shim.parent),
        "CTF_AGENT_HTTP_TRACE": str(trace), "FAKE_ARGLOG": str(arglog),
    })
    used = arglog.read_text(encoding="utf-8")
    assert used.count("-D") == 1, f"shim 又注入了一个 -D：{used!r}"
    assert str(user_hdr) in used


def test_shim_records_each_url_in_multi_url_command(tmp_path):
    """一条 curl 打多个 URL（实测占 43%）必须逐个记录，不能只留第一个。"""
    shim, binp, trace = _setup(tmp_path)
    _run(shim, ["-s", "http://t.test/a", "http://t.test/b"], {
        "PATH": str(binp), "CTF_AGENT_SHIM_DIR": str(shim.parent),
        "CTF_AGENT_HTTP_TRACE": str(trace),
    })
    recs = _records(trace)
    assert [r["url"] for r in recs] == ["http://t.test/a", "http://t.test/b"], recs
    assert [r["status"] for r in recs] == [200, 404], recs


def test_shim_noop_without_trace_env(tmp_path):
    shim, binp, trace = _setup(tmp_path)
    r = _run(shim, ["-s", "http://t.test/x"], {
        "PATH": str(binp), "CTF_AGENT_SHIM_DIR": str(shim.parent),
    })
    assert r.stdout.strip() == "BODY"
    assert not trace.exists(), "没开 trace 也写了文件"


# ---------------------------------------------------------------- 读增量

def test_mark_and_read_new_offset(tmp_path):
    from backend.ctfagent import http_trace

    p = tmp_path / "t.jsonl"
    p.write_text('{"method":"GET","url":"http://a/1","status":200}\n', encoding="utf-8")
    off = http_trace.mark(p)
    assert off > 0
    assert http_trace.read_new(p, off) == []

    with open(p, "a", encoding="utf-8") as f:
        f.write('{"method":"POST","url":"http://a/2","status":500}\n')
        f.write("半行没有换行")
        f.write("\n{坏 json\n")
    got = http_trace.read_new(p, off)
    assert len(got) == 1, got
    assert got[0]["method"] == "POST" and got[0]["status"] == 500


def test_read_new_tolerates_missing_file(tmp_path):
    from backend.ctfagent import http_trace

    assert http_trace.read_new(tmp_path / "nope.jsonl", 0) == []


def test_trace_path_is_per_project(tmp_path):
    from backend.ctfagent import http_trace

    a = http_trace.trace_path("p_a")
    b = http_trace.trace_path("p_b")
    assert a != b
    assert a.name == ".http_trace.jsonl"


# ---------------------------------------------------------------- 接线

def test_runner_wires_shim_and_trace_env():
    src = (REPO / "backend/ctfagent/exec/runner.py").read_text(encoding="utf-8")
    assert "ensure_shim()" in src, "runner 没把 shim 装上"
    assert "CTF_AGENT_HTTP_TRACE" in src, "runner 没告诉 shim 往哪写"
    assert 'env["PATH"] = _shim + os.pathsep' in src, "shim 目录没前置进 PATH"


def test_run_cmd_consumes_trace():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "from ..http_trace import read_new" in src, "run_cmd 没有消费 trace 增量"
    assert "record_exchange(" in src
    assert "_is_self_endpoint(" in src, "没排除本机控制台地址"
